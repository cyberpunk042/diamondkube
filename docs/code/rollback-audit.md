# The rollback audit: everything a failed change leaves behind

[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › Applying, testing and watching

This page answers one question, with the code at commit `a615b6d`: **when a change fails, what does the cluster keep?** `Apply()` promises "if any step fails, it puts everything back". The promise is real — but it covers only the rules, and only when the failure is reported as an error. This audit walks every step of an apply and every path out of it, and marks what survives each one.

Read [the page about applying](applying.md) first: it explains `Apply()`, `Restore()`, the passage of temporary rules, and the snapshot. This page uses those words.

## The one sentence that matters

`Apply()` saves the snapshot (`before, err := c.managed(ctx)`, apply.go:168) and defines one way back: the `fail` closure (apply.go:189). **Most steps after that closure go through `fail()` on error** — every step that writes or deletes a policy object, from the first temporary rule to the last verification. Not all of them: the two list writes (apply.go:199, 206) and the pre-watch probes (`running()`, `extensions()`, `namesWork()`, apply.go:221–229) return their errors directly.

So the audit splits into three groups:

1. **Protected** — after `fail` exists, a policy-object error calls `fail()`, which runs `Restore()` on its own deadline (`restoreAfterFailure()`, apply.go:397, 20 minutes, context detached from apply's).
2. **Unprotected** — steps before `fail` exists, and errors that return directly: the two list writes, and the read-only probes (one of which creates and deletes a test namespace).
3. **Outside the snapshot** — things `Apply()` changes that `managed()` never lists, and things a rollback deliberately can't know.

## The steps, one by one

| Step | apply.go | Protected? | What survives a failure here |
|---|---|---|---|
| Rebuild the plan, compare the digest | 117–135 | n/a — nothing written yet | Nothing. `ErrChanged` returns before any write |
| Check Kyverno, scanner, locks, `CanRestore()` | 136–165 | n/a | Nothing |
| Take the snapshot `before` | 168–174 | n/a | Nothing |
| Name conflicts: a policy with our name but not our mark | 175–187 | n/a | Nothing — "Nothing was changed", by design |
| **`fail()` is defined** | 189–196 | — | — |
| Write the refused-images list (`saveRefused()`) | 199–203 | **No** — returns directly | **The list stays** (see "The lists" below) |
| Write the scanned-images list (`saveScanned()`) | 206–210 | **No** — returns directly | **The list stays** |
| Split strays, plan the passage, watch apps, probe names | 213–235 | n/a — read-only, except… | … |
| `namesWork()` creates and deletes a test namespace | 229 | n/a | The delete is attempted with `defer`, but its error is ignored (system.go:412–416): a test namespace can be left behind, and nothing reports it |
| Temporary passage rules (`way.temporary`) | 237–247 | Yes — `fail()` | Restored: they never enter `before` (apply.go:214), and `Restore()` deletes every leftover temporary rule (`isTemporary()`, apply.go:706 in `Restore`'s removal pass) |
| Apply the new policies, one by one | 254–266 | Yes | `Restore()` re-puts each `before` object, then removes ours |
| Remove old policies | 276–286 | Yes | Re-put from `before` |
| `waitReady()`, `waitKept()`, `ciliumTook()`, `gatewayTook()` | 291–307 | Yes | Same |
| `settleGate()` — the watcher's release right | 309 | Yes | **Both directions** (see "The gate" below) |
| `record()` — the saved setup | 322 | Yes | Nothing to restore; no record is returned on failure (`Apply` returns `nil, nil`) |
| Temporary rules that leave last (`last`) | 326–331 | Yes | Removed by `Restore()`'s own passage |
| `stillWorks()`, `systemWorks()` — the 40-second watch | 345–353 | Yes | Same. This is the expensive protection: an app that breaks *after* the rules are all in still triggers a full rollback |

## The lists: written first, deliberately, and never rolled back

`saveRefused()` (refuse.go:226) and `saveScanned()` (gate.go:244) write the two config maps **before** any policy is applied, and their failures return directly — not through `fail()`. That is intentional, but the consequences deserve saying out loud:

- **On failure, the list stays — and it may not be inert.** If the cluster already runs a policy that reads the list — an earlier successful apply installed the exploited-images or scanned-images rule, and both read the config map live at admission time (`dyn(resource.List(...))`, refuse.go:464, gate.go:637) — then a failed update that rewrote the list leaves that active policy enforcing **the new data**. The rule is the same; the lines it reads are not. This holds on both failure paths: when the list write itself fails partway, nothing is restored at all; and when a later step fails and `fail()` runs, `Restore()` puts the policy objects back but the config map is outside the snapshot, so its new contents stay. An unsuccessful update can therefore change effective enforcement even though every policy object is restored.
- **A later apply overwrites, not merges.** `saveRefused()` recomputes the whole list from the scanner's reports plus the old list's entries seen in the last 180 days (`forgetAfter`). A stale list from a failed apply is therefore *folded into* the next apply's list — mostly harmless, because `refusals()` (refuse.go:84) drops entries whose scans have gone and whose age exceeds the window.
- **The write order is load-bearing.** The list must exist before the policy that reads it. That's why the list write is first, outside the transaction: rolling it back would mean re-deleting a policy that already references it. The asymmetry is the cost.

**Verdict:** a known residue, and it has teeth when a policy already reads the list. The honest fix is to remember the list's prior contents before writing and restore them on failure. Deleting the config map we just wrote is *not* a safe cleanup: an active policy reads it, and a missing or emptied list changes what gets enforced — the exploited-images rule refuses nothing without its list (refuse.go:423 comment), and the scan-wait rule lets everything start without one (gate.go:640 comment). Any cleanup must first determine whether active policies reference the list.

## The gate: covered in both directions

`settleGate()` (gate.go:288) does two different jobs, and the rollback handles both:

- **Gate newly on** (`hasGate(now)`): it writes the watcher's release right (`allowRelease()`). If a later step fails, `Restore()` puts the old policies back — which *don't* contain the gate — and its closing line, `settleGate(ctx, now, before)` (apply.go:775), sees a cluster that waits but a target that doesn't. It **deletes the release right and un-gates every waiting pod**, because after the rollback nobody else would.
- **Gate newly off** (`hasGate(before) && !hasGate(now)`): `settleGate` deletes the release right, deletes stand-in pods, and un-gates everything that still waits (gate.go:306–330). If a later step fails, `Restore()` re-puts the old policies (gate on again), and the same closing line runs with its arguments swapped — the target *does* contain the gate, so `allowRelease()` re-runs and the watcher's right to un-gate comes back.

The argument order at apply.go:775 is the whole trick: `Restore()` calls `settleGate(ctx, now, before)` where `now` is the cluster as it stands and `before` is the snapshot being restored, so the function's two parameters read backwards compared with apply's call. Both directions land where the snapshot says they should. `TestScanFirst` in gate_test.go pins the second one at its end: "Undo lets go what still waits, and takes the watcher's right back."

**Verdict:** the gate rolls back cleanly in both directions. The one thing to remember when changing this code: the swapped arguments at apply.go:775 are deliberate — renaming or "fixing" that call site would break the strand the swap prevents.

## The brand: one name, two readers

Commit `432eb1d` let the brand flow to the lists (`refuse.go:167` reads `c.brandName()`), but the two *writers* still call their parts functions with **no brand argument**:

- `saveRefused()` calls `refusedListParts()` (refuse.go:234) — unbranded
- `saveScanned()` calls `gateParts()` (gate.go:252) — unbranded

Meanwhile the policy that *reads* the list embeds the literal `WatcherSpace`/`WatcherName` in its CEL (`readsScanned()` gate.go:637, `exploitedImages().adjust` refuse.go:464), also unbranded. So on a branded apply: the list is written under the default names, the policy reads the default names — **consistent, apply works**. The inconsistency shows up only on the *read* side of the watcher (watcher.go:419 passes `brand`), which looks for `<brand>-exploited` while the policy enforces `diamondkube-exploited`. A branded setup therefore has its enforcement on the default list and its reporting pointed at a list that doesn't exist.

This is not a rollback bug — it doesn't corrupt a rollback — but the audit was asked for every mutation `Apply()` makes, and this is the one place where apply writes to one name and the rest of the program reads another. **Flagged for a follow-up PR, not for this document.**

## What the rollback does *not* know about

These are outside `managed()`, so `Restore()` can neither restore nor damage them. Listed so nobody has to re-derive it:

- **Config maps of the lists** — by design (above).
- **The watcher deployment, its RBAC, its secret, ServiceMonitors** — installed by `InstallWatcher()`, a separate call. A failed `Apply` leaves them untouched; the server calls `PauseWatcher()` before apply and `end()` after, so the watcher is paused for the lease's duration (25 minutes, watcher.go:687 — which a worst-case apply plus rollback can outlive, see "Concurrency") and resumed with the old setup on failure (web/server.go:716–720).
- **The test namespace and test pods** of `namesWork()` — its namespace deletion is attempted with `defer`, but the error is ignored (system.go:412–416), so a leftover test namespace is possible. Never part of any snapshot.
- **Stand-in pods** — created by the watcher's `release()` loop, not by apply. `settleGate`'s gate-off branch deletes them; a failed apply that never reached that branch leaves them, and the watcher's own 1-hour `standInFor` window retires them.
- **Kyverno's own generated namespace labels** — `put()` takes over objects Kyverno generated (`byKyverno()` → `asOurs()`, apply.go:411–437). On rollback, `Restore()` re-puts the snapshot objects; if the snapshot object was ours and Kyverno had regenerated its copy, the UID-preconditioned delete in `put()` handles the swap again. Covered.
- **The `Record` file on disk** — written by the caller (`web/server.go`), only after a successful apply. A failed apply returns `nil, nil`, so nothing is saved and nothing old is overwritten (`Record.Save()` refuses to replace a file for a different cluster anyway, record.go:150).

## Concurrency: one process at a time, and the watcher is told

`web/server.go` guards every mutating endpoint with `s.mu.TryLock()` (apply at 650, restore at 831). But `s.mu` is a plain `sync.Mutex` on the `Server` struct (web/server.go:43), so this serializes changes **within one process**: a second change from the same server gets "another change is still running" instead of queueing. It says nothing about a second DiamondKube process pointed at the same cluster — the CLI, another wizard instance — and Kubernetes has no lock of its own to keep two applies from interleaving. Within one process, the rollback sees the same world it rolled into. The `undo` state (`s.before, s.undo = before, true`, server.go:724) is only set on success, so `undoLast` can't restore a snapshot from an apply that failed — the server would say "there is nothing to undo since the wizard started". Correct.

The watcher is told. Before every apply, the server calls `PauseWatcher()` (watcher.go:676), which writes the `changing-until` key with a 25-minute lease (watcher.go:687); the watcher honors it while `0 < until < 1h` (watcher.go:604). After apply, `end()` clears the key — and on failure passes the *old* setup, so the watcher resumes comparing the cluster with the rules that were there before.

The lease does not cover the worst case. Apply has its own 20-minute deadline (web/server.go:704), and a failed apply rolls back on a second, independent 20-minute deadline (`restoreAfterFailure()`, apply.go:397–401). An apply that uses its full ceiling and then rolls back for as long can run past the 25 minutes, so the pause can expire **while recovery is still running**: the watcher would resume against a half-rolled-back cluster and raise the alarm on transient state until `end()` clears the key. The undo endpoint has the same shape — its own deadline, up to 20 minutes (`undoLimit()`, web/server.go:847–849). So the pause is best-effort quiet, not a guarantee the watcher stays quiet for the whole transaction.

One caveat worth writing down: the undo snapshot lives in the server's memory only — restarting between a successful apply and an undo loses it, and the cluster keeps the new rules. That is a known and documented limit, not a gap: `docs/limits.md:27` says "Undo works until you close the program."

## Tests that pin the promises

| Promise | Test | How |
|---|---|---|
| Rollback survives apply's context death | `TestRestoreAfterFailure`, apply_test.go | `restoreAfterFailure()` must get a fresh, bounded, value-carrying context |
| Rollback across a deleted namespace | `TestUndoWithoutANamespace`, undo_cluster_test.go (cluster build tag) | Restore must put the others' rules back and leave no temporary rule |
| Gate rollback lets waiting pods go | `TestScanFirst`, gate_test.go | After `Restore(ctx, before)`, a pod that waited no longer waits; the release role is checked |
| `notLoaded` survives a webhook without FailurePolicy | apply_test.go | No panic; the policy is simply not counted |
| Watcher secret never empties | `TestWatcherKeepsItsSecret`, apply_test.go | New values first, old keys only after |

What is **not** tested today:

- The residue of a failed `saveRefused`/`saveScanned` — nothing asserts the list's state after a direct-return failure, because nothing defines it.
- Brand consistency between the list writers and the list readers (the brand gap above).

## Summary

The rollback is stronger than it looks — the 20-minute detached deadline, the deliberately swapped `settleGate` arguments in `Restore()`, the stray-temporary-rule cleanup, the UID-preconditioned take-over, and the 40-second post-apply app watch are all deliberate, and every policy-object write from the first temporary rule to the last verification goes through `fail()`. `TestScanFirst` pins the gate in both directions. But the promise has edges, and this audit should not overstate it:

1. **A failed apply can change effective enforcement without touching a policy.** The two lists are outside the snapshot: a rewrite that then fails leaves an active policy enforcing new data, on both failure paths. Nothing reports it.
2. **The watcher pause is best-effort.** A 25-minute lease against a worst case of apply (20 minutes) plus rollback (another 20 minutes) can expire mid-recovery, and the watcher would alarm on transient state.
3. **Test-namespace cleanup is best-effort.** The deferred delete ignores its error, so a leftover test namespace is possible.
4. **The mutex is per-process.** Two DiamondKube processes against one cluster have no guard against interleaving.
5. **The brand** is written unbranded and read branded on the watcher side — an inconsistency that predates any rollback question but was found by this audit.

The in-memory undo snapshot is a known, documented limit (`docs/limits.md:27`), not a gap. Policy objects themselves are restored on every protected failure; what the rollback cannot promise is that everything *around* the policies — the lists, the watcher's silence, the test namespaces — ends where it started.