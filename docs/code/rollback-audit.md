# The rollback audit: everything a failed change leaves behind

[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › Applying, testing and watching

This page answers one question, with the code at commit `a615b6d`: **when a change fails, what does the cluster keep?** `Apply()` promises "if any step fails, it puts everything back". The promise is real — but it covers only the rules, and only when the failure is reported as an error. This audit walks every step of an apply and every path out of it, and marks what survives each one.

Read [the page about applying](applying.md) first: it explains `Apply()`, `Restore()`, the passage of temporary rules, and the snapshot. This page uses those words.

## The one sentence that matters

`Apply()` saves the snapshot (`before, err := c.managed(ctx)`, apply.go:168) and defines one way back: the `fail` closure (apply.go:189). **Every step after that closure is defined goes through `fail()` on error.** Every step *before* it, and every error that isn't routed through `fail()`, leaves the cluster in whatever state it reached.

So the audit splits into three groups:

1. **Protected** — after `fail` exists, every error calls `fail()`, which runs `Restore()` on its own deadline (`restoreAfterFailure()`, apply.go:397, 20 minutes, context detached from apply's).
2. **Unprotected** — steps before `fail` exists, and errors that return directly.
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
| `namesWork()` creates and deletes a test namespace | 229 | n/a | Its namespace is deleted with `defer`, even on failure |
| Temporary passage rules (`way.temporary`) | 237–247 | Yes — `fail()` | Restored: they never enter `before` (apply.go:214), and `Restore()` deletes every leftover temporary rule (`isTemporary()`, apply.go:706 in `Restore`'s removal pass) |
| Apply the new policies, one by one | 254–266 | Yes | `Restore()` re-puts each `before` object, then removes ours |
| Remove old policies | 276–286 | Yes | Re-put from `before` |
| `waitReady()`, `waitKept()`, `ciliumTook()`, `gatewayTook()` | 291–307 | Yes | Same |
| `settleGate()` — the watcher's release right | 309 | Yes | **Partly** (see "The gate" below) |
| `record()` — the saved setup | 322 | Yes | Nothing to restore; no record is returned on failure (`Apply` returns `nil, nil`) |
| Temporary rules that leave last (`last`) | 326–331 | Yes | Removed by `Restore()`'s own passage |
| `stillWorks()`, `systemWorks()` — the 40-second watch | 345–353 | Yes | Same. This is the expensive protection: an app that breaks *after* the rules are all in still triggers a full rollback |

## The lists: written first, deliberately, and never rolled back

`saveRefused()` (refuse.go:226) and `saveScanned()` (gate.go:244) write the two config maps **before** any policy is applied, and their failures return directly — not through `fail()`. That is intentional and it is the right trade, but the consequences deserve saying out loud:

- **On failure, the list stays in the cluster.** It is marked with our label, carries no rules that read it, and is inert: nothing enforces it, the watcher only refreshes it if the setup already asked for it. `reviewRefused()` (refuse.go:328) reports a *missing* list as Broken but says nothing about an *extra* one. So a failed apply can leave `diamondkube-exploited` or `diamondkube-scanned` sitting in the `diamondkube` namespace with no owner.
- **A later apply overwrites, not merges.** `saveRefused()` recomputes the whole list from the scanner's reports plus the old list's entries seen in the last 180 days (`forgetAfter`). A stale list from a failed apply is therefore *folded into* the next apply's list — mostly harmless, because `refusals()` (refuse.go:84) drops entries whose scans have gone and whose age exceeds the window.
- **The write order is load-bearing.** The list must exist before the policy that reads it. That's why the list write is first, outside the transaction: rolling it back would mean re-deleting a policy that already references it. The asymmetry is the cost.

**Verdict:** acceptable, but the audit should record it as a known residue. The cheapest honest fix is one line in the two failure paths at apply.go:200 and apply.go:208 — either delete the list we just wrote, or say in the error message that it stayed.

## The gate: the one protected step with a hole

`settleGate()` (gate.go:288) does two different jobs, and only one of them rolls back cleanly:

- **Gate newly on** (`hasGate(now)`): it writes the watcher's release right (`allowRelease()`). If a later step fails, `Restore()` puts the old policies back — which *doesn't* contain the gate — and `settleGate(ctx, now, before)` at the end of `Restore()` (apply.go:775) sees `hasGate(before) == false` after `hasGate(now) == true`, so it **deletes the release right and un-gates every waiting pod**. Covered. `TestScanFirst` in gate_test.go checks exactly this.
- **Gate newly off** (`hasGate(before) && !hasGate(now)`): `settleGate` deletes the release right, deletes stand-in pods, and un-gates everything that still waits (gate.go:306–330). This runs *inside* the protected section, so a later failure triggers `Restore()` — which re-puts the old policies (gate on again), and its own `settleGate` call sees the gate is in `before`… but the release right was already deleted, and **`Restore()` does not re-run `allowRelease()`**. The re-put of the old gate policy happens, and the old snapshot's release right is *not* part of `managed()`'s policy list either — it lives in `gate.yaml`'s RBAC parts, which `managed()` never lists.

  What actually happens: after such a rollback, the old gate policy is back in the cluster (pods get gated again by the MutatingPolicy), but the watcher's right to un-gate them is gone until the next successful apply or wizard run. The check in gate.go catches this — it reports Broken, "the watcher lost its right to let them start: the role `diamondkube-release`. Run the wizard again." **So the cluster is recoverable and the check tells you, but the rollback is not self-healing here.** This is a real, narrow gap.

**Verdict:** the "gate on → fail" direction is fully covered. The "gate off → fail" direction strands waiting pods with the check as the safety net. If this is ever fixed, the fix is in `Restore()`: after putting back a snapshot whose policies contain the gate, re-apply the release right (i.e. call the `hasGate(now)` branch of `settleGate` regardless of the *before* side).

## The brand: one name, two readers

Commit `432eb1d` let the brand flow to the lists (`refuse.go:167` reads `c.brandName()`), but the two *writers* still call their parts functions with **no brand argument**:

- `saveRefused()` calls `refusedListParts()` (refuse.go:234) — unbranded
- `saveScanned()` calls `gateParts()` (gate.go:252) — unbranded

Meanwhile the policy that *reads* the list embeds the literal `WatcherSpace`/`WatcherName` in its CEL (`readsScanned()` gate.go:637, `exploitedImages().adjust` refuse.go:464), also unbranded. So on a branded apply: the list is written under the default names, the policy reads the default names — **consistent, apply works**. The inconsistency shows up only on the *read* side of the watcher (watcher.go:419 passes `brand`), which looks for `<brand>-exploited` while the policy enforces `diamondkube-exploited`. A branded setup therefore has its enforcement on the default list and its reporting pointed at a list that doesn't exist.

This is not a rollback bug — it doesn't corrupt a rollback — but the audit was asked for every mutation `Apply()` makes, and this is the one place where apply writes to one name and the rest of the program reads another. **Flagged for a follow-up PR, not for this document.**

## What the rollback does *not* know about

These are outside `managed()`, so `Restore()` can neither restore nor damage them. Listed so nobody has to re-derive it:

- **Config maps of the lists** — by design (above).
- **The watcher deployment, its RBAC, its secret, ServiceMonitors** — installed by `InstallWatcher()`, a separate call. A failed `Apply` leaves them untouched; the server calls `PauseWatcher()` before apply and `end()` after, so the watcher is paused (25-minute lease, watcher.go:687) during the whole transaction and resumed with the old setup on failure (web/server.go:716–720).
- **The test namespace and test pods** of `namesWork()` — deleted with `defer` in the function itself (system.go:407–445), never part of any snapshot.
- **Stand-in pods** — created by the watcher's `release()` loop, not by apply. `settleGate`'s gate-off branch deletes them; a failed apply that never reached that branch leaves them, and the watcher's own 1-hour `standInFor` window retires them.
- **Kyverno's own generated namespace labels** — `put()` takes over objects Kyverno generated (`byKyverno()` → `asOurs()`, apply.go:411–437). On rollback, `Restore()` re-puts the snapshot objects; if the snapshot object was ours and Kyverno had regenerated its copy, the UID-preconditioned delete in `put()` handles the swap again. Covered.
- **The `Record` file on disk** — written by the caller (`web/server.go`), only after a successful apply. A failed apply returns `nil, nil`, so nothing is saved and nothing old is overwritten (`Record.Save()` refuses to replace a file for a different cluster anyway, record.go:150).

## Concurrency: two applies can't interleave

`web/server.go` guards every mutating endpoint with `s.mu.TryLock()` (apply at 650, restore at 831): a second change gets "another change is still running" instead of queueing. The rollback therefore always sees the same world it rolled into. The `undo` state (`s.before, s.undo = before, true`, server.go:724) is only set on success, so `undoLast` can't restore a snapshot from an apply that failed — the server would say "there is nothing to undo since the wizard started". Correct.

One caveat worth writing down: `s.undo` lives in the server's memory. Restart the server between a successful apply and an undo, and the in-memory snapshot is gone — the cluster keeps the new rules, and the only way back is the wizard again (or the exported record). The snapshot is *not* persisted anywhere. `docs/limits.md` should say this; it currently doesn't.

## Tests that pin the promises

| Promise | Test | How |
|---|---|---|
| Rollback survives apply's context death | `TestRestoreAfterFailure`, apply_test.go | `restoreAfterFailure()` must get a fresh, bounded, value-carrying context |
| Rollback across a deleted namespace | `TestUndoWithoutANamespace`, undo_cluster_test.go (cluster build tag) | Restore must put the others' rules back and leave no temporary rule |
| Gate rollback lets waiting pods go | `TestScanFirst`, gate_test.go | After `Restore(ctx, before)`, a pod that waited no longer waits; the release role is checked |
| `notLoaded` survives a webhook without FailurePolicy | apply_test.go | No panic; the policy is simply not counted |
| Watcher secret never empties | `TestWatcherKeepsItsSecret`, apply_test.go | New values first, old keys only after |

What is **not** tested today:

- A failed apply after `settleGate`'s gate-off branch (the strand above). No test reaches that interleaving.
- The residue of a failed `saveRefused`/`saveScanned` — nothing asserts the list's state after a direct-return failure, because nothing defines it.
- Brand consistency between the list writers and the list readers (the brand gap above).

## Summary

The rollback is stronger than it looks — the 20-minute detached deadline, the stray-temporary-rule cleanup, the UID-preconditioned take-over, and the 40-second post-apply app watch are all deliberate, and the protected section covers everything from the first temporary rule to the last verification. The honest gaps, in the order they'd bite:

1. **Gate-off-then-fail strands waiting pods** until the check's Broken notice or the next wizard run. Narrow, detectable, not self-healing.
2. **List residue from a direct-return failure** is silent: no error mentions it, no check reports it.
3. **The in-memory snapshot** dies with the server; undo is a session, not a durable promise.
4. **The brand** is written unbranded and read branded on the watcher side — an inconsistency that predates any rollback question but was found by this audit.

None of these can corrupt the rules themselves. Each is a state the operator must be told about, and the two that aren't (1 and 2) are the ones this document now names.