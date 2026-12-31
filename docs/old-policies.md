[DiamondKube](../README.md#guides) › Old Kyverno policies

# Old Kyverno policies

**Kyverno 1.20 stopped running its first kind of policy.** `ClusterPolicy`, `Policy` and the old `PolicyException` stay in your cluster after the upgrade, but they refuse nothing any more, and no pod that breaks one gets a message. Your rules look as if they're there.

DiamondKube finds them, writes the new policy for each rule, tries it on what runs in your cluster, and puts it in when you say so.

![Three old rules with their new policies, what each would refuse today, and one rule that needs a person](images/old-policies.png)

## Do it

1. **Open step 2.** The line **Policies of an old kind** only appears if you have some. The side **Starting apps** of [your diamond](diamond.md) counts them too.
2. **Read what each new one would do.** "It would refuse …" names your own apps. Those can't restart or update once it blocks, so fix them first, or leave that rule out.
3. **Turn on, only to report.** Nothing is refused yet. Kyverno's reports then show what breaks a rule.
4. **Turn on as they were.** What blocked before, blocks again. What only reported, still only reports.
5. **Delete the old ones** when you're happy. DiamondKube never deletes them.

**Do your policies come from Git, Helm or Argo CD?** Then click **Download**, and put the new ones where the old ones are. Otherwise that tool doesn't know about them.

**Are you still on Kyverno 1.19 or older?** Your policies work, and step 2 says so. Turn on the new ones there, before the upgrade. Both kinds run side by side.

## What it can rewrite

| Old | New |
|---|---|
| `validate` with a pattern, `anyPattern`, `deny`, `foreach` or CEL | `ValidatingPolicy`, one for each rule |
| The same in a `Policy` | `NamespacedValidatingPolicy` |
| `PolicyException` | `PolicyException` of the new kind, for the new policies |
| A rule about containers from `kubectl debug` | A second policy that ends in `-debug`, because the new kind has to name them |
| `mutate`, `generate`, `verifyImages`, cleanup policies | Not rewritten. Step 2 says which new kind fits |
| `podSecurity` | Not rewritten. [Kyverno's standard policies](diamond.md) do the same |
| Rules that read other objects, a registry, or the roles of who asks | Not rewritten |

**It never guesses.** If a rule holds something that can't be carried over exactly, you get the reason instead of a policy that only looks right.

## How we know that they do the same

Kyverno publishes hundreds of policies with examples of what they must refuse. For each rule that we can rewrite, two versions of Kyverno's own program judge the same examples: 1.19.2 with the old policy, and 1.20.0 with the new one. On 31 December 2026:

| | |
|---|---|
| Rules in that collection | 557 |
| Rewritten | 356 |
| Compared | 334 |
| Refusals in total | 3,714 |
| Differences | 0 |

The other 22 have no examples, or the old program can't judge them without a cluster. Try it yourself with [`internal/rewrite/corpus.sh`](../internal/rewrite/corpus.sh). It runs on every change, and so does a real upgrade from 1.19 to 1.20 with old policies in the cluster.

## Good to know

- **Existing apps.** An old rule could let an app change that broke it already. The new one refuses that change too. Then the rule has a note.
- **Exceptions** only work if Kyverno was installed with them, `features.policyExceptions.enabled=true`. That's the same for both kinds. If they're off, step 2 says so.
- **What the preview can't see.** It tries a policy on what's in your cluster now, as if it were made again. It can't try rules about deleting something, about who asks, or about secrets, which DiamondKube doesn't read.
- **Labels.** Each new object has `diamondkube.dev/rewritten-from`, with the name of the old one. Take the new ones out again with a click, as long as that label is there.
- They're your policies, and not part of the wizard's setup. So `diamondkube check` doesn't watch them, and the export doesn't include them. Download them, and keep them with your others.
