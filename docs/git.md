[DiamondKube](../README.md#guides) › Keep it all in Git

# Keep it all in Git

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/gitops-dark.svg">
  <img alt="Export writes files, you review and commit them, and Argo CD keeps the cluster like the repository. If someone deletes a rule in the cluster, Argo CD puts it back." src="images/gitops-light.svg">
</picture>

![The last step, right after a download](images/download.png)

There are four ways to get the same files:

- **Download everything**, in step 7, gives you a `.zip`. Unpack it into your repository. Nothing has to be saved first.
- **Save on this computer**, and then **See the files**, writes a folder next to your saved setup. It lists the files first, and writes them only after you agree.
- **[Put it in a repository…](#as-a-pull-request)**, in step 7, makes a branch for a pull request.
- **A command** writes into any folder. It needs your saved setup, and suits a folder that's already in Git:

```bash
diamondkube export ../infra/kubernetes-protection
```

| Path | What it is |
|---|---|
| `policies/` | One file for each policy, in a folder for its side of the diamond |
| `kustomization.yaml` | All the policies together, so that `kubectl apply -k` can apply them |
| `tools/install.sh` | Installs the same tools on a new cluster. It skips the ones already there |
| `fixes/` | The fixes you saved, if any |
| `watcher/` | The watcher, if you started it |
| `monitoring/` | Its alert rules for Prometheus, and the dashboard for Grafana |
| `argocd/` | Tells Argo CD to keep the cluster like this folder, if you have Argo CD |
| `diamondkube.yaml` | Your saved setup, for `diamondkube check` |
| `README.md` | How to use the folder |

- **The same setup gives the same files,** so Git shows only real changes. Add `-dry-run` to only see them.
- **It never overwrites your edits.** This also counts for a download that you unpacked and changed. If someone changed a file, it names the file and writes nothing at all.
- **No secrets.** The folder's own README says how to make the watcher's. But also no settings you changed in Kyverno, KubeArmor or Tetragon, because those can hold secrets.
- **It only writes files.** You look at them and commit them.

This is tested by deleting every policy from a cluster, applying the folder, and checking that nothing is missing. Flux reads the same `kustomization.yaml`, but isn't tested yet.

**For another cluster,** don't apply this folder there. [Open its `diamondkube.yaml`](clusters.md#use-the-same-setup-on-another-cluster) with DiamondKube on that cluster, and export a folder of its own.

## As a pull request

![A fix for checkout-api: one changed line and six new ones, in the shop's own file](images/propose.png)

DiamondKube can put its changes on a branch of your repository, for others to review:

| What | Where you start it | What it changes |
|---|---|---|
| The setup | Step 7, or the command below | Writes the files of this page into one folder |
| The fixes for weak apps | Step 4, after **Write the fixes** | Changes the file that defines each app |

1. Type the address of the repository, such as `https://github.com/me/infra` or `git@github.com:me/infra.git`.
2. **See the changes** shows every line. Nothing is pushed yet.
3. **Push it to a new branch** pushes exactly that. If the repository changed in between, you look again first.
4. **Open the pull request** leads to its page, with a title and a text already filled in.

```bash
diamondkube export -propose https://github.com/me/infra clusters/shop
```

- **DiamondKube never sees a password or token.** It uses `git` on your computer, with the access that you have. If you can clone the repository in a terminal without typing a password, it works here too.
- **It works with every Git server,** over HTTPS or SSH. A server with "gitlab" in its name opens the merge request right away. Others print a link after a push, and DiamondKube shows that one if it leads to the same server.
- **It only adds a branch.** It never pushes to your main branch, and never overwrites a branch. The same changes always give the same branch, so a second click doesn't make a second one.

**Your own files stay yours.** For a fix, DiamondKube changes only the lines that it must, and keeps your comments, your order and your style. Then it works out what Kubernetes would make of the patch, and compares. If there's any difference, it leaves the file alone.

Some apps can't be fixed this way, and it says which:

- **Helm charts, and other templates.** The change belongs in the chart's values. Kustomize works if the app has a file of its own.
- **An app that's in more than one file,** such as one for testing and one for production. It doesn't guess.
- **An image that isn't the one that runs.** Your file may be newer, so its image stays. The rest of the fix still goes in.
- **Files with anchors** (`&name` and `*name`), because a change there can reach other places.

## With Argo CD

If Argo CD runs in your cluster, the folder also gets `argocd/application.yaml`. Commit and push the folder, then run this once:

```sh
kubectl apply -f argocd/application.yaml
```

- **Argo CD then guards the rules.** If someone changes or deletes one in the cluster, it puts it back. It also deletes a policy that you delete from the folder.
- **From then on, change things in Git.** If you turn on something else in the wizard, Argo CD undoes it until you export, commit and push.
- **Nothing is cut off on the way.** Rules that open something are applied first, and rules that close come last.
- **The address comes from your folder's Git settings,** without any password in it. A download can't know them. If there is none, the folder's README says what to fill in. A private repository needs its own access in Argo CD.

Argo CD itself is closed like [other tools](network.md#deny-by-default). It brings strict network rules of its own, such as who may use its Redis. DiamondKube keeps those, and adds what they lack: a limit on where Argo CD connects to.

CI runs the real Argo CD: closed and restarted, it must still deploy a new commit. Then it gets our folder, someone deletes one rule and weakens another, and both must come back.
