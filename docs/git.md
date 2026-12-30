[DiamondKube](../README.md#guides) › Keep it all in Git

# Keep it all in Git

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/gitops-dark.svg">
  <img alt="Export writes files, you review and commit them, and Argo CD keeps the cluster like the repository. If someone deletes a rule in the cluster, Argo CD puts it back." src="images/gitops-light.svg">
</picture>

![The last step, right after a download](images/download.png)

There are three ways to get the same files:

- **Download everything**, in step 7, gives you a `.zip`. Unpack it into your repository. Nothing has to be saved first.
- **Save on this computer**, and then **See the files**, writes a folder next to your saved setup. It lists the files first, and writes them only after you agree.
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
