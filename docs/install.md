[DiamondKube](../README.md#guides) › Install

# Install

DiamondKube is one program without an installer. It runs on your computer and uses the same access to your cluster as `kubectl`.

- [With Homebrew](#with-homebrew)
- [As a plugin of kubectl](#as-a-plugin-of-kubectl)
- [Download it](#download-it)
- [Check the download](#check-the-download)
- [With Go](#with-go)
- [Start it](#start-it)
- [Update it, or remove it](#update-it-or-remove-it)

Only want to look? [The demo](demo.md) runs in your browser.

## With Homebrew

On a Mac or Linux:

```bash
brew tap cyberpunk042/diamondkube https://github.com/cyberpunk042/diamondkube
```

```bash
brew install cyberpunk042/diamondkube/diamondkube
```

The full name matters: Homebrew only runs what others wrote if you ask for exactly that. This also gives you `kubectl diamondkube`, which is the same program.

## As a plugin of kubectl

With [Krew](https://krew.sigs.k8s.io/docs/user-guide/setup/install/), on a Mac, Linux or Windows:

```bash
kubectl krew index add diamondkube https://github.com/cyberpunk042/diamondkube
```

```bash
kubectl krew install diamondkube/diamondkube
```

Then write `kubectl diamondkube` where the guides say `diamondkube`. Krew warns that this plugin comes from a list of its own, because nobody at Kubernetes has looked at it.

Without Krew it works too. `kubectl` finds every program whose name starts with `kubectl-`:

```bash
sudo ln -s /usr/local/bin/diamondkube /usr/local/bin/kubectl-diamondkube
```

Both check that the download is the published file, but not [who published it](#check-the-download).

## Download it

### Linux and Mac

This finds the newest version and the right file for your computer, and unpacks the program into the current folder:

```bash
version=$(curl -fsSLo /dev/null -w '%{url_effective}' https://github.com/cyberpunk042/diamondkube/releases/latest | sed 's#.*/v##')
```

```bash
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) echo "no DiamondKube build for $(uname -m); see the release page" >&2; exit 1 ;;
esac
file="diamondkube_${version}_$(uname -s | tr A-Z a-z)_$arch.tar.gz"
```

There are builds for Linux, Mac and Windows, on `amd64` and `arm64` only.

In bash or zsh (the braces below expand to three files; in `sh` they don't):

```bash
curl -fLO "https://github.com/cyberpunk042/diamondkube/releases/download/v$version/{$file,checksums.txt,checksums.txt.sigstore.json}"
```

[Check it](#check-the-download) now if you like, and then unpack it:

```bash
tar -xzf "$file" diamondkube
```

To use it from every folder, move it to a place where your computer looks for programs:

```bash
sudo install -m 755 diamondkube /usr/local/bin/diamondkube
```

**On a Mac, a file that a browser downloaded is refused at first,** because Apple doesn't know who made it. With the commands above, that doesn't happen. For a file from a browser, check it first, and then allow it:

```bash
xattr -d com.apple.quarantine diamondkube
```

### Windows

Get the `.zip` file for your computer from [the newest release](https://github.com/cyberpunk042/diamondkube/releases/latest), and unpack it. Most computers need the one with `amd64` in its name. Windows may warn you, because it doesn't know who made the program. [Check the download](#check-the-download) before you go on.

Then open a terminal in that folder, and write `.\diamondkube.exe` where the guides say `diamondkube`.

## Check the download

**Is the file complete, and the one that was published?** On Linux:

```bash
sha256sum --ignore-missing -c checksums.txt
```

On a Mac:

```bash
shasum -a 256 --ignore-missing -c checksums.txt
```

On Windows, compare this with the line in `checksums.txt`:

```powershell
Get-FileHash .\diamondkube_VERSION_windows_amd64.zip
```

**Did this project really publish it?** The list of checksums is signed by GitHub's servers, for the workflow of this repository. [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) checks that:

```bash
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity https://github.com/cyberpunk042/diamondkube/.github/workflows/release.yml@refs/heads/main
```

It must answer `Verified OK`.

## With Go

If you have Go 1.27.5 or newer, it can build the program from the source:

```bash
go install github.com/cyberpunk042/diamondkube@latest
```

It ends up in `~/go/bin`, unless you told Go otherwise.

## Start it

You need access to a cluster, as for `kubectl`, and [Kyverno](https://kyverno.io) 1.20 in it. If Kyverno isn't there, the wizard shows the command that installs it.

For policy changes, the operator needs permission to create Leases (`coordination.k8s.io`) in `kube-system`, get and delete the named Lease `diamondkube-mutation` there, and create and get ConfigMaps in `kube-system` for the immutable mutation journal. The journal names depend on the acquired Lease UID, so its create and get permissions are namespace-scoped. DiamondKube checks these permissions through SelfSubjectAccessReview before acquiring the lock and reports them in step 2; it does not grant itself these permissions or grant the watcher journal access. Lifecycle records, the policy before-state fingerprint checkpoint and any explicit operator resolution remain in the cluster after release; there is no automatic retention or deletion. [Journal lifecycle management](code/applying.md#mutation_retentiongo) supports explicit inventory and archive with ConfigMap list/get rights; guarded prune additionally requires delete rights for the selected journal ConfigMaps. The checkpoint is recovery evidence, not a restorable backup. Read-only review does not require Lease write access. For lock inspection and controlled orphan recovery, see [manual orphan recovery](code/applying.md#mutation_leasego). The inspection command requires named Lease get access and does not change anything. [Read-only checkpoint reconciliation](code/applying.md#mutation_reconcilego) additionally needs get access to journal ConfigMaps and recorded resources, plus list access for managed-policy observations; it never requests recovery. [Explicit resolution](code/applying.md#mutation_resolutiongo) binds reviewed evidence to an immutable operator confirmation before requesting exact Lease deletion; it uses the existing mutation journal and Lease permissions.

```bash
diamondkube
```

Open the link that it prints. New to it? [The walkthrough](walkthrough.md) goes through every screen.

| Which computers | How it was tested |
|---|---|
| Linux, Intel and AMD | On real clusters, for every change |
| Linux on ARM, Mac with Apple's processor, Windows on Intel and AMD | The fast tests for every change. Each release is also opened there, with a pretend cluster |
| Mac with Intel's processor, Windows on ARM | Each release is opened there, with a pretend cluster. If something doesn't work there, [please say so](https://github.com/cyberpunk042/diamondkube/issues) |

## Update it, or remove it

Which version do you have?

```bash
diamondkube version
```

To update it, use what you installed it with: `brew upgrade diamondkube`, `kubectl krew upgrade`, or download it again. [The changelog](../CHANGELOG.md) says what's new. The watcher in your cluster stays as it is until you start it again from the last step of the wizard. It then gets the image that belongs to your new version.

To remove it, use `brew uninstall diamondkube` or `kubectl krew uninstall diamondkube`, or delete the program. Its policies stay in your cluster. If you don't want them any more, remove them first in step 1 of the wizard.
