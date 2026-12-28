# IronKube-Wizard

[![CI](https://github.com/cyberpunk042/ironkube-wizard/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberpunk042/ironkube-wizard/actions/workflows/ci.yml)

A guided setup for Kubernetes security. It runs on your computer, looks at your cluster, and turns three answers into policies. [Kyverno](https://kyverno.io) decides what may start. [KubeArmor](https://kubearmor.io), if you have it, limits what apps can do once they run. Before the wizard changes anything, it shows which apps would be affected.

![The preview step](docs/preview.png)

**Status: first working version.** Every change is tested on two fresh single-node clusters: kind with Kyverno, and k3s with Kyverno and KubeArmor. It hasn't been tried on a large or multi-node cluster, so don't use it on production yet.

## The seven steps

| Step | What it really does |
|---|---|
| 1. Connect | Reads your apps, namespaces and installed tools |
| 2. Check | Tests your permissions and whether Kyverno and KubeArmor are ready |
| 3. Choose | Asks what the cluster is for, what to do about apps with problems, and whether to protect running apps |
| 4. Preview | Tests every app against the same rules Kyverno will use, and shows what KubeArmor would block or only watch |
| 5. Apply | Turns the policies on. Puts everything back if a step fails |
| 6. Prove it | Asks the cluster to accept seven kinds of dangerous pod, without creating any. If you agree, also tries real attacks inside your running apps |
| 7. Finish | Reports the measured results, and what wasn't tested |

## Try it

You need Go 1.27, `kubectl` access to a test cluster, and Kyverno 1.20. KubeArmor 1.7 is optional. Step 2 shows the install command for both.

```bash
go build -o ironkube-wizard .
```

```bash
kubectl apply -f demo/shop.yaml
```

```bash
./ironkube-wizard
```

Open the link it prints. `--context` and `--kubeconfig` choose another cluster.

## The rules for starting an app

| Rule | Development | Staging | Production |
|---|:-:|:-:|:-:|
| No privileged containers | ✓ | ✓ | ✓ |
| No access to the node's network or processes | ✓ | ✓ | ✓ |
| No access to the node's files | ✓ | ✓ | ✓ |
| Apps don't run as root | | ✓ | ✓ |
| Apps can't gain extra privileges | | ✓ | ✓ |
| Images use a fixed version | | ✓ | ✓ |
| Apps can't change their own files | | | ✓ |

## The limits for running apps

These need KubeArmor. The wizard writes one policy per app and limit.

| Limit | What it stops | The wizard only watches, and says why, when the app |
|---|---|---|
| Nobody opens a shell | `sh`, `bash` and others, in any folder. This includes `kubectl exec` with a shell | uses a shell in its start command, health checks or hooks, or hides its start command in the image |
| Nobody installs packages | `apt`, `apk`, `dnf` and others | uses one in its definition |
| Nothing runs from temporary folders | Programs in `/tmp`, `/var/tmp` and `/dev/shm` | starts from one |
| Nothing reads the app's Kubernetes credentials | Reading the service account token | has its own service account |

It also only watches if KubeArmor's log shows the app doing the thing already. Nobody can tell everything an app does from its settings, so for important apps:

1. Choose **Watch first**. Nothing is blocked.
2. Let the apps do their normal work for a few days, including any scheduled jobs.
3. Come back and choose **Block**. Whatever the apps were seen doing stays allowed.

KubeArmor's log only goes back as far as its relay pod has been running, so check that it hasn't restarted.

## Safety

- **The preview is binding.** If the cluster or your choices change after the preview, Apply refuses.
- **It only touches its own policies**, marked `app.kubernetes.io/managed-by=ironkube-wizard`. It never overwrites a policy someone else made.
- **Attack tests need a control.** A harmless pod must be accepted in the same namespace first. Otherwise the result is "Test not valid".
- **Attacks inside running apps need your click.** They run a few harmless commands in one pod per app: opening a shell, asking a package manager for its version, reading one character of a credential, and running a copy of `echo` from `/tmp`, which is then deleted. A refusal only counts as KubeArmor's if KubeArmor reported it.
- **It stays on your computer.** It listens on `127.0.0.1` only, needs the secret in the link, and loads nothing from the internet.

## Limits

- Kyverno must already be installed. The wizard shows the command but doesn't run it.
- **On Alpine and similar images, the shell can't be blocked.** It's part of BusyBox, the same program that runs most other commands. The test in step 6 says so. The other three limits do work there.
- KubeArmor covers a list of known attacks, not everything an attacker could do. A program with another name isn't recognised.
- KubeArmor can't protect apps whose pods have no labels. The preview marks them.
- KubeArmor's blocking is tested with the BPF method only. Its AppArmor method doesn't work on Kubernetes 1.37.3 or later yet ([kubernetes#143312](https://github.com/kubernetes/kubernetes/issues/143312)).
- Runtime tests cover the first container of each pod, and up to 20 apps at a time.
- The Nirmata agent isn't supported yet.
- The preview reads the pod settings in each app's definition. If another tool changes pods as they start, the real result can differ.
- Kyverno's rules cover pods as they are created or changed. Apps that are already running keep running.
- Undo works until you close the program. After that, step 1 can remove the wizard's policies.
- System namespaces are skipped: `kube-system`, `kube-public`, `kube-node-lease`, `kyverno`, `kubearmor` and `local-path-storage`.

## Development

```bash
go test ./...
```

These tests change the cluster they're given, so use a disposable one with Kyverno and the demo shop:

```bash
IRONKUBE_TEST_KUBECONFIG=/path/to/kubeconfig go test -tags cluster -count=1 ./internal/guard/
```

Set `IRONKUBE_TEST_KUBEARMOR=1` to include the runtime tests. This walks through the wizard in Chrome, on the cluster `kubectl` points at:

```bash
go build -o ironkube-wizard . && npm --prefix ui ci && npm --prefix ui run e2e
```

After changing the interface, rebuild its styles:

```bash
npm --prefix ui ci && npm --prefix ui run build
```

## License

[Apache 2.0](LICENSE). The bundled fonts keep their own license, the SIL Open Font License: [Inter](internal/web/static/inter-LICENSE.txt) and [JetBrains Mono](internal/web/static/jetbrains-mono-LICENSE.txt).
