# IronKube-Wizard

[![CI](https://github.com/cyberpunk042/ironkube-wizard/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberpunk042/ironkube-wizard/actions/workflows/ci.yml)

A guided setup for Kubernetes security. It runs on your computer, looks at your cluster, and turns two answers into Kyverno policies. Before it changes anything, it shows which apps would be affected.

![The preview step](docs/preview.png)

**Status: first working version.** Every change is tested on a fresh single-node kind cluster with Kyverno. It hasn't been tried on a large or multi-node cluster, so don't use it on production yet.

## The seven steps

| Step | What it really does |
|---|---|
| 1. Connect | Reads your apps, namespaces and installed tools |
| 2. Check | Tests your permissions and whether Kyverno is ready |
| 3. Choose | Asks what the cluster is for, and how strict to be |
| 4. Preview | Tests every app against the same rules Kyverno will use |
| 5. Apply | Turns the policies on. Puts everything back if a step fails |
| 6. Prove it | Asks the cluster to accept seven kinds of dangerous pod, without creating any |
| 7. Finish | Reports the measured results, and what wasn't tested |

## Try it

You need Go 1.27, `kubectl` access to a test cluster, and Kyverno 1.20.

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

## The rules

| Rule | Development | Staging | Production |
|---|:-:|:-:|:-:|
| No privileged containers | ✓ | ✓ | ✓ |
| No access to the node's network or processes | ✓ | ✓ | ✓ |
| No access to the node's files | ✓ | ✓ | ✓ |
| Apps don't run as root | | ✓ | ✓ |
| Apps can't gain extra privileges | | ✓ | ✓ |
| Images use a fixed version | | ✓ | ✓ |
| Apps can't change their own files | | | ✓ |

## Safety

- **The preview is binding.** If the cluster or your choices change after the preview, Apply refuses.
- **It only touches its own policies**, marked `app.kubernetes.io/managed-by=ironkube-wizard`. It never overwrites a policy someone else made.
- **Attack tests need a control.** A harmless pod must be accepted in the same namespace first. Otherwise the result is "Test not valid".
- **It stays on your computer.** It listens on `127.0.0.1` only, needs the secret in the link, and loads nothing from the internet.

## Limits

- Kyverno must already be installed. The wizard shows the command but doesn't run it.
- KubeArmor and the Nirmata agent aren't supported yet, so nothing inside a running container is controlled or tested.
- The preview reads the pod settings in each app's definition. If another tool changes pods as they start, the real result can differ.
- Kyverno's rules cover pods as they are created or changed. Apps that are already running keep running.
- Undo works until you close the program. After that, step 1 can remove the wizard's policies.
- System namespaces are skipped: `kube-system`, `kube-public`, `kube-node-lease`, `kyverno` and `kubearmor`.

## Development

```bash
go test ./...
```

These tests change the cluster they're given, so use a disposable one with Kyverno and the demo shop:

```bash
IRONKUBE_TEST_KUBECONFIG=/path/to/kubeconfig go test -tags cluster -count=1 ./internal/guard/
```

After changing the interface, rebuild its styles:

```bash
npm --prefix ui ci && npm --prefix ui run build
```
