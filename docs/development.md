[DiamondKube](../README.md#guides) › Development

# Development

The Go tests need only Go. The browser tests below need Node.js (the `npm --prefix ui …` commands) and Chrome.

```bash
go test ./...
```

New to the code? [Inside the code](code.md) shows the way.

These tests change the cluster they're given, so use a disposable one with Kyverno and the demo shop:

```bash
DIAMONDKUBE_TEST_KUBECONFIG=/path/to/kubeconfig go test -tags cluster -count=1 ./internal/guard/
```

Set `DIAMONDKUBE_TEST_CHART` to the YAML of Kyverno's policy chart, as [CI does](../.github/workflows/ci.yml), to test that DiamondKube recognises it. Set `DIAMONDKUBE_TEST_RUNTIME` to `KubeArmor` or `Tetragon` to include the runtime tests, `DIAMONDKUBE_TEST_GITHUB=1` to check public images that GitHub Actions signed and described, and `DIAMONDKUBE_TEST_TOOLS=1` after running `demo/tools.sh`, which installs cert-manager and Vault. If your cluster can't download from Docker Hub, set `DIAMONDKUBE_TEST_LATEST` to a copy of BusyBox tagged `latest`. The signature tests need a registry you can throw away. This fills it, and needs `crane`, `cosign` and `notation`. With `VAULT_ADDR` and `VAULT_TOKEN`, it also signs with a key in that Vault:

```bash
demo/sign.sh REGISTRY /path/to/keys
```

Then set `DIAMONDKUBE_TEST_REGISTRY` to the registry and `DIAMONDKUBE_TEST_KEYS` to that folder. `go test -run TestSignersAndProofs ./internal/guard` then checks every signer without a cluster. This walks through the wizard in Chrome, on the cluster `kubectl` points at:

```bash
go build -o diamondkube . && npm --prefix ui ci && npm --prefix ui run e2e
```

`npm --prefix ui run e2e-holes` walks from a known vulnerability to a cluster that refuses it. It needs `demo/old-image.yaml`, a scanner and the watcher's image. To test the same without a browser, set `DIAMONDKUBE_TEST_SCANNER` to `Trivy Operator` or `Kubescape`. Before a release, `internal/guard/kev.sh` updates the built-in list.

`npm --prefix ui run e2e-ask` walks through the questions, with a stand-in for the model that works for an attacker. It also reads an audit log. To compare with a real one, set `DIAMONDKUBE_TEST_AUDIT` to a command that prints it; `demo/audited.sh` and `demo/audited-kind.yaml` make a cluster that has one and encrypts its secrets. To ask a real model on your computer, set `DIAMONDKUBE_TEST_LLM` to its address, `DIAMONDKUBE_TEST_FACTS` to a file with facts, `DIAMONDKUBE_TEST_QUESTIONS` to your questions with `|` in between, and run `go test -v -run TestRealModel ./internal/assist`.

`npm --prefix ui run e2e-apps` walks through "App by app", with an app whose only connection is kept in a Secret.

`npm --prefix ui run e2e-learn` walks through [learning](learning.md). It needs `demo/cilium.sh` or `demo/calico.sh`, and for Cilium an image in the cluster, with its name in `DIAMONDKUBE_IMAGE`. After changing `internal/traffic/hubble/hubble.proto`, run `generate.sh` next to it.

`npm --prefix ui run e2e-watch` walks through the watcher in the same way. It needs the watcher's image in the cluster, with its name in `DIAMONDKUBE_IMAGE`.

Two tests need a cluster of their own:

- **Nodes that stop.** Make it with `kind create cluster --name diamondkube --config demo/nodes-kind.yaml`, install Kyverno, and set `DIAMONDKUBE_TEST_NODES=1` for `-run TestNodesComeAndGo`. It stops the cluster's nodes with Docker.
- **2,000 apps.** `demo/size.sh` adds them to a cluster that you can throw away. Then set `DIAMONDKUBE_TEST_SIZE=1` for `-run TestSize`. It fails when something takes much longer than it should. Run it only on the CI-pinned stack: k3s v1.37.2 (the version CI installs) with kwok v0.8.0. Do not try it on a newer k3s or a plain kind cluster. kwok v0.8.0 is the fake kubelet that makes 200 nodes and 6,000 pods cheap, and it is the fragile part: on k3s v1.37.4 it writes two same-family IPs into `status.podIPs`, which modern Kubernetes rejects, so pods never become Ready and the test stalls. At larger scale its single controller loop also starves, node heartbeats go stale, and the real node-lifecycle controller marks nodes NotReady, which flips pod Ready to False even though nothing is wrong with the apps. The same kwok works fine at about 10 to 20 nodes, so the ceiling is kwok's throughput, not the cluster or the test. If you must run it off CI, rebuild the CI stack exactly (k3s v1.37.2, `--disable=traefik,metrics-server --disable-network-policy`, the same kube-api-qps/burst flags and `node-monitor-grace-period=1h` from the `size` job in `.github/workflows/ci.yml`) rather than improvising a different cluster.

After changing the interface, rebuild its styles:

```bash
npm --prefix ui ci && npm --prefix ui run build
```

## The browser demo

This builds [the demo](demo.md) into a folder, and walks through it in Chrome. It needs no cluster.

```bash
cmd/demo/build.sh ./dist/site && npm --prefix ui ci && npm --prefix ui run e2e-demo dist/site
```

To look at it yourself, serve that folder with any web server, and open the page that it names. A browser doesn't start it from a file.

```bash
python3 -m http.server --directory dist/site 8099
```

Its pretend cluster also works with `kubectl` and with the ordinary program. This starts it, and says how to connect:

```bash
go run ./cmd/demo
```

After changing the pretend cluster, see that tests for real ones still pass on it. That takes about two minutes, and needs `kubectl`:

```bash
demo/pretend.sh
```

## A release

[`release.yml`](../.github/workflows/release.yml) does everything. Write the new part of [the changelog](../CHANGELOG.md), push it to `main`, and wait until CI is green. Then start the workflow *Release* on GitHub, with the version. [What it does](code/pipelines.md#releasing-a-version).

To try a program that you built, on a pretend cluster:

```bash
go build -o diamondkube . && release/try.sh diamondkube
```

## The documentation

The diagrams are drawn by `ui/diagrams.js`, each in a light and a dark version. After changing it, run this. CI fails if the files don't match, or if a link in the documentation leads nowhere.

```bash
node ui/diagrams.js && node ui/links.js
```

The screenshots in [the walkthrough](walkthrough.md) come from `ui/capture.js`. It really does what the page says, on a cluster with Kyverno, Cilium, Istio in ambient mode, Trivy Operator and Traefik, and undoes it at the end.

```bash
go build -o diamondkube . && node ui/capture.js
```
