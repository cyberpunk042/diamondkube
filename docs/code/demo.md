[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › The browser demo

# The browser demo

[The demo](../demo.md) is the real program in a web page, with a pretend cluster next to it. This page explains its files.

- [Three ideas](#three-ideas)
- [The pretend cluster](#the-pretend-cluster)
- [In the browser](#in-the-browser)
- [Change it](#change-it)

## Three ideas

1. **The program isn't changed for the demo.** We don't rebuild the page with made-up answers. The Go code is compiled for the browser, and connects to something that speaks the Kubernetes API. Only [three small files](reading.md#the-way-in) and [one of the assistant](packages.md#claudego) differ, for things that a web page can't do.
2. **The rules decide, not a script.** Nobody wrote down that "attack 3 is stopped". The pretend cluster reads the policies that are on, and works out the answer. So a wrong policy fails here too.
3. **Tests for real clusters have to pass.** [They run against the pretend one](tests.md#the-pretend-cluster) on every change.

```mermaid
sequenceDiagram
  participant Page as The page
  participant D as demo.js
  participant W as worker.js
  participant K as DiamondKube
  participant P as The pretend cluster
  Page->>D: fetch("api/plan")
  D->>W: a message
  W->>K: demoAsk
  K->>P: GET /apis/apps/v1/deployments
  P-->>K: JSON
  K-->>W: the answer, in pieces
  W-->>D: messages
  D-->>Page: a Response
```

## The pretend cluster

Package `internal/play`. It's an ordinary HTTP handler, so it also works outside a browser, with `kubectl` too.

### doc.go

[`internal/play/doc.go`](../../internal/play/doc.go)

The guide: what each file does, and what the package doesn't claim.

### api.go

[`internal/play/api.go`](../../internal/play/api.go)

The Kubernetes API. `ServeHTTP()` takes a request, `route()` finds what it's about, and `answer()` does it. It knows what DiamondKube and `kubectl` need: lists, changes, four kinds of patches, dry runs, watching, logs, and programs in a pod.

**Good to know:** DiamondKube sends some requests in Kubernetes' own binary form instead of JSON. `read()` understands both. The pretend API also reserves Lease names atomically and checks UID and resource-version deletion preconditions so mutation locking runs unchanged in the demo.

### store.go

[`internal/play/store.go`](../../internal/play/store.go)

What the cluster holds. Every object is a nested map, as in JSON, so nothing gets lost that we don't know. `fill()` adds what Kubernetes adds by itself, such as the default port protocol. Without it, a policy would see something else than on a real cluster.

`New()` makes the demo's cluster, and `With()` one with other apps.

### admission.go

[`internal/play/admission.go`](../../internal/play/admission.go)

What happens between a request and the store. `admit()` asks Kubernetes' own pod security levels first, and then every Kyverno policy. `judge()` evaluates one policy in CEL, the language that these policies are written in. `generate()` makes what a policy adds to each new namespace, and `mutate()` what a policy changes in a new pod.

**Good to know:** like Kyverno, `podIn()` also applies a rule for pods to a Deployment that would create them. So a refusal comes when you change the Deployment, and not silently later.

### rights.go

[`internal/play/rights.go`](../../internal/play/rights.go)

Who may do what, from the roles and bindings that exist. The demo's own user may do everything. This is for questions such as "what could an attacker do with this app's account?"

### pods.go

[`internal/play/pods.go`](../../internal/play/pods.go)

What Kubernetes' controllers do. `settle()` brings everything up to now, whenever someone asks. Nothing runs in the background. A Deployment gets its pods, a new pod is ready after a second, and an update goes step by step. A pod with a scheduling gate waits without a node, until someone takes the gate off.

If a policy refuses a pod, the Deployment keeps waiting, and there's an event that says why. DiamondKube looks for exactly that.

### network.go

[`internal/play/network.go`](../../internal/play/network.go)

`reaches()` decides whether one pod can connect to another address, by the network policies that are on: out of the one, and into the other. `whoAnswers()` first finds out who's behind an address.

### shell.go

[`internal/play/shell.go`](../../internal/play/shell.go)

Programs in containers. `run()` knows what each image has, and plays the few programs that DiamondKube and its attacks use. `armor()` is KubeArmor: it refuses what a policy forbids, and writes the alert. `exec()` answers `kubectl exec` over a WebSocket, and `localOrigin()` only lets a page from this computer open it.

**Good to know:** an image without a shell has none here either. Then an attack is "not testable", as on a real cluster.

### commands.go

[`internal/play/commands.go`](../../internal/play/commands.go)

DiamondKube shows commands to run in a terminal. `Run()` carries out those that a visitor of the demo needs: putting a fix to use, and installing Kyverno's standard policies. It knows their exact form, and refuses everything else.

### cluster.yaml

[`internal/play/cluster.yaml`](../../internal/play/cluster.yaml)

The cluster itself: three nodes, Kyverno, KubeArmor, Calico, and the usual roles.

### shop.yaml

[`internal/play/shop.yaml`](../../internal/play/shop.yaml)

The apps, with their weak spots, and what Trivy found in them. Each app is there to show something, and a comment says what.

### standard.yaml

[`internal/play/standard.yaml`](../../internal/play/standard.yaml)

Kyverno's standard policies, made from the chart in its repository. The comment at the top says how, and what was changed.

## In the browser

Everything is in `cmd/demo`.

### main_js.go

[`cmd/demo/main_js.go`](../../cmd/demo/main_js.go)

The program of the demo. `start()` makes the pretend cluster, writes a kubeconfig for it, and starts DiamondKube's usual server. No port is opened. The page's questions arrive through a function called `demoAsk`, and the answers go back piece by piece, so that you see each step while it happens.

### main.go

[`cmd/demo/main.go`](../../cmd/demo/main.go)

The same cluster for your terminal: `go run ./cmd/demo` serves it on your computer. The tests use it, with `-apps` for another set of apps.

### build.sh

[`cmd/demo/build.sh`](../../cmd/demo/build.sh)

Builds the folder that goes to GitHub Pages. It takes DiamondKube's page as it is, and adds one script and the browser's rules for what the page may do. The version in each address makes sure that nobody gets a new page with an old program.

### page/demo.js

[`cmd/demo/page/demo.js`](../../cmd/demo/page/demo.js)

Sits between the page and the program. It takes over `fetch` for the page's own questions, shows the loading screen and the bar at the top, and adds the button *Run it in the demo*. It hides *Save on this computer*, because that would mean the pretend one.

**Good to know:** what needs the internet is refused right here, before anything is sent to the program. So nobody types a key for nothing.

### page/worker.js

[`cmd/demo/page/worker.js`](../../cmd/demo/page/worker.js)

Loads the program and runs it in the background, so the page never freezes. After that, it takes the way to the internet away from the program.

### page/files.js

[`cmd/demo/page/files.js`](../../cmd/demo/page/files.js)

Files in memory. Go in a browser asks for files the way it would ask Node.js. This answers.

### page/clock.js

[`cmd/demo/page/clock.js`](../../cmd/demo/page/clock.js)

A clock that hurries. When the program waits 40 seconds to see whether your apps still work, it wakes up after four, and the clock says that 40 went by.

## Change it

- **Something new in DiamondKube** is in the demo by itself. If it asks the cluster for something that the pretend one doesn't know, the answer is "not found", as from a real cluster without that tool.
- **A new attack** may need a program in `shell.go`. An unknown program answers like one that isn't in the image.
- **Another app in the shop** goes into `shop.yaml`. `TestDemoCluster` counts them.
- **Then run** `demo/pretend.sh`, and [walk through the demo](../development.md#the-browser-demo).
