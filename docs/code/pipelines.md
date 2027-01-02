[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › The pipeline

# The pipeline

The pipeline is in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml). [A second, small one](#releasing-a-version) makes the releases. It answers one question for every change: *does what we promise still hold on real clusters, with real tools?* Only if every answer is yes does it publish the watcher's image and [the browser demo](../demo.md).

- [The way of a change](#the-way-of-a-change)
- [What every cluster job does](#what-every-cluster-job-does)
- [The jobs](#the-jobs)
- [Jobs with several variants](#jobs-with-several-variants)
- [Which tests each job runs](#which-tests-each-job-runs)
- [Publishing](#publishing)
- [Releasing a version](#releasing-a-version)
- [Why you can trust it](#why-you-can-trust-it)
- [When a job fails](#when-a-job-fails)
- [Run a job yourself](#run-a-job-yourself)
- [Add a job](#add-a-job)

## The way of a change

```mermaid
flowchart LR
  P[Push to main,<br>or a pull request] --> U[unit]
  P --> N[node-tools]
  P --> D[demo]
  P --> S[systems]
  P --> K[packages]
  P --> C[25 jobs with<br>clusters of their own]
  U & N & D & S & K & C --> Q{All of them green?}
  Q -->|no| X[Nothing is published]
  Q -->|yes, and it's main| I[publish<br>image, signature, proofs] --> G[pages<br>the browser demo]
```

All jobs start at the same time, and none waits for another. A full run took 24 minutes on 29 December 2026, which is a little more than its slowest job.

**A new push stops the run before it,** because its result wouldn't matter any more.

**You can also start a run by hand,** with *Run workflow* on GitHub's page for the workflow. It does everything except publishing.

**A commit with `[skip ci]` in its message doesn't start a run, so no image is published for it.** The program looks for the watcher's image of exactly its own commit. So the newest commit on `main` should always be one with a full run. Otherwise whoever installs that commit can't start the watcher from the wizard.

## What every cluster job does

```mermaid
flowchart LR
  A[A new machine] --> B[A new cluster] --> C[Kyverno, and what<br>this job is about] --> D[Tests in Go:<br>apply, attack, still works?] --> E[The page in a browser,<br>in many jobs] --> F[Screenshots kept]
  D & E -.->|fails| G[Show what went wrong]
```

1. **A cluster of its own.** Most jobs use kind. `kubearmor`, `tetragon` and `size` use K3s directly on the machine: the first two need the machine's real kernel, and the last one needs its speed.
2. **Kyverno, installed with the command that the wizard shows.** Every job asks for it through `TestKyvernoCommand`, the same test that checks the chart is pinned. KubeArmor and Tetragon are installed in the same way. If a command that we show to people stops working, CI fails.
3. **The tools themselves,** installed the way their makers describe. [The scripts](repository.md#scripts) are in `demo`.
4. **Tests in Go.** [Each one](tests.md#real-clusters) applies a plan, attacks, and checks that the apps still work.
5. **The page.** [A real Chrome](repository.md#clicking-through-it) clicks through it, and asks the cluster what's true after each step.

Each job has a time limit. A cluster that hangs is a failure, and not something to wait for.

## The jobs

The minutes come from the run of 29 December 2026. Seven jobs run several times, each time with something different, such as `prometheus (nobody)` and `prometheus (a team)`. [Their variants](#jobs-with-several-variants) are below.

### Without a cluster

| Job | Minutes | What it does |
|---|---|---|
| `unit` | 3 | Formatting, `go vet`, `gitleaks` over the whole history, `golangci-lint` (errcheck, staticcheck, unused), ESLint on the browser code, and all fast tests with Go's race detector. It looks for known vulnerabilities in our own libraries. It also builds the styles and the diagrams again, and fails if they differ from what's in Git, or if a link in the documentation leads nowhere |
| `node-tools` | 1 | Downloads what the makers of Longhorn, Rook, MetalLB, Calico and others publish today, and checks that our rules wouldn't refuse it |
| `systems` | 5 | The fast tests on computers that people really use: Linux on ARM, a Mac and Windows. Then it opens the program there, with the pretend cluster of the browser demo |
| `packages` | 5 | Installs a version that nobody published with Homebrew and with Krew, on Linux and a Mac, and starts it each time |
| `demo` | 6 | Runs tests for real clusters against [the pretend one](demo.md), so that the browser demo doesn't promise what a real cluster wouldn't do. Then it builds the demo, and walks through it |

One vulnerability is let through by its number: cosign uses an old package that has no fixed version. Any other one fails the job.

### Starting and running apps

| Job | Minutes | What it does |
|---|---|---|
| `kyverno` | 19 | The broadest job. It runs *every* cluster test that needs nothing but Kyverno, with a registry of images that are signed in every way we support, or not at all. Vault and Notary's own tool sign some of them. Then it goes through all seven steps of the wizard, and runs the exported install script |
| `controller` | – | Deploys the actual observe-only controller image with a restricted service account and persistent state. Checks drift, readiness, Lease renewal and recovery from denied API access, lost leadership and a read-only state volume |
| `newest-kubernetes` | 17 | Every cluster test that needs nothing but Kyverno, and the whole wizard, on Kubernetes 1.38. A feature that Kubernetes still keeps off, for adding containers to a running pod, is switched on, so that our rules must cover it |
| `agents` | – | The real Agent Sandbox, with gVisor on the node. Code without a sandbox is refused, and code with one runs |
| `kubearmor` | 18 | The guards with KubeArmor, closing K3s' own namespaces, the watcher, and the whole wizard. Then KubeArmor gets too little time to start, so that it switches itself off, and DiamondKube has to notice. It stays on Kubernetes 1.37.2, because KubeArmor's AppArmor mode [doesn't work on 1.37.3 yet](https://github.com/kubernetes/kubernetes/issues/143312) |
| `tetragon` | 19 | The same with Tetragon, and what happens when it has no room for more policies. Also the fixes for weak apps, because a pod can't get users of its own on kind |

In the last two, a test opens a shell on purpose. DiamondKube would remember that, and then only watch that app's shell instead of refusing it. So the job makes the tool forget what it saw before the next test starts.

### The network

| Job | Minutes | What it does |
|---|---|---|
| `apps` | 8 | A rule for each app, and then the cluster's own namespaces: closed, everything restarted, and still working |
| `cilium` | 10 | Websites by name, changes that never open a closed cluster, the wizard, and whether what we say about connections is what happens |
| `calico` | 12 | A trial that refuses nothing, then one rule for the whole cluster, and the wizard |
| `linkerd` | 12 | The same questions for Linkerd, with its own kind of rules |
| `databases` | 9 | Real PostgreSQL, RabbitMQ and Kafka: closed app by app, and still able to replace a lost copy |
| `istio` | 20 and 14 | Once in ambient mode and once with sidecars: only encrypted calls from known callers, with Istio's own namespace closed as well |
| `egress` | 6 | One website for one app, through Istio's gateway |
| `visitors` | 5 to 8 | Six runs: Traefik, Envoy Gateway, Contour, Kong, and Istio's gateway in both modes. Visitors get in, and nobody gets around the gateway |
| `learn` | 12 and 14 | Learns from real traffic, once with Cilium in the cluster, and once with Calico from this computer. The watcher then has to tell about a refused stranger, once |

### Next to other tools

| Job | Minutes | What it does |
|---|---|---|
| `tools` | 3 | cert-manager and Vault, closed. They must still hand out certificates and secrets |
| `argo` | 4 | Argo CD, closed, must still deploy from a Git server. Then it puts back a rule of ours that somebody deleted |
| `prometheus` | 15 and 16 | The watcher with Prometheus and Alertmanager. Once the alerts lead to a team and once to nobody, and the program must notice the difference |
| `vulnerabilities` | 15 | Trivy finds an old image with holes that attackers use, and Kyverno refuses it. New images wait for their scan, and then start. It first checks who signed the scanner that we suggest |
| `kubescape` | 4 | The same with the other scanner that we can read |

### Larger pictures

| Job | Minutes | What it does |
|---|---|---|
| `ask` | 2 | Compares permissions with a real audit log, finds out whether secrets are encrypted, and lets a hostile stand-in for a language model answer |
| `nodes` | 11 and 14 | Stops nodes, upgrades and adds some, while apps call each other and attacks go on. Once with kind's own network and once with Calico |
| `size` | 7 | 2,000 apps on 200 pretend nodes. It fails if something takes much longer than it should |
| `old-policies` | 6 | Compares old Kyverno policies with their new ones in both versions of Kyverno. Then it upgrades Kyverno from 1.19 to 1.20 in a cluster that has some, sees that nothing blocks any more, and lets DiamondKube replace them |
| `clusters` | 3 | Three clusters: a weak one, a better one, and one that's switched off. The weakest must come first, and the dead one may not hold up the rest |

## Jobs with several variants

GitHub shows each variant as a job of its own, with its name in brackets. If one of them fails, the others go on. So you see whether the problem is ours or only shows up with one tool.

### systems: other computers

| Variant | What it is |
|---|---|
| `systems (ubuntu-24.04-arm)` | Linux on an ARM processor |
| `systems (macos-15)` | A Mac with Apple's processor |
| `systems (windows-2025)` | Windows on Intel or AMD |

These machines can't run a cluster for us. So this only shows that the program itself works there. What it does in a cluster doesn't depend on your computer.

### packages: Homebrew and Krew

| Variant | What it is |
|---|---|
| `packages (ubuntu-24.04)` | Linux on Intel or AMD |
| `packages (macos-15)` | A Mac with Apple's processor, which is where most people use Homebrew |

The version that it installs exists only on that machine. So a mistake in the two files shows up here, and not after a release.

### prometheus: does anyone hear the alarm?

The watcher can tell you that something is wrong. But who tells you that *the watcher* stopped? Prometheus can, if its alerts lead to a person. The usual Alertmanager often sends them to an empty receiver, and nobody notices. So both cases have the same receiver called `team`, and only differ in the route:

| Variant | Where the alerts go | What the program must say |
|---|---|---|
| `prometheus (nobody)` | To the empty receiver. `team` exists, but no route leads to it | "Your Alertmanager sends its alert to nobody." Watching stays at the second level, and it says how to fix that |
| `prometheus (a team)` | To `team` | Watching is at zero trust, the highest level |

The mistake to catch is a program that sees a receiver called `team`, and believes that somebody listens.

Everything else is the same in both. The watcher starts from the wizard and sends its messages to a stand-in for Slack. Someone deletes a rule, and exactly one message arrives. Prometheus must be able to read the watcher although everything is closed. Then the job stops the watcher, and Prometheus must notice.

### linkerd: the other mesh

Linkerd has rules of another kind, so it gets a job of its own. The shop joins the mesh, the wizard turns its rules on at each level, and the job checks what every caller gets. It includes a database that speaks first, as MySQL does, because that's what a wrong rule breaks.

### databases: what an operator does weeks later

A database that's closed too far works at first. It fails when a copy is lost, and the new one can't get the data. So the job closes everything and then takes a copy away from each database: PostgreSQL loses one with its disk, gets a new one, and then has to switch to it. RabbitMQ loses a node, and Kafka its broker. The operators have to repair that behind the rules, while a stranger still gets no answer.

### istio: two ways to build the mesh

| Variant | How Istio works there | What only this one does |
|---|---|---|
| `istio (ambient)` | One program on each node encrypts for all of its apps | Changes the setup of a closed cluster while someone keeps attacking, and goes through the wizard in a browser |
| `istio (sidecar)` | Each app gets a proxy into its own pod, which only comes with a new pod | Nothing more. It's there because a refused call looks different: a proxy that gets no encryption answers with an error of its own |

Both attack the same rules, and close and restart Istio's own namespace.

### visitors: six ways in

The test is the same for all six. At first, nobody gets in. Then one name leads to one port of one app. Another name, another port, and the direct way around the gateway must stay closed. At the end, taking the permission away closes it again.

| Variant | What lets visitors in | Why it's a case of its own |
|---|---|---|
| `visitors (traefik)` | Traefik, twice: as an Ingress controller and as a gateway | The two ways are set up with different objects |
| `visitors (envoy)` | Envoy Gateway | It keeps the pods of every gateway in its own namespace, far from the gateway itself |
| `visitors (contour)` | Contour, as an Ingress controller | The program that decides and the one that passes calls on are different pods |
| `visitors (kong)` | Kong, as an Ingress controller | The same, and with a proxy of its own |
| `visitors (ambient)` | Istio's gateway, and the shop is in the mesh | Istio's rules must allow the gateway too, and not only the network's |
| `visitors (sidecar)` | Istio's gateway, with proxies in the shop's pods | The same, where each pod checks for itself |

### learn: two sources of real traffic

| Variant | Who listens | What's different |
|---|---|---|
| `learn (cilium)` | A small program in the cluster, which reads from Cilium's Hubble | It hears the *names* of places outside the cluster, and that they're refused later. The watcher in the cluster must hear Cilium too. The job also stops the learner, keeps what it learned, and then makes it forget |
| `learn (calico)` | DiamondKube on this computer, which reads from Calico's Whisker | Calico only says *that* an app connects outside, and not where. The page must say so, instead of guessing |

Both must hear a connection that no setting mentions, and a job that only runs for a second. They must also say which job hasn't run yet, and which app they heard nothing of.

### nodes: two networks that break differently

| Variant | Network | Why it's a case of its own |
|---|---|---|
| `nodes (kind's own)` | The simple one that comes with kind | The ordinary network rules of Kubernetes |
| `nodes (calico)` | Calico | Its rules pass through programs that run in the cluster too. When their node dies, they have to move first |

Both have three nodes for Kubernetes and three for apps. And both go through the same six events, while a stranger tries to get in all the time:

1. Kubernetes gets another address.
2. A node is upgraded: its pods move, and it's replaced.
3. A node dies without a word.
4. Kyverno is upgraded.
5. Kyverno crashes, and can't come back.
6. Someone switches Kyverno off.

## Which tests each job runs

To find what a red job was doing, look for its test in this table. [The page about the tests](tests.md) explains the files that they're in.

| Job | Tests in Go | In a browser |
|---|---|---|
| `unit` | All that need no cluster. `TestReachIsFast` has a step of its own | |
| `systems` | All that need no cluster | |
| `packages` | None. [`release/try-packages.sh`](../../release/try-packages.sh) says what it checks | |
| `node-tools` | `TestPublishedToolsPass` | |
| `demo` | 21 that are made for real clusters. [`demo/pretend.sh`](../../demo/pretend.sh) lists them | `e2e`, `e2e-apps`, `e2e-ask`, `e2e-demo` |
| `kyverno` | `TestKyvernoCommand`, All that need nothing but Kyverno | `e2e` |
| `controller` | `TestKyvernoCommand`, then [the deployment and recovery smoke test](../../demo/controller-smoke.sh) | |
| `newest-kubernetes` | `TestKyvernoCommand`, All that need nothing but Kyverno | `e2e` |
| `agents` | `TestKyvernoCommand`, `TestAgentsOnTheCluster` | |
| `kubearmor` | `TestKyvernoCommand`, `TestRuntime`, `TestSystemOnTheCluster`, `TestWatch`, `TestKubeArmorQuits` | `e2e`, `e2e-watch` |
| `tetragon` | `TestKyvernoCommand`, `TestFixes`, `TestRuntime`, `TestTetragon`, `TestSystemOnTheCluster`, `TestWatch` | `e2e`, `e2e-watch` |
| `apps` | `TestKyvernoCommand`, `TestAppByAppOnTheCluster`, `TestNameServersOnTheCluster`, `TestSystemOnTheCluster` | `e2e-apps` |
| `cilium` | `TestKyvernoCommand`, `TestCiliumOnTheCluster`, `TestChangesStayClosed`, `TestNameServersOnTheCluster`, `TestVerdictsOnTheCluster` | `e2e` |
| `calico` | `TestKyvernoCommand`, `TestCalicoOnTheCluster`, `TestChangesStayClosed`, `TestNameServersOnTheCluster`, `TestVerdictsOnTheCluster` | `e2e` |
| `linkerd` | `TestKyvernoCommand`, `TestLinkerdOnTheCluster`, `TestVerdictsOnTheCluster` | |
| `databases` | `TestKyvernoCommand`, `TestDatabasesOnTheCluster` | `e2e-infra` |
| `istio` | `TestKyvernoCommand`, `TestIstioOnTheCluster`, `TestChangesStayClosed`, `TestVerdictsOnTheCluster`, `TestSystemOnTheCluster` | `e2e`, only in ambient mode |
| `egress` | `TestKyvernoCommand`, `TestEgressOnTheCluster` | |
| `visitors` | `TestKyvernoCommand`, `TestWaysOnTheCluster` | |
| `learn` | `TestKyvernoCommand` | `e2e-learn` |
| `tools` | `TestKyvernoCommand`, `TestToolsKeepWorking` | |
| `argo` | `TestKyvernoCommand`, `TestArgoOnTheCluster` | |
| `prometheus` | `TestKyvernoCommand` | `e2e-watch` |
| `vulnerabilities` | `TestKyvernoCommand`, `TestScannerCommand`, `TestExploited`, `TestScansGoOn`, `TestScanFirstOnTheCluster` | `e2e-holes` |
| `kubescape` | `TestKyvernoCommand`, `TestExploited` | |
| `ask` | `TestKyvernoCommand`, `TestRightsOnTheCluster`, `TestAtRestOnTheCluster` | `e2e-ask` |
| `nodes` | `TestKyvernoCommand`, `TestNodesComeAndGo` | |
| `size` | `TestKyvernoCommand`, `TestSize` | |
| `old-policies` | `TestCorpus`, `TestBothVersions`, `TestRetiredOnTheCluster` | |
| `clusters` | `TestKyvernoCommand`, None: it runs `diamondkube clusters`, and checks the answer | |

A name stands for every test that starts with it. `e2e` goes through the whole wizard, and the others through one part of the page. They're in [the folder `ui`](repository.md#clicking-through-it).

## Publishing

`publish` only runs for `main`, and only after every other job was green. It builds the program for two kinds of processors, puts it into an image without a shell, and pushes it to `ghcr.io/cyberpunk042/diamondkube`. The tag is the start of the commit's number.

Then it does for our image [what we ask of others](../signatures.md#what-else-they-must-prove): GitHub states how it was built, and Trivy lists what's inside. Last, `TestOurOwnImage` checks it with the same code as step 4 of the wizard, as an image that must come from `main`.

Then it signs the image as this workflow, without any key that could be stolen. Right after that it verifies the signature, exactly as you can:

```bash
cosign verify ghcr.io/cyberpunk042/diamondkube:COMMIT --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity https://github.com/cyberpunk042/diamondkube/.github/workflows/ci.yml@refs/heads/main
```

Replace `COMMIT` with the first 12 characters of the commit.

After that, `pages` puts [the browser demo](../demo.md) on [the project's page](https://cyberpunk042.github.io/diamondkube/). It's exactly what the job `demo` built and tested. GitHub Pages has to be turned on first, by the owner: *Settings*, *Pages*, *Source: GitHub Actions*. Until then, the job leaves a warning and publishes nothing.

## Releasing a version

```mermaid
flowchart LR
  Y[You: Run workflow,<br>with a version] --> B[build<br>is CI green? six archives] --> T[try<br>opens four of them] --> P[publish<br>sign, tag, release] --> G[go install<br>gets the same version] --> H[packages, installed<br>Homebrew and Krew]
```

[`.github/workflows/release.yml`](../../.github/workflows/release.yml) only runs when a person starts it.

1. **`build`** refuses if CI hasn't passed for the newest commit of `main`, if the version exists, or if [the changelog](../../CHANGELOG.md) says nothing about it. Then it builds the archives, each with the licenses of everything inside.
2. **`try`** unpacks exactly these files on Linux, a Mac and Windows, and opens the program there with a pretend cluster.
3. **`publish`** signs the list of checksums, gives the watcher's image the version as a second name, and makes the release. At the end it installs the version with Go, like you would.
4. **`packages`** writes [`Formula/diamondkube.rb`](../../Formula/diamondkube.rb) for Homebrew and [`plugins/diamondkube.yaml`](../../plugins/diamondkube.yaml) for Krew, and adds them to `main`. They name the checksums of the archives, so they can't exist any earlier. A version that's only to try, such as `v0.4.0-rc.1`, is left out.
5. **`installed`** follows our guide with both, from the real addresses.

**After a release, `main` has a commit that CI hasn't seen,** because GitHub starts no pipeline for what a pipeline pushes. The next release waits for a green run of a newer commit anyway. Fetch `main` before you go on working.

**The tag comes last.** Usually, a tag starts the release. If something then fails, a broken version already exists, and Go's servers keep it forever. Here, a version that fails never existed.

**The image isn't built again.** It's the one that CI tested and signed for the same commit. Only its name is new.

## Why you can trust it

- **Few rights.** The pipeline may only read this repository. Only `publish` may also write packages and sign, and only `pages` may change the project's page. In a release, `packages` may write to `main`, for the two files of Homebrew and Krew. No other job sees these permissions.
- **The actions don't move.** Each one is named by its exact commit, because someone could move a version tag to other code. Istio and Kwok are checked against a checksum. gitleaks is a checksum-pinned binary, not an action.
- **No secrets.** There's no password or key stored for the pipeline. A pull request from a stranger can't steal what isn't there.
- **The checkout keeps no credentials,** so nothing that runs later can push to the repository.
- **What's fixed to a version, and what isn't.** Most tools are, so a job only changes when we change it. There are exceptions:
  - KubeArmor comes in its newest version, because that's what people get from the command that we show them. Kyverno is the exception: it is pinned to the chart we tested, so a new Kyverno release is a deliberate change here, not a surprise in every job at once.
  - Kubescape and some of the tools that `node-tools` downloads are also the newest ones.
  - The kind nodes are pinned to `kindest/node:v1.37.0`, and `govulncheck` to v1.11.0.

  Because of these, a job can fail although nobody changed our code. That's wanted: we should hear about it before our users do.

## When a job fails

1. **Open the step "Show what went wrong".** Each cluster job ends with it if something failed. It prints the pods, the policies, and the logs of the tools that this job is about.
2. **Look at the screenshots.** Jobs with a browser keep them, also when they fail. They're at the bottom of the run's page, under names like `screens-kyverno`.
3. **Ask which half failed.** "The attack worked" means that protection is missing. "The app stopped working" means that there's too much of it. Both are real failures.
4. **Don't just run it again.** A test that fails now and then usually found something: a moment in which a rule wasn't there yet, or a message that came too early. Several bugs were found in exactly this way.

## Run a job yourself

Every step is a command that also works on your computer. This is the job `apps`, for example. It needs Docker, kind, Helm and Go:

```bash
kind create cluster --name diamondkube --kubeconfig ./test-kubeconfig
```

```bash
export KUBECONFIG=$PWD/test-kubeconfig
```

```bash
helm install kyverno oci://ghcr.io/kyverno/charts/kyverno --version 3.10.0 --namespace kyverno --create-namespace --wait && kubectl apply -f demo/shop.yaml
```

```bash
DIAMONDKUBE_TEST_KUBECONFIG=$KUBECONFIG go test -tags cluster -count=1 -v -run TestAppByAppOnTheCluster ./internal/guard/
```

These tests change the cluster that they get. The first two commands make sure that it's a new one, and not yours. [Development](../development.md) lists the settings for the others.

## Add a job

1. Write the test first, and see it pass on a cluster of your own.
2. Copy the job that's most like yours, and keep "Show what went wrong". You'll need it.
3. Add the job to `needs` of `publish`. Otherwise an image could come out although your test failed.
4. Explain it on this page, with each of its variants and tests.

[A test](../../docs_test.go) fails if you forget one of the last two.
