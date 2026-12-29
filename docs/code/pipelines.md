[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › The pipeline

# The pipeline

There's one pipeline, in [`.github/workflows/ci.yml`](../../.github/workflows/ci.yml). It answers one question for every change: *does what we promise still hold on real clusters, with real tools?* Only if every answer is yes does it publish the watcher's image.

- [The way of a change](#the-way-of-a-change)
- [What every cluster job does](#what-every-cluster-job-does)
- [The jobs](#the-jobs)
- [Publishing](#publishing)
- [Why you can trust it](#why-you-can-trust-it)
- [When a job fails](#when-a-job-fails)
- [Run a job yourself](#run-a-job-yourself)
- [Add a job](#add-a-job)

## The way of a change

```mermaid
flowchart LR
  P[Push to main,<br>or a pull request] --> U[unit]
  P --> N[node-tools]
  P --> C[19 jobs with<br>clusters of their own]
  U & N & C --> Q{All of them green?}
  Q -->|no| X[Nothing is published]
  Q -->|yes, and it's main| I[publish<br>image, signature]
```

All jobs start at the same time, and none waits for another. A full run took 24 minutes on 29 December 2026, which is a little more than its slowest job.

**A new push stops the run before it,** because its result wouldn't matter any more.

**A commit with `[skip ci]` in its message doesn't start a run, so no image is published for it.** The program looks for the watcher's image of exactly its own commit. So the newest commit on `main` should always be one with a full run. Otherwise whoever installs that commit can't start the watcher from the wizard.

## What every cluster job does

```mermaid
flowchart LR
  A[A new machine] --> B[A new cluster] --> C[Kyverno, and what<br>this job is about] --> D[Tests in Go:<br>apply, attack, still works?] --> E[The page in a browser,<br>in many jobs] --> F[Screenshots kept]
  D & E -.->|fails| G[Show what went wrong]
```

1. **A cluster of its own.** Most jobs use kind. `kubearmor`, `tetragon` and `size` use K3s directly on the machine: the first two need the machine's real kernel, and the last one needs its speed.
2. **Kyverno, installed with the command that the wizard shows.** The job reads that command out of the Go code. KubeArmor, Tetragon and the scanner are installed in the same way. If a command that we show to people stops working, CI fails.
3. **The tools themselves,** installed the way their makers describe. [The scripts](repository.md#scripts) are in `demo`.
4. **Tests in Go.** [Each one](tests.md#real-clusters) applies a plan, attacks, and checks that the apps still work.
5. **The page.** [A real Chrome](repository.md#clicking-through-it) clicks through it, and asks the cluster what's true after each step.

Each job has a time limit. A cluster that hangs is a failure, and not something to wait for.

## The jobs

The minutes come from the run of 29 December 2026.

### Without a cluster

| Job | Minutes | What it does |
|---|---|---|
| `unit` | 3 | Formatting, `go vet`, and all fast tests with Go's race detector. It looks for known vulnerabilities in our own libraries. It also builds the styles and the diagrams again, and fails if they differ from what's in Git, or if a link in the documentation leads nowhere |
| `node-tools` | 1 | Downloads what the makers of Longhorn, Rook, MetalLB, Calico and others publish today, and checks that our rules wouldn't refuse it |

One vulnerability is let through by its number: cosign uses an old package that has no fixed version. Any other one fails the job.

### Starting and running apps

| Job | Minutes | What it does |
|---|---|---|
| `kyverno` | 19 | The broadest job. It runs *every* cluster test that needs nothing but Kyverno, with a registry of signed and unsigned images. Then it goes through all seven steps of the wizard, and runs the exported install script |
| `kubearmor` | 18 | The guards with KubeArmor, closing K3s' own namespaces, the watcher, and the whole wizard. It stays on Kubernetes 1.37.2, because KubeArmor's AppArmor mode [doesn't work on 1.37.3 yet](https://github.com/kubernetes/kubernetes/issues/143312) |
| `tetragon` | new | The same with Tetragon, and what happens when it has no room for more policies |

In the last two, a test opens a shell on purpose. DiamondKube would remember that, and then only watch that app's shell instead of refusing it. So the job makes the tool forget what it saw before the next test starts.

### The network

| Job | Minutes | What it does |
|---|---|---|
| `apps` | 8 | A rule for each app, and then the cluster's own namespaces: closed, everything restarted, and still working |
| `cilium` | 10 | Websites by name, changes that never open a closed cluster, and the wizard |
| `calico` | 12 | A trial that refuses nothing, then one rule for the whole cluster, and the wizard |
| `istio` | 20 and 14 | Once in ambient mode and once with sidecars: only encrypted calls from known callers, with Istio's own namespace closed as well |
| `egress` | 6 | One website for one app, through Istio's gateway |
| `visitors` | 5 to 8 | Six runs: Traefik, Envoy Gateway, Contour, Kong, and Istio's gateway in both modes. Visitors get in, and nobody gets around the gateway |
| `learn` | 7 and 9 | Learns from real traffic, once with Cilium in the cluster, and once with Calico from this computer |

### Next to other tools

| Job | Minutes | What it does |
|---|---|---|
| `tools` | 3 | cert-manager and Vault, closed. They must still hand out certificates and secrets |
| `argo` | 4 | Argo CD, closed, must still deploy from a Git server. Then it puts back a rule of ours that somebody deleted |
| `prometheus` | 15 and 16 | The watcher with Prometheus and Alertmanager. Once the alerts lead to a team and once to nobody, and the program must notice the difference |
| `vulnerabilities` | 10 | Trivy finds an old image with holes that attackers use, and Kyverno refuses it. It first checks who signed the scanner that we suggest |
| `kubescape` | 4 | The same with the other scanner that we can read |

### Larger pictures

| Job | Minutes | What it does |
|---|---|---|
| `ask` | 2 | Compares permissions with a real audit log, finds out whether secrets are encrypted, and lets a hostile stand-in for a language model answer |
| `nodes` | 11 and 14 | Stops nodes, upgrades and adds some, while apps call each other and attacks go on. Once with kind's own network and once with Calico |
| `size` | 7 | 2,000 apps on 200 pretend nodes. It fails if something takes much longer than it should |
| `clusters` | 3 | Three clusters: a weak one, a better one, and one that's switched off. The weakest must come first, and the dead one may not hold up the rest |

## Publishing

`publish` only runs for `main`, and only after every other job was green. It builds the program for two kinds of processors, puts it into an image without a shell, and pushes it to `ghcr.io/cyberpunk042/diamondkube`. The tag is the start of the commit's number.

Then it signs the image as this workflow, without any key that could be stolen. Right after that it verifies the signature, exactly as you can:

```bash
cosign verify ghcr.io/cyberpunk042/diamondkube:COMMIT --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity https://github.com/cyberpunk042/diamondkube/.github/workflows/ci.yml@refs/heads/main
```

Replace `COMMIT` with the first 12 characters of the commit.

## Why you can trust it

- **Few rights.** The pipeline may only read this repository. Only `publish` may also write packages and sign, and no other job sees that permission.
- **The actions don't move.** Each one is named by its exact commit, because someone could move a version tag to other code. Istio and Kwok are checked against a checksum.
- **No secrets.** There's no password or key stored for the pipeline. A pull request from a stranger can't steal what isn't there.
- **The checkout keeps no credentials,** so nothing that runs later can push to the repository.
- **What's fixed to a version, and what isn't.** Most tools are, so a job only changes when we change it. There are exceptions:
  - Kyverno and KubeArmor come in their newest version, because that's what people get from the command that we show them.
  - Kubescape and some of the tools that `node-tools` downloads are also the newest ones.
  - So is `govulncheck`, which looks for known vulnerabilities.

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
helm install kyverno oci://ghcr.io/kyverno/charts/kyverno --namespace kyverno --create-namespace --wait && kubectl apply -f demo/shop.yaml
```

```bash
DIAMONDKUBE_TEST_KUBECONFIG=$KUBECONFIG go test -tags cluster -count=1 -v -run TestAppByAppOnTheCluster ./internal/guard/
```

These tests change the cluster that they get. The first two commands make sure that it's a new one, and not yours. [Development](../development.md) lists the settings for the others.

## Add a job

1. Write the test first, and see it pass on a cluster of your own.
2. Copy the job that's most like yours, and keep "Show what went wrong". You'll need it.
3. Add the job to `needs` of `publish`. Otherwise an image could come out although your test failed.
4. Explain it on this page.

[A test](../../docs_test.go) fails if you forget one of the last two.
