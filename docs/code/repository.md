[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › The rest of the repository

# The rest of the repository

Everything that isn't Go code: the demo clusters, the browser tests, the build, and the documentation.

- [Demo clusters](#demo-clusters)
- [The folder ui](#the-folder-ui)
- [Continuous integration](#continuous-integration)
- [Files at the top](#files-at-the-top)
- [The documentation](#the-documentation)

## Demo clusters

The folder `demo` makes clusters to try things on. CI uses the same files, so they always work. Don't use any of them for real: some are weak on purpose, and some have passwords that everyone can read.

### Apps to try it on

| File | What it is |
|---|---|
| [`shop.yaml`](../../demo/shop.yaml) | A small shop with deliberate weaknesses. Most tests use it |
| [`old-image.yaml`](../../demo/old-image.yaml) | An app that nobody updated since 2023. Its image has two holes that attackers use |

### Clusters

| File | What it is |
|---|---|
| [`cilium-kind.yaml`](../../demo/cilium-kind.yaml) | A kind cluster without a network, for `cilium.sh` |
| [`calico-kind.yaml`](../../demo/calico-kind.yaml) | The same for `calico.sh`, with the addresses that Calico expects |
| [`nodes-kind.yaml`](../../demo/nodes-kind.yaml) | Three nodes for Kubernetes and three for apps, to see what happens when some of them stop |
| [`nodes-calico-kind.yaml`](../../demo/nodes-calico-kind.yaml) | The same nodes without a network, for Calico |
| [`audited-kind.yaml`](../../demo/audited-kind.yaml) | A cluster that writes an audit log and encrypts its secrets |

### Scripts

| File | What it does |
|---|---|
| [`cilium.sh`](../../demo/cilium.sh) | Installs Cilium with Hubble Relay |
| [`calico.sh`](../../demo/calico.sh) | Installs Calico with Goldmane and Whisker |
| [`istio.sh`](../../demo/istio.sh) | Installs Istio in ambient or sidecar mode, and puts the shop into the mesh |
| [`doors.sh`](../../demo/doors.sh) | Installs what lets visitors in: Traefik, Envoy Gateway, Contour, Kong, or a gateway of Istio |
| [`tools.sh`](../../demo/tools.sh) | Installs cert-manager and Vault, and an app that uses both |
| [`argo.sh`](../../demo/argo.sh) | Installs Argo CD. It fetches the images one after the other first, because a registry that refuses once makes Kubernetes wait for long |
| [`audited.sh`](../../demo/audited.sh) | Makes the audit policy and the key for `audited-kind.yaml`. Run it first |
| [`sign.sh`](../../demo/sign.sh) | Fills a registry with images that are signed, unsigned, or signed by a stranger, and makes the keys |
| [`node-tools.sh`](../../demo/node-tools.sh) | Downloads what the makers of tools like Longhorn publish. It installs nothing: a test reads the files |
| [`size.sh`](../../demo/size.sh) | Adds 200 pretend nodes and 2,000 pretend apps. Kwok plays the nodes, and everything else is real |

## The folder ui

It builds the page's styles, tests the page, and makes the pictures. Nothing here ends up in the program, except for the styles and the fonts.

### Clicking through it

Each of these starts the real program and a real Chrome, and clicks like a person. After each step it asks the *cluster*, not only the page, what's true now.

| File | What it walks through |
|---|---|
| [`e2e.js`](../../ui/e2e.js) | All seven steps of the wizard |
| [`e2e-apps.js`](../../ui/e2e-apps.js) | "App by app": it finds a connection that no setting mentions, allows it, and tries to connect from everywhere |
| [`e2e-learn.js`](../../ui/e2e-learn.js) | Learns from real traffic, closes everything else, and hears what's refused after that |
| [`e2e-holes.js`](../../ui/e2e-holes.js) | From a known hole to a cluster that refuses it, with a newer image at the end |
| [`e2e-watch.js`](../../ui/e2e-watch.js) | Starts the watcher, deletes a rule and opens shells. A stand-in for Slack counts the messages |
| [`e2e-ask.js`](../../ui/e2e-ask.js) | The page where you ask, with a stand-in for a model that works for an attacker. The cluster must not change |

### Small checks

| File | What it does |
|---|---|
| [`actions.js`](../../ui/actions.js) | Every button has an action, and no name is used twice. A second one would silently win |
| [`links.js`](../../ui/links.js) | Every link and picture in the documentation leads somewhere, and every picture is used |

### Pictures

| File | What it does |
|---|---|
| [`diagrams.js`](../../ui/diagrams.js) | Draws the diagrams, each for light and for dark screens. The example shop uses it too |
| [`capture.js`](../../ui/capture.js) | Takes the screenshots of the walkthrough, by really doing what that page says |

### ui/app.css

[The source of the styles](../../ui/app.css): Tailwind, the two fonts, and a few classes of our own such as `panel` and `btn-main`.

### The build of the styles

| File | What it is |
|---|---|
| [`tailwind.config.js`](../../ui/tailwind.config.js) | Which files use styles, and our fonts and dark colours |
| [`package.json`](../../ui/package.json) | The commands for `npm`: `build`, and one for each walk |
| [`package-lock.json`](../../ui/package-lock.json) | The exact versions, so that every build gives the same result |

## Continuous integration

[`.github/workflows/ci.yml`](../../.github/workflows/ci.yml) runs on every push. Each job makes a cluster of its own with real tools, and throws it away.

| Job | What it needs a cluster of its own for |
|---|---|
| `unit` | No cluster: formatting, the fast tests, known vulnerabilities in our own libraries, and that styles, diagrams and links are right |
| `node-tools` | No cluster either: what the makers of tools for nodes publish |
| `kyverno` | Kyverno alone, with signed images, all steps in the browser, and the exported install script |
| `ask` | A cluster with an audit log and encrypted secrets |
| `apps` | App by app, and the cluster's own namespaces |
| `tools` | cert-manager and Vault |
| `visitors` | One run each for Traefik, Envoy Gateway, Contour, Kong, and Istio's gateway in both modes |
| `egress` | Websites by name through Istio |
| `argo` | Argo CD with a Git server |
| `kubearmor` | K3s with KubeArmor: the guards, the watcher, and K3s' own namespaces |
| `tetragon` | The same with Tetragon |
| `istio` | One run for ambient mode, one for sidecars |
| `cilium`, `calico` | Clusters with that network |
| `learn` | Learning, with each of these two networks |
| `nodes` | Nodes that stop, are replaced or join |
| `size` | 2,000 apps |
| `clusters` | Three clusters at once, one of which is gone |
| `prometheus` | The watcher with Prometheus, Alertmanager and Grafana, with and without someone who hears the alerts |
| `vulnerabilities`, `kubescape` | One for each scanner that we can read |
| `publish` | Builds the watcher's image, publishes it and signs it. It only runs when every other job passed |

**Good to know**

- Every action is named by its exact commit, because a version tag can be moved to other code.
- A new push stops the run before it.

## Files at the top

| File | What it is |
|---|---|
| [`Dockerfile`](../../Dockerfile) | The watcher's image: the program alone, without a shell or an operating system around it |
| [`.dockerignore`](../../.dockerignore) | Only the built program may go into the image |
| [`.gitignore`](../../.gitignore) | What stays out of Git: the built program, libraries and screenshots of tests |
| [`go.mod`](../../go.mod) | The Go version, and the libraries that we use |
| [`go.sum`](../../go.sum) | Their checksums, so that nobody can swap one |
| [`LICENSE`](../../LICENSE) | Apache 2.0 |
| [`README.md`](../../README.md) | The front page: what DiamondKube is, how to start, and all the guides |

## The documentation

### Guides

| File | For whom |
|---|---|
| [`walkthrough.md`](../walkthrough.md) | Your first time: from an open cluster to zero trust, with screenshots |
| [`diamond.md`](../diamond.md) | What the eight facets and the levels mean |
| [`how-it-works.md`](../how-it-works.md) | What happens in your cluster when you apply |
| [`apps.md`](../apps.md) | Protecting apps while they run, exceptions, and fixes |
| [`network.md`](../network.md) | All levels of the network, visitors, websites and single connections |
| [`identity.md`](../identity.md) | Istio, and who is calling |
| [`signatures.md`](../signatures.md) | Signed images |
| [`vulnerabilities.md`](../vulnerabilities.md) | Known holes, and refusing those that attackers use |
| [`learning.md`](../learning.md) | Learning from real connections |
| [`ask.md`](../ask.md) | Questions, permissions, and the language model |
| [`git.md`](../git.md) | Exporting to an infrastructure repository, and Argo CD |
| [`watching.md`](../watching.md) | The watcher, Slack, email and Prometheus |
| [`production.md`](../production.md) | What to look at before you rely on it |
| [`clusters.md`](../clusters.md) | Several clusters |
| [`reports.md`](../reports.md) | The report for auditors |
| [`tools.md`](../tools.md) | Which tools it knows, and which were tested |
| [`limits.md`](../limits.md) | What it can't do. Read this before you trust it |
| [`plan.md`](../plan.md) | Why it was built this way, and what comes next |
| [`check-access.yaml`](../check-access.yaml) | An account that may only read, for running `diamondkube check` every night |

### For the code

| File | What it explains |
|---|---|
| [`code.md`](../code.md) | Where to start, and what happens when |
| [`development.md`](../development.md) | How to run the tests, and rebuild the styles and pictures |
| [`code/reading.md`](reading.md) | The files that read a cluster |
| [`code/policies.md`](policies.md) | The files that work out policies |
| [`code/applying.md`](applying.md) | The files that apply, test and watch |
| [`code/overview.md`](overview.md) | The files that judge a cluster |
| [`code/packages.md`](packages.md) | The program, the page and the smaller packages |
| [`code/tests.md`](tests.md) | Every test |
| [`code/repository.md`](repository.md) | This page |

### Pictures of the guides

The diagrams come from `ui/diagrams.js`, one for light and one for dark screens:

| Diagram | It shows |
|---|---|
| [`overview-light.svg`](../images/overview-light.svg), [`overview-dark.svg`](../images/overview-dark.svg) | DiamondKube between you and the tools |
| [`layers-light.svg`](../images/layers-light.svg), [`layers-dark.svg`](../images/layers-dark.svg) | The six guards that an app passes |
| [`diamond-light.svg`](../images/diamond-light.svg), [`diamond-dark.svg`](../images/diamond-dark.svg) | The facets and the levels |
| [`apply-light.svg`](../images/apply-light.svg), [`apply-dark.svg`](../images/apply-dark.svg) | How a change is applied, and goes back if it fails |
| [`code-light.svg`](../images/code-light.svg), [`code-dark.svg`](../images/code-dark.svg) | From a click to a policy |
| [`connections-light.svg`](../images/connections-light.svg), [`connections-dark.svg`](../images/connections-dark.svg) | Opening a connection, visitors and websites |
| [`mesh-light.svg`](../images/mesh-light.svg), [`mesh-dark.svg`](../images/mesh-dark.svg) | Calls in and out of the mesh |
| [`egress-light.svg`](../images/egress-light.svg), [`egress-dark.svg`](../images/egress-dark.svg) | Websites by name through Istio |
| [`gitops-light.svg`](../images/gitops-light.svg), [`gitops-dark.svg`](../images/gitops-dark.svg) | From the export through Git to the cluster |
| [`learning-light.svg`](../images/learning-light.svg), [`learning-dark.svg`](../images/learning-dark.svg) | Learning from real connections |
| [`watching-light.svg`](../images/watching-light.svg), [`watching-dark.svg`](../images/watching-dark.svg) | The watcher, and who hears from it |

The screenshots come from real clusters:

| Screenshot | It shows |
|---|---|
| [`01-home.png`](../images/01-home.png), [`11-home-after.png`](../images/11-home-after.png) | The home screen, before and after |
| [`02-attacker-before.png`](../images/02-attacker-before.png), [`12-attacker-after.png`](../images/12-attacker-after.png) | What an attacker could reach, before and after |
| [`03-connect.png`](../images/03-connect.png), [`04-choose.png`](../images/04-choose.png), [`05-preview.png`](../images/05-preview.png), [`06-fixes.png`](../images/06-fixes.png), [`07-connections.png`](../images/07-connections.png), [`08-apply.png`](../images/08-apply.png), [`09-prove.png`](../images/09-prove.png), [`10-keep.png`](../images/10-keep.png) | The steps of the walkthrough, in order |
| [`learning.png`](../images/learning.png), [`ready.png`](../images/ready.png), [`report.png`](../images/report.png), [`clusters.png`](../images/clusters.png), [`vulnerabilities.png`](../images/vulnerabilities.png), [`watcher.png`](../images/watcher.png) | The pages that the other guides are about |
