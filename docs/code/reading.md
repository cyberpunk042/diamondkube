[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › Reading the cluster

# Reading the cluster

These files of `internal/guard` look at a cluster and change nothing. What they find goes into two things that everything else works with: the list of apps, and the `Facts` around them.

```mermaid
flowchart LR
  K[(Your cluster)] --> C[cluster.go<br>apps and tools]
  K --> N[network.go<br>who needs whom]
  T[tools.go<br>known tools] --> N
  W[ways.go<br>visitors] --> N
  C --> P[plan.go<br>BuildPlan]
  N -->|Facts| P
  K --> V[vuln.go, reach.go, rights.go] --> D[The diamond and the page]
```

**One rule holds for all of them: unknown is never safe.** If something can't be read, the answer says so. It never becomes an empty list, because an empty list of problems looks like protection.

## The basics

### cluster.go

[`internal/guard/cluster.go`](../../internal/guard/cluster.go)

The connection to Kubernetes, and the first two steps of the wizard.

`Connect()` follows the same rules as `kubectl` to find your cluster. `Workloads()` then lists every app: each thing that creates pods, outside the cluster's own namespaces. An app that another one owns is left out, because its owner already covers it. So a Deployment counts once, and not again for each ReplicaSet and pod.

`Scan()` makes the overview of step 1, and `Check()` the list of step 2: which tools are there, whether they're ready, and whether you have the permissions for what comes next. `can()` asks Kubernetes about a permission without trying anything out.

**Good to know**

- A `Workload` keeps the pod's definition as a map, not as a Go type. The rules are written for that form, and Kyverno sees the same one.
- A tool counts as ready when every Deployment of it has a ready pod, and every DaemonSet one on each node that it's meant for.
- Kubernetes can't create anything in a namespace that's being deleted, so apps there are skipped.

### network.go

[`internal/guard/network.go`](../../internal/guard/network.go)

Finds out who connects to whom, and writes the first level of network rules: "Separate namespaces".

`Facts()` is the largest read in the program. It goes through services, settings, webhooks, Ingresses, gateways and metrics, and notes for each service which namespaces need it, *and how we know*. That reason ends up on your screen, so you can judge it yourself. `mentions()` does most of the work: it finds every address of the form `service.namespace` in a piece of text.

`networkFor()` turns this into rules, and says for each namespace what stays open and why.

**Good to know**

- Network rules add up in Kubernetes: a second one can only allow more. So we leave a namespace alone when it has rules of its own. Ours could loosen them.
- A pod on its node's network isn't covered by network rules at all. `onNode()` names those apps, so that the preview doesn't promise something false.
- `cloudAddress` is where clouds hand out a node's credentials to anything that asks. Nearly every level closes it.

## What it recognises

### tools.go

[`internal/guard/tools.go`](../../internal/guard/tools.go)

Well-known tools need connections that no setting shows. cert-manager must reach your certificate authority, Prometheus must reach every app, and Vault may need a key in the cloud to open itself after a restart. This file holds that knowledge.

`toolOf()` recognises a tool by its main image, also from a mirror and wherever it's installed. `findTools()` then notes what each one needs, with a sentence for people. `configured()` reads the tools' own objects to find out more, such as the address of a certificate authority.

**To support another tool,** add an entry to `tools`. Often a name, its images and one sentence are enough.

### nirmata.go

[`internal/guard/nirmata.go`](../../internal/guard/nirmata.go)

The Nirmata Service Agent watches Kyverno's reports, asks a language model for a fix, and opens a pull request with it. DiamondKube can't drive one — it needs an account at Nirmata (or your own language model and Git credentials) — but `remediator()` recognises one in step 2, and `agentRunning()` says whether its pods run. Its namespace is left alone.

### ways.go

[`internal/guard/ways.go`](../../internal/guard/ways.go)

Everything about visitors: which gateways and Ingress controllers exist, which pods visitors really come through, and the ways in that you add yourself.

`doors()` lists what can let visitors in. `findFronts()` finds the pods behind it, because only those may connect to your apps. `way()` works out one way in that you chose: what to write, or why it can't work. After applying, `routesTaken()` waits until the gateway has accepted the route.

**Good to know**

- Tools differ in where their pods are. Some give each gateway pods of its own next to it. Others share the pods of their controller. Envoy Gateway keeps them all in its own namespace. `gatewayOf()` reads the labels that tell them apart, and checks Envoy's own label first, because the general one doesn't say which namespace the gateway is in.
- When we can't tell which pods visitors come through, the port opens to everyone. The preview says so, in the words of `anyoneToo`.

### images.go

[`internal/guard/images.go`](../../internal/guard/images.go)

Which images run, where they come from, and who signed them. It also writes the two rules for images.

`place()` says who publishes an image. `ghcr.io/acme/` is a place, but `ghcr.io` isn't, because anyone can publish there. `imageFacts()` counts the places in use. If you ask for signatures, it checks every image now, with the same library and settings as Kyverno. So the preview knows which apps would be refused, and why.

`knownImages()` writes the rule for places, and `signedImages()` the one for signatures.

**Good to know**

- Docker Hub has several names for the same image. `placePattern()` matches all of them. Otherwise a rule could be avoided by another spelling.
- Kyverno only uses registry passwords from its own namespace. Your own `docker login` isn't used in the preview either, because then the preview would say yes where Kyverno says no.

### verify.go

[`internal/guard/verify.go`](../../internal/guard/verify.go)

Checks who signed an image, and what else that signer stated about it. `newVerifier()` prepares it once from your answers, and `check()` then judges one image after the other. It has a file of its own because the library behind it is large, and [the browser demo](demo.md) does without it.

### proofs.go

[`internal/guard/proofs.go`](../../internal/guard/proofs.go)

Everything about signers and proofs that needs no registry. `validateSigner()` checks the answers of step 3, `attestors()` writes the signer the way Kyverno wants it, and `proofRules()` one check for each proof. `learn()` reads what a signed statement says, for the preview.

**Good to know**

- `githubSubject()` ends with the branch. A branch may be called `x@refs/heads/main`, so the pattern insists on the first `@`.
- A key with 384 or 521 bits gives two signers in the rule, one for each way to hash. The clouds and cosign don't agree on which one to use.
- Every kind of statement in `statements` costs Kyverno a look into the registry, so the usual ones come first.

### notary.go

[`internal/guard/notary.go`](../../internal/guard/notary.go)

Checks signatures of Notary, with its own library and as strictly as Kyverno. `shelf` lets that library read a registry through the one that everything else here uses, with the same passwords. It also notes when the certificate ends.

### newer.go

[`internal/guard/newer.go`](../../internal/guard/newer.go)

Suggests a newer version for an image with a known hole. `parseVersion()` takes a tag such as `1.25.1-alpine3.17` apart. Only tags of the same family can be compared, so `alpine` never becomes `debian`. `steps()` puts the smallest change first: the newest fix of the same version, then the newest version before the next major one.

An image only counts as newer if it was *built* after the hole became known. The tag alone proves nothing.

## What could go wrong

### vuln.go

[`internal/guard/vuln.go`](../../internal/guard/vuln.go)

Reads what a scanner found. DiamondKube doesn't scan by itself. It understands the reports of Trivy Operator and of Kubescape.

`scans()` collects the reports, and `risks()` puts them next to your apps. `sortRisks()` decides the order: what's being exploited now comes first, then what has a fix, then what people outside can reach. `stops()` says what would already hold back an attacker who uses the hole. `scansLost()` notices when a missing scan won't come by itself, because Trivy Operator gave up on it.

**Good to know**

- An app only counts as scanned if *all* its images are.
- Reports are large and the watcher has little memory, so they're read a few at a time.

### kev.go

[`internal/guard/kev.go`](../../internal/guard/kev.go)

The list of vulnerabilities that attackers are known to use, which the US agency CISA publishes. The program holds a copy, and `now()` fetches a newer one. Without internet, you get the built-in one, and its age is shown.

`parseKEV()` refuses the whole list if a single entry looks wrong, because the numbers end up in policies. A list that suddenly became much shorter is refused too. That's a mistake, or someone hiding something.

Set `DIAMONDKUBE_KEV_URL` to use a copy of your own, or to `off` for only the built-in one.

### kev.json.gz

[`internal/guard/kev.json.gz`](../../internal/guard/kev.json.gz)

The built-in copy: number, date, name, and whether ransomware uses it. Everything else is left out to keep it small.

### kev.sh

[`internal/guard/kev.sh`](../../internal/guard/kev.sh)

Makes `kev.json.gz` new from the public list. Run it before a release.

### reach.go

[`internal/guard/reach.go`](../../internal/guard/reach.go)

Answers "what could an attacker do from here?" for each app. It follows from the cluster's own rules, and nothing is tried out.

`connects()` works out for one connection whether the sending side may open it, whether the receiving side takes it, and whether the mesh agrees. `between()` turns that into the ports from one app to another. `survey()` does it for all of them. `grants()` collects who may do what in Kubernetes, and `powers` lists the permissions that help an attacker most, such as reading secrets.

`Reaches()` gives the short answer for every app, and `ReachOf()` the complete one for a single app.

**Good to know**

- `netRules()` also says what it could *not* take into account, such as the new kinds of rules for a whole cluster.
- Every app is asked about every other one, so 2,000 apps are 4 million questions. What doesn't change between two of them, such as which rules are about an app, is worked out once. [A test](tests.md#judging-and-watching) keeps an eye on the time.
- [A test](tests.md#real-clusters) compares this file with real connections: what it says must be what a cluster does.

### verdict.go and selector.go

[`internal/guard/verdict.go`](../../internal/guard/verdict.go), [`internal/guard/selector.go`](../../internal/guard/selector.go)

An answer is `no`, `maybe` or `yes`. `maybe` is for what the cluster doesn't show, such as the path of a web request. It counts as open, because calling an open door closed would be the worse mistake.

The interface `networkRules` is what each network must be able to say: may this go out, may it come in, and which ports do its rules mention. `parseSelector()` reads Calico's own language for picking apps, such as `role == "db" && !has(old)`.

### reach_calico.go, reach_cilium.go, reach_mesh.go

[`internal/guard/reach_calico.go`](../../internal/guard/reach_calico.go), [`internal/guard/reach_cilium.go`](../../internal/guard/reach_cilium.go), [`internal/guard/reach_mesh.go`](../../internal/guard/reach_mesh.go)

They answer the same question in very different ways:

| | How it decides |
|---|---|
| Kubernetes | Rules only allow. Once one is about an app, the rest is closed |
| Calico | Rules have an order, and the first one that fits decides. They're in tiers, and one can pass the question on to the next tier |
| Cilium | All rules add up. One that denies always wins |
| Istio | One that denies wins. Once one allows something, the rest is closed. It knows callers by their account |
| Linkerd | The oldest `Server` for a port decides. Without one, it's what the app's proxy started with |

**Good to know**

- A mesh hides the real port: the network only sees 15008 or 4143. So `viaMesh()` lists the ways that a call can travel, and each is asked about on its own.
- An attacker inside an app with a sidecar can go around it. That's one of those ways.

### paths.go

[`internal/guard/paths.go`](../../internal/guard/paths.go)

"How would an attack go on?" `prizes()` lists what's worth having. `walk()` finds the easiest way to every app, where breaking into one more app costs much, and a password that the app before has costs little. `needed()` knows which connections the apps use. `Paths()` puts it together, and tries out what would help most by leaving things out and walking again.

### rights.go

[`internal/guard/rights.go`](../../internal/guard/rights.go)

What each app may do in Kubernetes, and what it really does.

The first half needs only the cluster: `Rights()` lists the accounts with their roles, and what's wrong with them. The second half needs an audit log of Kubernetes. `ReadAudit()` reads it line by line, `compare()` marks what was used, and `rolesFor()` writes a smaller role with only that.

**Good to know**

- An audit log can hold whole objects, also secrets. Only the parts that say who did what are read, and nothing is kept.
- A role that was measured gets a `fingerprint()`. If someone changes it later, it no longer counts as measured.
- `secretsAtRest()` finds out whether Kubernetes encrypts what it stores, from numbers that the API server reports about itself. It asks for a single secret, so that there's something to count, and drops it without looking.

## The way in

### dial.go

[`internal/guard/dial.go`](../../internal/guard/dial.go)

How a connection to the cluster opens. Here that's nothing special, so `dial` is empty.

### forward.go

[`internal/guard/forward.go`](../../internal/guard/forward.go)

`forward()` reaches a service in the cluster like `kubectl port-forward`, with your own permissions. Listening to Cilium and Calico needs it.

### dial_js.go, forward_js.go and verify_js.go

[`dial_js.go`](../../internal/guard/dial_js.go), [`forward_js.go`](../../internal/guard/forward_js.go) and [`verify_js.go`](../../internal/guard/verify_js.go) take the places of the three files above in [the browser demo](demo.md). Go picks them by their name. The first connects within the program, because the pretend cluster is there too. The others say that a web page can't do this.

**Good to know:** these three are the only differences between the core in the demo and the one that you run.

## What really happens

### learn.go

[`internal/guard/learn.go`](../../internal/guard/learn.go)

Connects [package `traffic`](packages.md#internaltraffic), which knows nothing about Kubernetes, to your cluster.

`Listen()` finds what reports connections here: Hubble Relay for Cilium, or Whisker for Calico. It reaches them like `kubectl port-forward`, with your own permissions. With Cilium, `StartLearning()` can also put a learner into the cluster, so that it goes on without your computer.

`compare()` is where it becomes useful. It puts what was heard next to the settings and the rules, and sorts it: connections that no setting shows, settings that nobody used, and jobs that didn't run in that time.

**Good to know**

- "Nobody used it" only means something for the time that we listened. So jobs that never ran are listed on their own.
- The learner in the cluster can only read and write its own notes.

### learner.yaml

[`internal/guard/learner.yaml`](../../internal/guard/learner.yaml)

The objects of that learner: an account, a config map for the notes, and a small Deployment. `learnerParts()` fills in the image and the address. The namespace enforces Kubernetes' strictest standard, for our own pod as well.
