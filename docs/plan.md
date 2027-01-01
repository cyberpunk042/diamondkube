# The DiamondKube plan

DiamondKube is an assistant that helps you protect a Kubernetes cluster from every side. You choose how far to go: a baseline, an intermediary level, or full zero trust. It finds what you already have, works with it, adds what's missing, and proves that it works.

The wizard that exists today becomes one of its features.

**Status:** leaps 1 to 12 are built and tested on real clusters, and [the example shop](https://github.com/cyberpunk042/diamondkube-example#zero-trust) reaches zero trust on all eight sides. Two things from this page are missing: skipping a facet, and a test on a managed cloud cluster, which needs an account. [The tools it knows](tools.md) lists what else it doesn't cover.

**Control-plane evolution:** The original requirements and leaps below are preserved. For the mutation/recovery foundation, declarative intent, reconciliation, governance, fleet planning, implementation boundaries and remaining roadmap, see [the security control plane](control-plane.md).

- [What was asked](#what-was-asked)
- [The diamond](#the-diamond)
- [Detect and adjust](#detect-and-adjust)
- [The network](#the-network)
- [The service mesh](#the-service-mesh)
- [Connections at will](#connections-at-will)
- [The standard Kubernetes policies](#the-standard-kubernetes-policies)
- [Known vulnerabilities](#known-vulnerabilities)
- [Watching and notifications](#watching-and-notifications)
- [The assistant](#the-assistant)
- [Exporting to an infrastructure repository](#exporting-to-an-infrastructure-repository)
- [How it's built](#how-its-built)
- [The leaps](#the-leaps)
- [Decisions to confirm](#decisions-to-confirm)
- [Sources](#sources)

## What was asked

The request, word for word, and where this plan answers it.

| In your words | Answer |
|---|---|
| "the default is to have a default-deny-all on every namespaces" | [The network](#the-network), leap 2 |
| "All at once" | All app namespaces close in one step. [The network](#the-network) |
| "we do not add a rule to the systems namespace I think only the apps ones no ?" | Right, only the app ones. [System namespaces](#system-namespaces) |
| "if you tell me that a full zero-trust would also deny system namespace and require the many exceptions such as DNS then we can consider it where appropriated" | A separate step that you choose, at zero trust only. [System namespaces](#system-namespaces) |
| "definitely we want to cover tools like cert-manager and hashicorp-vault and etc" | They're closed like apps, with what each one needs left open. [Tools](#tools) |
| "there are also tools like longhorn I think that need special permission / exceptions" | Yes. Each gets the smallest exception that works, never its whole namespace. [Tools](#tools) |
| "with calico I think we can have a global rule ?" | Yes, and it's built, with a trial first. [The network](#the-network) |
| "we have to detect and adjust" | [Detect and adjust](#detect-and-adjust), leap 1 |
| "there is also istio to cover when present or equivalent which require its own safety rules" | [The service mesh](#the-service-mesh), leap 2 |
| "we can also detect the prometheus and grafana and have our own features" | [Watching and notifications](#watching-and-notifications), leap 3 |
| "possibly with slack integration for runtime loop monitoring protection notifications" | [Watching and notifications](#watching-and-notifications), leap 3 |
| "email via resend can be an alternative also" | [Watching and notifications](#watching-and-notifications), leap 3 |
| "we also detect if the default kubernetes policies set is installed or not which is a recommended to sacure on kubernetes recommendations if not already done" | [The standard Kubernetes policies](#the-standard-kubernetes-policies), leap 1 |
| "the full set of Kyverno policies which implement the Kubernetes Pod Security Standards" (from the Kyverno guide you sent) | The same section, with the chart you named |
| "the app is now going to act like an assistant and its going to be named diamondkube and wizard will be only one of its feature" | Renamed. [The assistant](#the-assistant), leaps 1 and 5 |
| "an assistant with deterministic help and guidance and also LLM integration" | [The assistant](#the-assistant), leaps 1 and 5 |
| "track CVEs for the running PODs if there isn't already an app that does that or we integrate it like the other and we use it via config and all" | [Known vulnerabilities](#known-vulnerabilities), leap 4 |
| "Think about diamond in this context and how we want to cover all angles of the protection and attain the ultimate zero-trust if we want. or only the baseline or intermediary." | [The diamond](#the-diamond), all leaps |
| "it should handle ingresses and egresses and in mesh too, like gateway possibly to be able to configure properly" | [Connections at will](#connections-at-will), leap 6 |
| "we should also look to support argo cd" | [Connections at will](#connections-at-will), leap 6 |
| "it should be easy to open the connection between two component, mesh-to-non-mesh and vice versa at Will and adding egress and ingress" | [Connections at will](#connections-at-will), leap 6 |
| "we allow to export it all to be able to save it to an infra repository" | [Exporting](#exporting-to-an-infrastructure-repository), leap 1 |
| "2. and and 3. and 4. and 5. yes", to: learn from live traffic, ready for production, reports for auditors, several clusters | [The leaps](#the-leaps), 7 to 10 |
| "we can also support cilium/tetragon? (similar to kubearmor), something like tetragon require configurations too if I am not wrong" | Yes, and it does need them. [KubeArmor or Tetragon?](apps.md#kubearmor-or-tetragon), leap 11 |
| "you can do a sweep too to see we are not missing important variants support" | [The tools it knows](tools.md), leap 11 |
| "we will also need to start writting code docs so that the go modules are understandable and the work that is happening too" | [Inside the code](code.md), leap 11 |
| "what else can we add to Diamondkube now ? give me a good list of suggestions", then "all of it please" | All fourteen, one after another. [The leaps](#the-leaps), leap 15 |

## The diamond

A diamond has many **facets**, and it's only as good as its worst one. Security works the same way: strong rules for images don't help if a hacked app can send your data anywhere.

So DiamondKube shows eight facets, and one level for each. **The level of your cluster is the level of its weakest facet.** There's no score out of 100, because a high average hides the one hole that matters.

| Facet | Baseline | Intermediary | Zero trust |
|---|---|---|---|
| **1. Starting apps** (Kyverno, or Kubernetes itself) | The standard Baseline set | The standard Restricted set | Also read-only files, and every exception has a reason and an end date |
| **2. Images** (Kyverno) | Fixed versions | Only from places you know | Only signed by you |
| **3. Vulnerabilities** (Trivy Operator or Kubescape) | You know what's in your running pods | Alerts on those being exploited now | Images with one of those can't start |
| **4. Running apps** (KubeArmor or Tetragon) | Watch | Block stolen credentials and dropped tools | Also block shells and package managers |
| **5. Network** (your network plugin) | Every app namespace, today's and tomorrow's, denies everything by default, in and out. You open what each namespace needs | Opened for each app and port, and only to the internet addresses it needs | System namespaces too, if you choose to, with exceptions such as DNS |
| **6. Service identity** (Istio, Linkerd) | Services can encrypt | They must encrypt | Every call is denied unless that service is allowed |
| **7. Permissions and secrets** (Kubernetes) | No app is cluster admin | Apps get no Kubernetes token unless they use it | Each app has only the permissions it uses. Secrets are encrypted at rest |
| **8. Watching** (Prometheus, Grafana, Slack, Resend) | A saved setup and a check you run | A check that runs by itself, and alerts | Also an alert when the watching stops |

**How facet 7 is judged.** What an app may do is in the cluster. What it really does is only in the audit log, so DiamondKube compares the two and writes roles with only what was used. Whether secrets are encrypted comes from the API server's own numbers: it counts every object that it reads or writes by kind of encryption, and reads every secret once when it starts. So a secret that was stored before encryption was on shows up too.

Facet 7 isn't in the request. It's here because without it, "all angles" isn't true: an app with cluster-admin rights can switch off every other facet.

**Your apps, and other people's tools.** What Prometheus or Istio may do, and who built their images, is their makers' choice. So the diamond names those tools, but only your own apps hold back a level there. Everything else, such as network rules, counts for tools too.

Each facet is in one of four states, and the screen never mixes them up:

- **Proved:** DiamondKube tried the attack, and it was refused.
- **Set up:** the rules exist, but nothing has tested them.
- **Missing**
- **Unknown:** it couldn't look, and says why. Unknown never counts as safe.

A facet that doesn't fit your cluster can be skipped, with a reason that you write. For example, a small cluster may not need a service mesh. The skip stays visible, and "zero trust" is only shown when no facet is skipped.

## Detect and adjust

Every facet follows the same steps:

1. **Find** what's installed, which version, and whether it works.
2. **Use it** if it's there. Never install a second tool for the same job.
3. **Offer one** if nothing is there. It shows the exact commands. You run them, or they go into the export.
4. **Preview** what would change for your apps.
5. **Apply**, with undo.
6. **Prove** it with a real attempt.

| Job | Found by | If it's missing |
|---|---|---|
| Network rules | Calico, Cilium or others by their API and running pods, then a real test connection | Say that the network ignores rules, and that this needs a change to the cluster |
| Service mesh | Istio (sidecar or ambient) and Linkerd | Skip the facet, or explain what a mesh adds |
| Standard policies | Kyverno's own standard policies, and Kubernetes' namespace labels | Offer to turn them on |
| Vulnerabilities | Reports from Trivy Operator or Kubescape | Offer Trivy Operator |
| Metrics and alerts | Prometheus Operator, plain Prometheus, Alertmanager and Grafana | Send alerts without them |

## The network

### What works now

With **Deny by default**, the wizard closes every app namespace in one step, in and out, and opens what the apps need. Kyverno does the same for namespaces created later. It uses ordinary network rules, so it works with every plugin that obeys them.

**With App by app, each app has its own rule**, also towards its neighbours in the same namespace. Connections that no setting mentions can be found while they're open, and a person allows them one by one.

**On Calico, two things are added.** One rule for the whole cluster keeps every app namespace closed, even without its own rules. And the limits can be tried out first, while Calico shows what they would refuse.

**On Cilium, its own rules fill in what ordinary ones can't say there:** Kubernetes, services on the nodes, websites by name, and one rule for the whole cluster.

Two gaps are left:

1. **The cluster-wide standard isn't used yet**, and Cilium has no way to try the limits out.
2. **Linkerd carries calls over its own port too.** That was solved in leap 12: the network rules fit both meshes now.

### One goal, a different way for each cluster

| Your cluster has | How "deny by default" is done | Trying it without breaking anything |
|---|---|---|
| **Calico** | One `GlobalNetworkPolicy` for every app namespace, including future ones | `StagedGlobalNetworkPolicy` shows what would be blocked, without blocking |
| **Cilium** | One `CiliumClusterwideNetworkPolicy` | Still to come: read the real connections from Hubble, if it's on. Cilium's audit mode isn't used: it stops enforcing *all* policies while it's on |
| **The new cluster-wide standard** (`ClusterNetworkPolicy`, in Calico 3.32 and Cilium 1.20) | One policy in its `Baseline` tier, made for this: each namespace can still open what it needs | Through Calico or Cilium, as above |
| **Any other plugin that obeys network rules** | One policy per namespace. Kyverno adds it to each new namespace | What DiamondKube can learn itself, below |
| **A plugin that ignores network rules** | Nothing would work. DiamondKube says so and sets up nothing | – |

So yes, Calico has a global rule. Two warnings from its own documentation shape this design:

- **Don't apply it to everything at once.** Calico gives a policy that selects every pod as an example of what *not* to do, because it can break the cluster. Its recommended version leaves out the system namespaces.
- **Allow first, test second, deny last.** This is also how the wizard turns its rules on.

### Tools

cert-manager signs your certificates, and Vault holds every password. An open door there is worse than one at an ordinary app, so tools are closed in the same step as the apps.

Each known tool has its own entry in DiamondKube, because its needs are often in its own kinds of settings, or nowhere. [The list is in the README](network.md#tools-such-as-cert-manager-and-vault). A tool that isn't on it, and that has permissions in the whole cluster, keeps its way out until it gets an entry.

Still to come: tests with the real version of the other tools, and their other facets, such as Vault's image and permissions.

**Tools that work on the nodes**, such as Longhorn and Calico, also break the rules for starting an app. They get an exception for one service account, only with their own images, and only for the rules they break. Nobody else in that namespace can use it, and step 6 tries. A person can add exceptions too, with a reason and an end date. At zero trust, an exception without an end date counts as a gap, except for these known tools: their need doesn't end.

### System namespaces

**No network rules go there by themselves.** `kube-system` answers the name lookups of every app. One missing exception could stop the whole cluster.

Full zero trust does include them, so it's a separate step that you choose, never part of the normal setup:

- You add one namespace at a time in the preview, and only if DiamondKube knows every part in it.
- With the exceptions each part needs, such as DNS, the Kubernetes API, metrics and Kyverno's own webhooks.
- Afterwards it starts a new pod and looks up a name. If that fails, it puts everything back.
- **It can't cover everything.** Many system parts use their node's own network, and network rules don't apply there. The diamond says which ones.

**Status: built** for CoreDNS, metrics-server, local-path-provisioner, K3s, Kyverno, KubeArmor and Istio. Until you choose it, the diamond shows them as open.

The new cluster-wide standard is in beta (`v1beta1`). DiamondKube will use it only when you choose it, and use Calico's or Cilium's own policies by default.

### What stays open

A plain "deny all" breaks every app at once, because even looking up a name is a connection. So DiamondKube works out what each app needs:

- **Always:** name lookups, to the cluster's own DNS only.
- **Inside the cluster:** the connections the apps' settings mention (today), plus the real ones seen by Calico, Cilium or the mesh.
- **On the internet:** nothing, until you say yes. At Baseline, you say yes for a namespace. From Intermediary on, for each app and address, or website on Cilium. DiamondKube lists what it saw each app contact.

Internet addresses depend on the cluster:

| Your cluster has | An app can be limited to |
|---|---|
| Cilium | Names, such as `api.stripe.com` |
| Istio in ambient mode | Names, through [an egress gateway](network.md#an-egress-gateway) plus network rules. Without both, an app can go around the mesh |
| Open source Calico, or any other plugin | Address ranges only. Its documentation for open source has no rule for names |

Where only ranges are possible, DiamondKube says so. It never turns a name into today's addresses, because those change and the app would break later.

**Two paths that a deny rule doesn't close:** name lookups can carry data out slowly, and an allowed address, such as a shared storage service, can receive stolen data. The screen says both.

## The service mesh

A network rule asks "which address is calling?". A mesh asks "which service is calling, and can it prove it?". Zero trust needs both.

**When Istio is found:**

| Step | Now |
|---|---|
| Require encryption (`PeerAuthentication` set to `STRICT`), with a door only where a caller outside the mesh needs one | **Built** |
| Deny every call by default (an `AuthorizationPolicy` that allows nothing), then allow the namespaces that call | **Built** |
| Allow each caller by its own identity, instead of its namespace | **Built.** It needs one service account for each app. The preview lists the apps that don't have one, with the commands |
| Rules for waypoints. They need a second default-deny (Istio 1.25 and later), and hide the first caller from the app | To come. Until then, callers of such a namespace aren't limited |
| Make the network rules fit the mesh. In ambient mode that means port 15008, and the addresses `169.254.7.127` and `fd16:9254:7127:1337:ffff:ffff:ffff:ffff` for health checks | **Built** |
| Give new namespaces these rules by themselves | To come. Kyverno needs extra permissions for it |

It never relies on `REGISTRY_ONLY` to keep apps off the internet. Istio's documentation says it's "not a strong security boundary".

Istio can try a policy without enforcing it, but that feature is still marked Alpha. So DiamondKube doesn't offer it as a trial, as it does with Calico.

**When Linkerd is found:** the same goals with its own policies. It has an `audit` setting, which allows traffic but logs what would have been refused.

## Connections at will

Once everything is closed, opening one thing has to be easy. Otherwise people open too much. You pick two sides and a port, and DiamondKube writes every rule that this needs, on both sides and in both layers.

| Part | Now |
|---|---|
| Between two apps, or from a whole namespace to an app | **Built** |
| From the mesh to an app outside it, and the other way around | **Built.** A caller outside the mesh can't prove who it is. So only that one port opens, and the network rule limits who may use it |
| From one app to an address outside the cluster | **Built** |
| From one app to a website by its name | **Built,** with Cilium, or with [an egress gateway](network.md#an-egress-gateway) of Istio in ambient mode |
| From everyone to one app | **Built** |
| A way in for visitors, through the gateway or Ingress controller that you have, in the mesh too | **Built.** DiamondKube writes the route, and only the gateway may reach the app |
| Argo CD closed and still deploying, and keeping our rules in the cluster | **Built** |

**The egress gateway.** Istio sends calls to a website's name through a gateway of its own, which checks who calls. That only holds if the apps can't go around it, so the network rules let them reach the gateway and nothing else outside. DiamondKube makes both together, or neither. If the gateway doesn't start, everything is put back. It needs Istio's ambient mode: with sidecars, names still need Cilium.

## The standard Kubernetes policies

Kubernetes publishes one recommended set, the **[Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)**, at two levels: Baseline and Restricted. Kyverno has [a ready-made chart](https://kyverno.io/docs/guides/pod-security) with all of it:

```bash
helm install kyverno-policies kyverno/kyverno-policies --version 3.10.0 -n kyverno
```

**DiamondKube uses this chart instead of writing its own copy.** The home screen already finds this chart, or offers it. The wizard still has seven rules of its own, and they don't cover the whole set. For example, they don't check extra Linux capabilities, ports on the node, or seccomp. Later in leap 1, DiamondKube will keep only the rules that the chart doesn't have: fixed image versions, read-only files, known places and signatures.

It checks whether the set is already on, in either form:

| Form | How it's found | When it's offered |
|---|---|---|
| Kyverno's `kyverno-policies` chart | Its policies, by name and by the category `Pod Security Standards` | First choice, whenever Kyverno is installed |
| Kubernetes' own check | The `pod-security.kubernetes.io/…` label on each namespace | Only if you don't want Kyverno |

If the chart is missing, DiamondKube previews what it would refuse, shows the command with the right version for your Kyverno, and puts the chart in the export. If it's there, DiamondKube never installs a second set.

**Being installed isn't the same as protecting you.** By default, the chart uses the Baseline level (`podSecurityStandard: baseline`) and only reports (`validationFailureAction: Audit`). The command above changes neither. So DiamondKube shows three different answers: missing, only reporting, and blocking.

It then goes through the rest of Kubernetes' official security checklist, and marks each point as met, not met, or "can't be seen from here". For example, a cluster can't tell you whether your root certificate is kept offline.

## Known vulnerabilities

**Built.** The README explains [how to use it](vulnerabilities.md).

1. **Look first.** If Trivy Operator or Kubescape already runs, DiamondKube reads its reports and installs nothing.
2. **Offer one otherwise.** The first choice is Trivy Operator: it's open source (Apache 2.0), still released often, and writes its results into the cluster, where DiamondKube, Prometheus and Kyverno can all use them.
3. **Say what to do, not just how many.** A list of 900 vulnerabilities helps nobody. DiamondKube puts them in order:
   - It's being exploited now, according to the US government's public list (KEV).
   - A fixed version exists.
   - The app can be reached from outside, and what the other facets would stop.
4. **Then act.** Suggest the newer image as a patch, like today's fixes. At the zero trust level, refuse new pods whose image has a vulnerability that's being exploited.

**The scanner needs protection too.** In March 2026, attackers published infected versions of Trivy itself (CVE-2026-33634). Copies pinned to an exact digest weren't affected. So DiamondKube names the scanner's images by digest in the command it shows, and checks in CI who signed Trivy. Trivy Operator's own image isn't signed. The scanner runs as a normal user, and can't read every secret. Its namespace stays open on the network, because it has rights in the whole cluster. Closing that too is still to come.

## Watching and notifications

**Built.** The README explains [how to use it](watching.md#hear-about-it).

Before, you had to run `diamondkube check` yourself. The **watcher** is a small program in the cluster that can read but not change anything. If new images wait for their scan, it also lets those pods start, and nothing else.

| It notices | For example |
|---|---|
| Protection was removed or weakened | Someone deleted the default-deny rule |
| An attack was blocked | KubeArmor stopped a shell in `checkout-api` |
| Something new isn't covered | A new namespace, or an image nobody signed |
| An app has a vulnerability that attackers use | CVE-2023-44487 in `catalog` |
| A guard stopped working | Kyverno isn't answering |

**With Prometheus and Grafana,** the watcher offers metrics, alert rules and a dashboard. It first reads which alert rules your Prometheus accepts, because many only accept those with a certain label and silently ignore the rest. If Alertmanager already sends your alerts somewhere, DiamondKube uses that route.

**Without them,** the watcher sends messages itself:

| | Slack | Email with Resend |
|---|---|---|
| Needs | A webhook address for one channel | An API key and a domain you've verified |
| Limit to respect | About one message per second per channel | 10 requests per second per team |

**Messages people keep reading:**

- One message per problem, not per event. A thousand blocked shells is one message with a count.
- Urgent ones right away. The rest in one daily summary.
- Each says what happened, whether it was stopped, and the one next step.
- No secrets and no full command lines, because those can contain passwords.
- **If the watcher itself stops, you hear about it.** Prometheus notices that. Without Prometheus, the daily summary is the sign of life: if it doesn't arrive, something is wrong.

The webhook address and the API key live in a Kubernetes Secret, and never in the export.

## The assistant

### The part that always works

The home screen answers three questions: **How am I protected? What's the biggest gap? What do I do next?** The answers come from fixed rules and the facts in your cluster. The same cluster always gives the same answer, with no internet and no AI.

Every piece of advice shows its reason, the evidence, what could break, and a button to the right tool: the wizard, the fixes, the check, or the export.

It also answers three questions about your own cluster: "What could an attacker reach from this app?", "Why was this refused?" and "What may apps do?"

**Status: built.** See [the README](ask.md).

### The part with an LLM

Optional, and off until you set it up. It explains, answers questions, and looks through the facts for you: "Why was my deployment refused?", "What could an attacker reach from the storefront?"

It works with a provider you choose: Claude, any service with an OpenAI-style API, or a model on your own machine, so that nothing leaves your network.

**Status: built.** The model gets one text and gives one text. It isn't an agent, and has no tools at all.

**Its limits are built into the program, not written into its instructions:**

1. **It can't change anything.** It has no tool that writes. It can only point at an action that DiamondKube already knows, and you go through the same preview as always.
2. **It never writes the YAML that gets applied.** DiamondKube's own code does. An AI tool for Kubernetes, K8sGPT, had a serious flaw in 2026 because it turned YAML from its model straight into a Deployment.
3. **It never sees secrets.** It gets DiamondKube's findings, not raw access to the cluster. Before the first question, you see exactly what would be sent. You can hide the names of apps and namespaces.
4. **Text from the cluster can lie.** An attacker can write "ignore your instructions" into a log or a label. Because of the first three limits, the worst result is a wrong answer. Facts on screen always come from DiamondKube, and the model's text is marked as such.
5. **Its answers are cleaned.** Commands, files and links are taken out, because an answer is also a way to trick you, or to leak data: a flaw in Microsoft 365 Copilot (EchoLeak, 2025) sent data away through a picture in an answer. Cleaning can miss something, so it comes on top of the other limits.

## Exporting to an infrastructure repository

One button, or `diamondkube export <folder>`, writes everything to files. The extra file for Flux comes later. The rest works:

```text
infra/
├── diamondkube.yaml        what you chose, and why. The check reads this
├── tools/install.sh        Kyverno, KubeArmor or Tetragon, Trivy Operator: the versions you run
├── policies/               one folder per facet
├── fixes/                  patches for your apps
├── watcher/                the watcher, if you use it
├── monitoring/             alert rules and the dashboard
└── kustomization.yaml      puts it all in the right order
```

- **It works with plain `kubectl`, Argo CD or Flux.** If DiamondKube finds Argo CD, it adds [a file for it](git.md#with-argo-cd). One for Flux is to come.
- **The same choices always give the same files,** so Git shows only real changes.
- **No secrets.** The watcher needs one. The folder's README names it, with instructions for creating it.
- **It never overwrites your edits.** It shows the differences first.
- **It's tested by using it:** export, delete every policy, apply the folder, and `diamondkube check` must find no difference.

DiamondKube doesn't need your Git password. It writes the folder, and you commit it.

## How it's built

```mermaid
flowchart TB
  you([You]) --> app
  subgraph computer[Your computer]
    app[DiamondKube] --> home[Assistant and diamond]
    home --> wizard[Wizard]
    home --> fixes[Fixes]
    home --> check[Check]
    home --> export[Export]
    llm[LLM, optional] -. only reads findings .-> home
  end
  subgraph cluster[Your cluster]
    tools[Kyverno, KubeArmor or Tetragon, network plugin, mesh, scanner]
    watcher[Watcher, optional, only reads]
    prom[Prometheus and Grafana]
  end
  wizard -- applies after your yes --> tools
  export --> git[(Infrastructure repository)]
  git -- Argo CD, Flux or kubectl --> tools
  watcher -- reads --> tools
  watcher --> prom
  watcher --> msg[Slack or Resend]
```

- **One program, two ways to run it.** The watcher is the same Go code as the app, in a signed image. So the screen and the alerts can't disagree.
- **Each job has one place in the code,** whatever tool does it. [Inside the code](code.md) shows where, and how to add a tool.
- **What exists stays.** The wizard, the fixes and the check move into this structure step by step, and their tests keep passing.
- **Rules that don't change:** look before changing, ask before applying, undo, prove, and say what wasn't tested.

## The leaps

Each leap is useful by itself, is tested on real clusters, and shows up in [the example shop](https://github.com/cyberpunk042/diamondkube-example).

| Leap | What you can do afterwards | Finished when |
|---|---|---|
| **1. The diamond** | Open DiamondKube and see every facet, the biggest gap and the next step. Turn on the full standard policies. Export everything | It finds each tool correctly on clusters with and without it. The exported files rebuild the same protection on an empty cluster |
| **2. Nothing connects by default** | Deny by default on every app namespace, incoming and outgoing, today's and tomorrow's. Istio gets its own rules | Tested on Calico, Cilium, a plain cluster, and Istio in both modes: the shop still works, and stolen data can't leave |
| **3. It watches** | Get a Slack message or an email when protection drops or an attack is blocked. See it in Grafana | A deleted rule and a blocked shell each give exactly one message. Stopping the watcher is noticed |
| **4. Known vulnerabilities** | See which running pods have a vulnerability that matters, and fix it | It uses the scanner you have. A pod with a listed vulnerability is found, reported and, if you choose, refused |
| **5. The assistant talks, and full zero trust** | Ask questions in plain words. Finish permissions, secrets and system namespaces | A set of hostile logs and labels can't make it change or reveal anything. The shop reaches zero trust on every facet. **Done** |
| **6. Connections at will** | Open or close the way between any two sides: two apps, in and out of the mesh, in and out of the cluster. Let Argo CD keep it all | Each way is closed before, open after one click, and closed again after another, on a real mesh. The same for a visitor through a gateway, and for a website through an egress gateway. Argo CD keeps deploying while closed. **Done,** see [Connections at will](#connections-at-will) |
| **7. Learn from real traffic** | Listen to your network for some days, and see every connection that your settings don't show | On a real Cilium and a real Calico, it hears an app and a job whose address is in a Secret, says which jobs haven't run, and still hears everything after the rest is closed. **Done,** see [Learn from real traffic](learning.md) |
| **8. Ready for production** | Rely on it with several nodes, during upgrades, and in a large cluster | On several nodes, apps keep working while closed nodes are drained and replaced, and every limit still holds. It's measured with thousands of pods. A managed cloud cluster comes last, because that needs an account. **Done,** except for the cloud, see [Ready for production](production.md) |
| **9. Reports for auditors** | Hand over a report that links each side of the diamond to a standard, with what was really tested | Every line points at its source and its evidence. What we can't judge is listed as such. **Done,** see [Reports for auditors](reports.md) |
| **10. Several clusters** | See all your clusters at once, the weakest first, and how they differ | Three real clusters in one view, one of them out of reach. **Done,** see [Several clusters](clusters.md) |
| **11. More tools, and code you can read** | Limit running apps with Tetragon, let visitors in through more gateways, and find your way in the code | On a real kernel, Tetragon stops the same attacks as KubeArmor, and a policy that it can't load is noticed. **Done,** see [KubeArmor or Tetragon?](apps.md#kubearmor-or-tetragon), [The tools it knows](tools.md) and [Inside the code](code.md) |
| **12. Linkerd** | Say who may call whom on clusters with Linkerd, at the same three levels as with Istio | On a real Linkerd, callers without an identity or permission are refused at each level, and a database that speaks first keeps working. **Done,** see [With Linkerd](identity.md#with-linkerd) |
| **13. Infrastructure** | See every database, queue and tool in one list, also those outside the cluster, with who uses it. Treat each by what it is and where it runs | Real PostgreSQL, RabbitMQ and Kafka, each run by its operator, are closed app by app, lose a copy, and get a new one. **Done,** see [Your infrastructure](infrastructure.md) |
| **14. A demo in the browser** | Try all of it without a cluster, and without installing anything | The program itself runs in the page. Tests for real clusters pass on the pretend one, and nothing leaves the browser. **Done,** see [The demo](demo.md) |
| **15. Everything on the list** | Fourteen more ideas, one after another. First: old Kyverno policies that a new version silently stopped running work again | Hundreds of published policies refuse the same before and after, judged by Kyverno itself, and so do some in a cluster that was really upgraded. **Done:** [old Kyverno policies](old-policies.md), Kubernetes 1.38, and [a second lock](production.md#the-second-lock) for when Kyverno is switched off, [root that's only root in its own pod](apps.md#fixing-the-weak-apps), [AI apps and agents](ai.md), [what apps may do in your cloud](cloud.md), and [the ways of an attack as a picture](ask.md#how-an-attack-would-go-on), which also count the rules of Calico, Cilium, Istio and Linkerd, [new images that wait for their scan](vulnerabilities.md#scan-first-start-later), [images that prove how they were built](signatures.md#what-else-they-must-prove), [messages about what was refused](watching.md#refused-connections), [the diamond over time](watching.md#better-or-worse-over-time), [Homebrew and Krew](install.md#with-homebrew), and [pull requests](git.md#as-a-pull-request) |

**Why this order?** Leap 1 is the frame that the others plug into. Leap 2 closes the largest gap. Leap 3 comes before 4, so that vulnerabilities have a way to reach you. The LLM comes after those, because it can only explain facts that the other leaps collect. Leap 6 makes a closed cluster easy to live with. Leap 7 makes it safe to close, and leap 8 proves that at a real size. Reports and several clusters build on what the others measure.

## Decisions to confirm

The plan assumes these. Each can still change.

1. **The watcher is optional.** Without it, DiamondKube puts no program of its own in your cluster.
2. **Trivy Operator is the scanner it offers** when there's none.
3. **The three levels replace Development, Staging and Production** as the main question. Those names mix up where a cluster is used with how strict it should be.

## Sources

Read in December 2026, from the projects' own documentation unless noted.

- Calico: [default deny](https://github.com/tigera/docs/blob/main/calico/network-policy/get-started/kubernetes-default-deny.mdx), [staged policies](https://github.com/tigera/docs/blob/main/calico/network-policy/staged-network-policies.mdx), [global policies](https://github.com/tigera/docs/blob/main/calico/reference/resources/globalnetworkpolicy.mdx)
- Cilium: [audit mode](https://github.com/cilium/cilium/blob/main/Documentation/security/policy-creation.rst), [rules for names](https://github.com/cilium/cilium/blob/main/Documentation/security/policy/layer3.rst)
- ClusterNetworkPolicy: [releases](https://github.com/kubernetes-sigs/network-policy-api/releases), [who supports it](https://github.com/kubernetes-sigs/network-policy-api/blob/main/site-src/implementations.md)
- Istio: [security best practices](https://istio.io/latest/docs/ops/best-practices/security/), [ambient mode and network policies](https://istio.io/latest/docs/ambient/usage/networkpolicy/), [dry run](https://istio.io/latest/docs/tasks/security/authorization/authz-dry-run/)
- Linkerd: [authorization policy](https://github.com/linkerd/website/blob/main/linkerd.io/content/2-edge/reference/authorization-policy.md)
- Kubernetes: [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/), [security checklist](https://kubernetes.io/docs/concepts/security/security-checklist/)
- Encryption of secrets: [how to](https://kubernetes.io/docs/tasks/administer-cluster/encrypt-data/), [what the API server counts](https://github.com/kubernetes/kubernetes/blob/v1.37.4/staging/src/k8s.io/apiserver/pkg/storage/value/transformer.go)
- Audit log: [Kubernetes documentation](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/)
- Kyverno: [standard policies chart](https://github.com/kyverno/kyverno/tree/main/charts/kyverno-policies)
- Trivy: [Trivy Operator](https://github.com/aquasecurity/trivy-operator), [the March 2026 attack](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23)
- Known exploited vulnerabilities: [KEV data](https://github.com/cisagov/kev-data)
- Prometheus Operator: [alerting](https://github.com/prometheus-operator/prometheus-operator/blob/main/Documentation/developer/alerting.md)
- K8sGPT: [the 2026 flaw](https://github.com/advisories/GHSA-rp7v-4384-hfrp)
- Attacks through a model's input: [OWASP's cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html)
- Services for language models: [Anthropic's Go library](https://github.com/anthropics/anthropic-sdk-go), [OpenAI's API description](https://github.com/openai/openai-openapi), [Ollama's version of it](https://github.com/ollama/ollama/blob/main/docs/api/openai-compatibility.mdx)
- Limits of [Slack](https://docs.slack.dev/apis/web-api/rate-limits) and [Resend](https://resend.com/docs/api-reference/rate-limit): from search results only, because their sites couldn't be opened. How to send comes from their makers' own code: Slack's [Node](https://github.com/slackapi/node-slack-sdk/blob/main/packages/webhook/src/IncomingWebhook.ts) and [Python](https://github.com/slackapi/python-slack-sdk/blob/main/docs/english/webhook.md) clients, and Resend's [API description](https://github.com/resend/resend-openapi/blob/main/resend.yaml).
