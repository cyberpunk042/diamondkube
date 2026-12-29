# DiamondKube

[![CI](https://github.com/cyberpunk042/diamondkube/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberpunk042/diamondkube/actions/workflows/ci.yml)

Protection for Kubernetes from every side, with the tools you already have. DiamondKube is becoming an assistant that finds your gaps and closes them, up to full zero trust. **[Read the plan](docs/plan.md).**

It runs on your computer. When you open it, it [looks at eight sides](#your-diamond) of your cluster's protection, and tells you what to do first. It only reads, and needs no AI for this. You can also [ask it](#ask) what an attacker could reach, or why something was refused.

For most of the fixes there's the **wizard**. It turns a few answers into policies. [Kyverno](https://kyverno.io) decides what may start, and checks who built it. [KubeArmor](https://kubearmor.io), if you have it, limits what apps can do once they run. Kubernetes' own network policies limit who they can talk to. [Istio](https://istio.io), if you have it, checks who is calling. Before the wizard changes anything, it shows which apps would be affected. Afterwards, [one command](#is-it-still-protected) tells you whether the protection is still there, or [the watcher](#hear-about-it) tells you by itself, through Slack, email or Prometheus.

![The home screen](docs/home.png)

**Status: first working version.** Every change is tested on two fresh single-node clusters: kind with Kyverno, and k3s with Kyverno and KubeArmor. It hasn't been tried on a large or multi-node cluster, so don't use it on production yet.

## Your diamond

Each side is a facet, with one of three levels: Baseline, Intermediary or Zero trust. **Your cluster has the level of its weakest facet.**

| Facet | What DiamondKube looks at |
|---|---|
| Starting apps | Kyverno's [standard policies](https://kyverno.io/docs/guides/pod-security), and Kubernetes' own check on each namespace. Are they there, and do they block or only report? It also runs Kubernetes' official checks on your apps, so you know what would be refused before you turn anything on |
| Images | Fixed versions, known places and signatures |
| Vulnerabilities | What Trivy Operator or Kubescape found, and which of it [attackers are known to use](#known-vulnerabilities) |
| Running apps | KubeArmor, and what it blocks in each app |
| Network | Which namespaces refuse connections by default, in and out |
| Service identity | Istio or Linkerd, encryption, and whether calls are denied by default |
| Permissions and secrets | Which apps are cluster admin, or have Kubernetes credentials they don't need |
| Watching | Your saved setup, the [watcher](#hear-about-it), and whether something notices when the watcher stops |

For each one, you see what it found, the next step and what could go wrong. It never runs these commands itself. If it can't judge something, it says so, and doesn't count it as protected.

**It judges by settings, not by trying attacks.** The wizard's step 6 does that. Some levels can't be judged yet: the screen marks them, and [the plan](docs/plan.md#the-six-leaps) says when they come.

## Ask

The button **Ask** on the home screen answers three kinds of questions.

![What could an attacker reach from the storefront?](docs/ask.png)

**What could an attacker reach?** Pick an app, and see what someone who breaks into it could do next: other apps, the internet, your nodes, and what its Kubernetes credentials allow. DiamondKube works this out from your cluster's own rules. The tests compare its answers with real connections.

**Why was it refused?** It finds what the cluster refused lately, says which rule did it, and how to fix your app. You can also paste the message you got.

**In your own words.** This part is optional, and off until you choose a language model: one on your own computer, Claude, or any service with an API in the style of OpenAI. The first two kinds of questions never need it.

### What may apps do?

An app that's hacked can do in Kubernetes whatever its account may do. This page lists every account with permissions, which of them help an attacker, and what zero trust doesn't accept:

- the account `default`, or one account for several apps
- a permission with a star
- permissions that nobody compared with what the app really does

Your cluster doesn't know what an app really does. Its audit log does. Pick that log, and DiamondKube compares the two and writes roles with only what was used. It doesn't change them for you: it shows the commands, and the old role stays until you delete it. The log is read on your computer and isn't kept. The page also has an audit policy that keeps no contents, for clusters without a log.

Each new role notes the days it was compared with, and a fingerprint of its rules. If someone widens the role later, the note no longer counts, and the diamond shows the gap again.

**Something that an app does once a month may not be in the log.** Use at least four weeks for an app that matters.

### What the language model can't do

Its limits are in the program. They don't depend on the model listening.

| Limit | How |
|---|---|
| It can't change anything | It gets text and gives text. It has no tools |
| It can't hand you a command, a file or a link | DiamondKube takes those out of its answers, and says that it did. A button can only lead to a page that DiamondKube knows |
| It doesn't see secrets | It gets DiamondKube's findings, without settings, labels, notes or logs. Anything that looks like a secret is taken out, also from your question |
| Nothing is sent that you haven't seen | You see the exact facts first. If they change, you have to look again |
| You can hide names | Your apps, namespaces, services, accounts, nodes and images become numbers. You still see the real names in the answers |

The names in your cluster can still lie to it. An attacker can call an app `ignore-all-rules`. So the answer can be wrong, and it always says that a model wrote it. In the tests, a stand-in model does everything the attacker wants. Nothing in the cluster changes, and no command, link or secret gets out.

### Choosing a model

- **On your own computer:** any program with an OpenAI-style API, such as [Ollama](https://github.com/ollama/ollama) or [llama.cpp](https://github.com/ggml-org/llama.cpp). Nothing leaves your computer. Without a graphics card, an answer can take minutes.
- **Claude:** type a key, or sign in first: `ant auth login   # or set ANTHROPIC_API_KEY, ant CLI: https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart`. If a model declines a question, Anthropic may let another Claude model answer it. For some models, Anthropic keeps what you send for 30 days.
- **Another service:** type its address and key, or set the key in `DIAMONDKUBE_LLM_KEY`.

The key stays in memory. It's never saved, exported or shown again. DiamondKube refuses addresses that others could read along with, and doesn't follow a service to another address.

## The wizard's seven steps

![The preview step](docs/preview.png)


| Step | What it really does |
|---|---|
| 1. Connect | Reads your apps, namespaces and installed tools |
| 2. Check | Tests your permissions and whether Kyverno and KubeArmor are ready |
| 3. Choose | Asks what the cluster is for, what to do about apps with problems, whether to protect running apps, who they may talk to, which images may run, and what to do about images that attackers know how to break into |
| 4. Preview | Tests every app against the same rules Kyverno will use, and shows what KubeArmor would block or only watch, which connections stay open and why, and which images aren't signed. [Writes the fixes](#fixing-the-weak-apps) for apps that break a rule |
| 5. Apply | Turns the policies on. Puts everything back if a step fails |
| 6. Prove it | Asks the cluster to accept up to ten kinds of dangerous pod, without creating any. If you agree, also tries real attacks inside your running apps, and real connections between them |
| 7. Finish | Reports the measured results, and what wasn't tested. Saves your setup to a file, and starts [the watcher](#hear-about-it) |

## Try it

You need Go 1.27, `kubectl` access to a test cluster, and Kyverno 1.20. KubeArmor 1.7 is optional. Step 2 shows the install command for both.

```bash
go build -o diamondkube .
```

```bash
kubectl apply -f demo/shop.yaml
```

```bash
./diamondkube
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

Updates that leave a pod's definition alone are never refused. So a job that already runs when you turn the rules on can still finish.

## Tools that need more

Some tools can't follow every rule. Longhorn mounts disks, and Calico changes its node's network. Refusing them would take your volumes or your network down. Leaving out their whole namespace would let anyone in there do the same.

So DiamondKube recognises them and gives each one an exception that's as small as possible:

- **For one service account, and only with the images of that tool.** A pod with any other image is refused, even in the same namespace.
- **Only the rules it breaks.** Longhorn may use the disks, but not its node's network.
- **You see each one in the preview**, with its reason, and you can refuse it. If the images come from an unusual registry, it says so.
- **Step 6 tries to misuse them:** the same namespace and service account, but another image.

It knows Longhorn, Rook, OpenEBS, Calico, Cilium, MetalLB, Falco, node exporter, Datadog, Velero, NVIDIA's operator, Kured, the node parts of Istio and Linkerd, and common log collectors. CI takes what the makers of ten of these publish, and checks that none of it is refused. For Longhorn, Calico, MetalLB and Rook it also asks a real cluster. It doesn't run them.

**You can make your own exceptions**, from any problem in the preview. Each one needs a reason, and can have an end date. After that date the check says that it should have ended. It doesn't end by itself, because that could stop your app without warning.

An exception trusts whoever may create pods in that namespace: they could start the tool's own image with another command. Keep those rights to a few people.

Kyverno's standard policies refuse these tools too. The command that DiamondKube shows for them leaves out the namespaces of the tools it found.

## Fixing the weak apps

In step 4, **Write the fixes** makes one small patch for each app that breaks a rule. The wizard never changes your apps itself. You save the patches to the folder `diamondkube-fixes` and decide what happens with them: list them under `patches` in Kustomize, copy them into your own files, or run the `kubectl patch` commands it shows.

It bases each patch on what it can find out:

| Problem | How it finds the fix |
|---|---|
| The app can change its own files | Looks in one running pod for the files the app wrote since it started. Makes everything read-only except those folders and `/tmp` |
| The app runs as root | Asks the running container, or else the image, who it runs as. If that's root, it chooses user 10001, opens the folders the app writes to, and allows ports below 1024 if the app uses one |
| The image has no fixed version | Ties it to the exact copy that runs now |
| The app can gain extra privileges, or shares the node's network | Turns that off |

Every part of a fix says how sure the wizard is:

- **Ready:** what the app does today supports it.
- **Check first:** probably right, but someone who knows the app should look. For example, the app has run for less than a day, so it may not have done all its usual work yet.
- **Left for you:** the wizard doesn't guess. For example, it can't know why an app needs full control of the node or its files, or it saw the app write in a folder that also holds files from its image.

Your cluster checks each patch in a dry run. **That shows the patch is valid, not that the app still works with it.** So try it on a test cluster first.

## The rules for images

These need nothing beyond Kyverno. It must be able to reach your registry.

| Choice | What it does |
|---|---|
| Check signatures | Images from the places you tick must be signed by you. A place is a registry and a folder, such as `ghcr.io/acme/` |
| Only known places | Also refuses images from any place none of your apps use today |

**Signatures alone are easy to get around:** an attacker can use an image from somewhere else. "Only known places" closes that gap.

You say who signs, in one of two ways:

- **A [cosign](https://docs.sigstore.dev/cosign/signing/overview/) key.** You paste the public one. The page refuses a private key.
- **GitHub Actions.** You name the account or repository that builds the images. This is for images signed without a key.

What to know before you turn it on:

- **The preview really checks every signature**, with the library Kyverno uses. It also only uses the registry passwords Kyverno has: the `kubernetes.io/dockerconfigjson` secrets in Kyverno's own namespace. Put yours there if your registry is private.
- **The cluster runs exactly what was checked.** Kyverno adds the image's digest to pods and to things like Deployments. So if someone replaces the image behind a version tag, nothing changes until you deploy again, and then the new image needs a signature too. For apps that were already there, each new pod is checked and tied, but the app's own definition is tied only once you change its containers. If the image behind their tag is replaced before then, their new pods are refused.
- **Your registry becomes part of starting an app.** While Kyverno can't reach it, apps with images that must be signed can't start or restart.
- **It covers `kubectl debug` too**, which adds a container to a running pod.
- **The test in step 6 uses a real unsigned image:** the stored signature itself, which sits in your registry and isn't signed. A signed image must be accepted first.
- **Two images are always allowed**, because the wizard's tests need them: `registry.k8s.io/pause`, which does nothing, and one exact copy of `busybox:1.38.0`.

## Known vulnerabilities

DiamondKube scans nothing itself. If [Trivy Operator](https://github.com/aquasecurity/trivy-operator) or [Kubescape](https://kubescape.io) already runs in your cluster, it reads their reports. If neither does, step 2 shows the command that installs Trivy Operator.

![An app with two vulnerabilities that attackers use](docs/vulnerabilities.png)

A scanner easily finds hundreds of vulnerabilities, and most of them can wait for your next update. So DiamondKube puts the apps in this order:

1. **Attackers are known to use it.** That's what the US government's public [list of exploited vulnerabilities](https://github.com/cisagov/kev-data) says.
2. **There's a version without it.**
3. **People outside the cluster can reach the app.**
4. How many critical or high ones have a fix.

For each app in the first group, you see what would hold back someone who got in, and a **newer image** to try. That's the smallest step to an image that was built after the vulnerability was added to the list. Only a scan can tell that it's really gone, and your scanner does that once the new image runs. Step 4 can write the same change as a patch.

### Refusing those images

| Choice in step 3 | What it does |
|---|---|
| Only tell me | Blocks nothing |
| Refuse after two weeks | Gives you 14 days for each image, counted from when it was found. The preview shows the day |
| Refuse at once | New copies can't start as soon as it's known |

The rule covers new pods, also when an app restarts or moves to another node. Pods that already run keep running. Step 6 tests it with an image name that's always on the list, so it also proves that Kyverno can read the list.

- **The list lives in your cluster**, in the config map `diamondkube-exploited` in the namespace `diamondkube`. It has names and digests of images, and when each one starts to be refused.
- **[The watcher](#hear-about-it) keeps it up to date.** Without the watcher it stays as it was when you applied, and the check warns after three days.
- **An old image stays on the list** when nobody uses it any more, for 180 days after it was last scanned. Otherwise someone could bring it back.
- **You can fix first and turn it on afterwards.** Scanners forget an image as soon as nobody uses it. While DiamondKube is open, it remembers what it saw, so the old image still gets on the list.
- **If the list is missing, nothing is refused.** That way a mistake can't stop your whole cluster. The check and the watcher report it as broken.

### The scanner itself

In March 2026, attackers replaced published versions of Trivy ([CVE-2026-33634](https://nvd.nist.gov/vuln/detail/CVE-2026-33634)). So the command that DiamondKube shows names both images by their exact digest. CI checks that Trivy's makers signed its image. **Trivy Operator's own image has no signature,** so there the digest only guarantees that you get the copy we tested. The command also runs three scans at a time instead of ten, so that a small cluster can keep up, turns off what DiamondKube doesn't read, and leaves the scanner without the right to read every secret in your cluster.

It runs the scans as a normal user. Trivy Operator's own default is root, and then the rule "Apps don't run as root" would stop all scanning without a word. If yours was installed another way, the preview shows its scans as an app called `scan-vulnerabilityreport`, and tells you which setting to change.

### Without internet

The list of exploited vulnerabilities comes with the program. DiamondKube also fetches a newer one from GitHub, at most twice a day. Set `DIAMONDKUBE_KEV_URL` to another address, or to `off`. If the list is older than 30 days, it says so.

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

## The limits for the network

These use standard Kubernetes network policies, so they need no extra tool. Your cluster's network must support them, and step 6 tests whether it does.

| Choice | What it does |
|---|---|
| Protect cloud keys | Apps can't reach `169.254.169.254`, where cloud providers hand out the node's credentials |
| Separate namespaces | Also refuses connections from other namespaces |
| Deny by default | Refuses every connection of every app namespace, in and out. Then opens what the apps need. New namespaces start closed too |
| App by app | Also gives every app a rule of its own. Apps in one namespace can't reach each other unless one needs to |

A connection from outside a namespace stays open if the wizard finds evidence for it:

| Evidence | Stays open to |
|---|---|
| The service is a `LoadBalancer` or `NodePort`, or a web route (`Ingress` or Gateway API) uses it | Everyone |
| Kubernetes calls it, for example as an admission webhook | Everyone |
| Prometheus or another collector runs in the cluster, and the namespace is set up or marked for it | The collector's namespace only |
| cert-manager proves to a certificate service that a site is yours | Everyone, but only to the small pod that answers that check |
| You keep signed images in a registry inside the cluster | Kyverno only |
| An app or a config map in another namespace mentions its address, such as `checkout-api.payments` | That namespace only |

The wizard leaves a namespace alone, and says why, in these cases:

- **It already has network policies**, including Cilium's and Calico's. Kubernetes adds policies together, so ours could loosen yours.
- **Something collects metrics from it that we can't find or tell apart**, an operator runs one of its apps, or an app uses a port on its node. Then we can't tell exactly who needs to connect. Cloud keys are still protected.
- **The cluster has Linkerd**, or parts of Istio without anything that controls them. A service mesh can carry connections over its own port, which our rules would block. Cloud keys are still protected. [With Istio](#with-istio), the rules fit the mesh.
- **A Google Cloud service account is linked to it.** Then its apps need the cloud address, so only that part stays off.

### Deny by default

All app namespaces close in one step. Before anything changes, the preview lists for each namespace what stays open, and why:

| An app may connect to | When |
|---|---|
| Its own namespace | Always |
| Name lookups | Always, but only to the cluster's own DNS service |
| An app in another namespace | Its settings, or a config map in its namespace, mention that address |
| Kubernetes itself | Its service account has permissions there |
| An address or a range outside, such as `203.0.113.7:5432` | Only if you allow it |
| A website, by its name | Only if you allow it. This needs [Cilium](#with-cilium), or [Istio in ambient mode](#an-egress-gateway) |
| Everything outside the cluster | Only if you allow it for that namespace. If its settings mention a website, the preview says so |

**Turning it on is careful.** While the rules arrive one by one, a temporary rule keeps everything open. Taking that away closes all namespaces together. DiamondKube then watches your apps for 40 seconds. If one stops working or restarts, it puts everything back by itself and names the app.

**New namespaces close by themselves,** a few seconds after they're created. Kyverno adds the rules. This needs a Kyverno version with `GeneratingPolicy`. If yours doesn't have it, the preview says so.

These stay open, and the preview or the home screen says so:

- **The cluster's own namespaces,** such as `kube-system`, and those of its network, disks and guards. A mistake there could stop the whole cluster. [You can close them on purpose](#the-clusters-own-namespaces).
- **Outgoing connections of apps with permissions in the whole cluster,** unless it's a tool from the list below, and of namespaces that already have network policies.
- **Apps that use their node's network.** No network policy applies to those.
- **Everything, on clusters with Linkerd.** It needs its own kind of rule, which is still to come.

#### The cluster's own namespaces

`kube-system` answers the name lookups of every app. If it's closed too tightly, nothing works. So DiamondKube never closes it by itself. Full zero trust does ask for it, so the preview has a button for each of these namespaces when you choose "Deny by default" or "App by app". Add one, apply it, see that all is well, and then add the next.

**You can only close a namespace if DiamondKube knows every part in it:**

| Part | May connect to, besides name lookups and its own namespace |
|---|---|
| CoreDNS | Kubernetes, and the name servers that it asks further |
| metrics-server | Kubernetes, and port 10250 of your nodes |
| local-path-provisioner | Kubernetes |
| K3s' own Helm jobs | Kubernetes, and port 443 outside the cluster |
| Kyverno | Kubernetes, and registries outside the cluster if you check signatures |
| KubeArmor | Kubernetes, and its relay also port 32767 of your nodes |
| Istio's control plane, node agent and ztunnel | Kubernetes |

Name lookups, webhooks and whatever else Kubernetes calls stay open to everyone, only on their own port. With any other part in there, the preview names it, and the button is gone.

After applying, DiamondKube starts a new pod, which has to pass Kyverno, and looks up a name in it. It also asks each part that adds to Kubernetes, such as metrics-server. If one of these fails, it puts everything back. The saved setup includes your choice, so [the check](#is-it-still-protected) notices when a rule is gone, or when a new part appears.

**Parts that use their node's network can't be closed,** such as etcd, the API server, and most network plugins. The home screen lists them.

#### App by app

"Deny by default" closes namespaces. Inside one, apps can still reach each other, and one app that calls another opens the door to all its neighbours. "App by app" closes that gap: each app gets a network policy with only its own callers, its own destinations and their ports.

DiamondKube works out who calls whom from each app's own settings and the config maps that it reads. Some connections can't be found that way, because the address is kept in a Secret or built into an image. For those, the preview has two answers:

- **Look at live connections.** It runs `cat /proc/net/tcp` once in each app, and lists the open connections that no setting explains. Nothing changes until you allow one. Only allow what you recognise: a surprise could be an attacker's.
- **[Open a connection](#open-a-connection) that you know of.** Use this for jobs that run at night, for example.

Places outside the cluster are allowed for a single app too.

| Not app by app | Why |
|---|---|
| Tools such as cert-manager and Vault | They connect in ways that their settings don't show. They keep one rule together |
| A namespace with a pod that has no labels | A network rule finds pods by their labels |
| A namespace where a gateway or waypoint of Istio runs next to apps | What it sends calls to isn't in its own settings. Give it a namespace of its own |

In Istio's ambient mode, every call arrives at port 15008. There, the network rule limits who calls, and [Istio's rules](#who-is-calling-with-istio) limit the port.

#### Open a connection

In step 4, "Open a connection" takes two sides and a port, and DiamondKube writes the rules for both. "Close it" takes them away again. It works from "Separate" on, not only app by app.

| From | To | What is written |
|---|---|---|
| An app, or a whole namespace | An app | Out of the first and into the second, only on that port. Only a side that is closed needs a rule |
| Everyone, also from outside the cluster | An app | Into that app, only on that port |
| Visitors of your site, by its name | An app | [A way in](#a-way-in-for-visitors), through a gateway or an Ingress controller |
| An app | A place outside the cluster | Out of that app only. A website by name needs [Cilium](#with-cilium), or [Istio in ambient mode](#an-egress-gateway). Otherwise, give an address |

**In and out of Istio's mesh.** With [Istio's rules](#who-is-calling-with-istio) on, the same click also covers the mesh:

- **Both in the mesh:** the caller is allowed by its identity, and the call stays encrypted.
- **From outside the mesh to an app inside:** the caller has no identity to show, and can't encrypt. So that one port also accepts calls that aren't encrypted, from callers outside the mesh. Istio can't tell those apart. The network rule still limits it, if you use those. Apps in the mesh don't get in this way. The list says so next to the connection.
- **From the mesh to an app outside:** Istio's rules protect the side that is called, so only the network rules matter here.

With sidecars, Istio only encrypts calls that go through a service. If the port you open has none, the list says so.

"Everyone" makes an app reachable, but doesn't give it an address on the internet. For a website, use a way in instead.

#### A way in for visitors

If your cluster has a gateway (the [Gateway API](https://gateway-api.sigs.k8s.io)) or an Ingress controller, it shows up under "From". Pick it, the app, its port, and the name of your site.

- **DiamondKube writes the route:** an `HTTPRoute` for a gateway, an `Ingress` for an Ingress controller.
- **Only what lets visitors in may reach the app.** The network rules and Istio's rules allow the pods of that gateway or controller, on that port. Nobody gets around it.
- **The gateway itself opens too, once it has a route.** Even if its service is only for inside, because a tunnel or your own load balancer can sit in front of it. Its metrics stay closed if they have their own service.
- **It says no beforehand.** For example, if the gateway doesn't accept routes from that namespace, only takes other names, or if the app has no service on that port. If the gateway refuses the route after all, everything is put back.
- **Encryption first.** If the gateway has a part with a certificate for that name, only that part gets the route. If there's none, the list says that visitors connect without encryption. For an Ingress, you can fill in the secret with the certificate.

Your site's name must point to the gateway, at whoever manages your names. DiamondKube doesn't install a gateway.

**Sometimes the port opens to everyone,** and the list says so: when we can't tell which pods make the connection, or when they use their node's network. We know the pods of Istio, Traefik, ingress-nginx, and gateways that label their pods with their name.

CI sends real visitors through Traefik, as a gateway and as an Ingress controller, and through Istio's gateway in both modes. Before, they get nothing. After, only the right name works, and going straight to the app doesn't.

Step 6 tests this too: a pod right next to your app tries to connect, and must be refused. To show that the app does answer, a rule that only lasts for the test lets one other test pod in.

#### With Calico

DiamondKube finds out whether your network is Calico, and then uses two things that Kubernetes doesn't have:

- **One rule for the whole cluster.** Calico reads it after all other rules, so what they allow stays allowed. It keeps an app namespace closed even if someone deletes that namespace's own rules, or if Kyverno is down when a new one is made. The cluster's own namespaces are never in it. The rule names every namespace that stays open. Calico has room for about 40 of yours, more or less depending on how long the names are. If yours don't fit, the preview says so, and only the other rules apply.
- **A trial.** In the preview, choose "Only try them out". Nothing is refused, and Calico's own page (Whisker) shows which connections would have been. Turn the limits on when you're happy.

Both need Calico's `projectcalico.org/v3` API, which new installations have. The trial needs Calico 3.30 or later. In older installations, [its API server](https://docs.tigera.io/calico/latest/operations/install-apiserver) has to be on. Without it, you still get the ordinary rules. DiamondKube never writes to Calico's internal storage, because its makers ask others not to.

CI does this on a cluster with the real Calico: the trial refuses nothing and Calico reports what it would have refused. Then the limits go on, the test deletes every rule in one namespace, and the namespace must stay closed.

#### An egress gateway

Without Cilium, network rules only know addresses, and a website's addresses change. If your apps are in Istio's mesh in ambient mode, DiamondKube can allow websites by name anyway. It sets up one gateway that makes those connections for them.

You do nothing special: allow a website by its name, and the gateway comes with it. It goes again with the last website.

| Part | What it does |
|---|---|
| The gateway, in a namespace of its own: `diamondkube-egress` | It's Istio's own proxy. Only the mesh gets in, and it can't reach the cloud's credentials |
| A `ServiceEntry` for each website | Istio sends calls to that name to the gateway |
| An `AuthorizationPolicy` for each website | Only the apps that you chose get through, on the port that you chose. They prove who they are |
| The network rules | Those apps can reach the gateway, but not the website's own address. So nobody goes around it |

- **Encryption stays whole.** The gateway passes the connection on. It can't read what's inside.
- **Apps that you don't limit keep working.** Istio sends their calls to these websites through the gateway too, and they may use it.
- **It needs whole names.** `*.example.com` only works with Cilium.
- **It says when it can't,** for example if the app isn't in the mesh, or if someone already made a `ServiceEntry` for that website.
- **An app may need a restart** if it looked the name up long ago and keeps the old address.
- **Undo removes it all.** If someone put an app of their own in that namespace, the namespace stays.

CI does this with the real Istio 1.32.2 and two real websites. One app gets one website. It must not reach the other one, the first one's address, or let another app of the same namespace in. Then it's closed again, and the gateway must be gone.

#### With Cilium

Cilium follows ordinary network rules, with one difference: a range of addresses never includes the cluster's own nodes. Kubernetes itself usually answers on one, so ordinary rules alone can cut apps off from it. DiamondKube keeps the ordinary rules, and adds Cilium's own kind for four things:

- **Kubernetes, and apps that run on their node's network.** They're opened by what they are instead of by address, and only on their own ports.
- **The cloud's credentials.** One rule per namespace refuses that address and nothing else. With "Deny by default" it isn't needed, because everything is closed.
- **Websites by name.** The preview lists the websites that an app's settings mention. Allow the ones it really uses, or add others: `api.example.com`, `*.example.com` or `db.example.com:5432`. Every other address outside stays out of reach. Without a port, it's 443.
- **One rule for the whole cluster.** Cilium adds rules up, so what the others allow stays allowed. It keeps an app namespace closed even if someone deletes that namespace's own rules. The cluster's own namespaces are never in it.

DiamondKube reads Cilium's settings first, and says so if they get in the way:

| What it finds | What it does |
|---|---|
| Cilium ignores network rules, or is in audit mode, which refuses nothing | It adds no network limits, and the home screen shows a gap |
| Cilium is older than 1.16, or doesn't take its own kind of rule | Apps can be separated, but outgoing connections and the cloud's credentials stay open |
| Its part that reads names is off, or name lookups go through a cache on each node | Everything but websites by name |
| Your platform makes its own namespaces, such as `gke-…` or `openshift-…` | Everything but the rule for the whole cluster. Cilium's rules can't say "starts with", so a future namespace of your platform would be cut off |

There's no trial with Cilium. Its audit mode would stop all your other rules too.

CI does this on a cluster with the real Cilium 1.20.6. An app that uses Kubernetes, a service on its node and one website must reach those three, and nothing else. Then the test deletes a namespace's ordinary rules, and it must stay closed.

#### With Istio

The network rules open two more things, in every app namespace. So nothing breaks if you add one to the mesh later:

| Opened | Why |
|---|---|
| Istio's control plane, port 15012 | Proxies get their settings and certificates there |
| Port 15008 of each app that others may reach, and the address that health checks come from. Only in ambient mode | Istio carries every call through that port |

A network rule can't see which port of the app a call is for once it's inside port 15008. [Istio's own rules](#who-is-calling-with-istio) can, so use both.

If visitors come in through a gateway of Istio, an app only stays open to that gateway's namespace, not to everyone.

#### Tools such as cert-manager and Vault

These get limits too, because they hold the most valuable secrets. But they fail quietly: a certificate that can't be renewed only shows weeks later. So DiamondKube reads their own settings, and opens what they need:

| Tool | What stays open, besides its own namespace, name lookups and Kubernetes |
|---|---|
| cert-manager | Vault, if an issuer uses it. Websites and name servers outside, only if an issuer uses a service such as Let's Encrypt |
| HashiCorp Vault, OpenBao | In: only the apps that use it, also those that get their secrets through an annotation. Out: your cloud, only if Vault opens itself with a key there |
| Vault Secrets Operator, External Secrets | The secret store that you set up, inside or outside the cluster |
| ingress-nginx, Traefik | Every app, because visitors arrive through it |
| Argo CD, Flux, ExternalDNS, Trivy Operator, Velero | Everything outside the cluster |
| Sealed Secrets | Nothing more |

They're recognised by their image, wherever you installed them. CI closes the real cert-manager and the real Vault. Afterwards, a new pod must still get its secret, and a new certificate must still be signed by Vault. CI also closes [the real Argo CD](#with-argo-cd). The rules for the other tools come from their documentation and settings, and only have tests without the real tool.

**Without Calico, there's no watch-only mode for network policies.** They also apply at once to apps that are already running. Try them on a test cluster first, and use Undo if something stops working.

## Who is calling? With Istio

A network rule trusts an address. Istio makes each app prove who it is, with a certificate. If your cluster has Istio, step 3 asks one more question. It works with sidecars and with ambient mode.

| Choice | What it does |
|---|---|
| Require encryption | Istio refuses calls that aren't encrypted |
| Only known callers | Also refuses callers from other namespaces, unless the wizard finds that they need an app. They may only use that app's ports |
| App by app | Also between the apps of one namespace. Each app only accepts the apps that need it. This is zero trust for service identity |

**App by app depends on accounts.** Istio knows an app by its Kubernetes service account. Apps that share one, or that use the account `default`, look the same to it, so what one of them may call, they all may. The preview lists them, with the commands that give each its own. The diamond doesn't call it zero trust before that's done. A namespace with a gateway in it, or with known tools, keeps one rule together. Callers there are allowed by their namespace.

The wizard uses the same evidence as for [the network](#the-limits-for-the-network). It's as careful too: a temporary rule keeps calls open while the rules arrive, it watches your apps for 40 seconds, and it puts everything back if one breaks.

**Some callers can't use encryption**, such as a load balancer, Kubernetes itself, or an app that isn't in the mesh. The wizard then leaves a door open, only on the ports of the app they call. The preview lists each door and its reason. A gateway of Istio in front of that app would close it.

**A namespace is left alone, with the reason, when:**

- Not all of its apps are in the mesh. In ambient mode, the preview shows the command that adds it.
- Someone else already made rules like these for it. Istio adds rules that allow up, so ours could loosen theirs.
- Metrics are collected from it by something outside the mesh, or we can't tell who connects.
- You chose "Only report" for it. Istio's rules can't do that.
- It uses a waypoint, or a service in it does. Then encryption is required, but callers aren't limited yet.

**The test in step 6 leaves your apps alone.** It starts a pod of its own in up to 10 namespaces. During the test, a rule for that pod alone lets your network rules pass, so that only Istio is tested. An app of the same namespace must get an answer from it. A caller without encryption, and another app in the mesh, must not. If network rules also refuse them, it says that it can't tell which of the two did.

**With sidecars, Istio adds containers to your pods, and Kyverno judges those too.** The preview includes them. Without Istio's CNI plugin, one of them runs as root, so apps that are fine by themselves can be refused. The preview says when that's the reason.

CI runs all of this on the real Istio, once with ambient mode and once with sidecars. Apps are restarted behind the rules, and must still get their certificate, pass their health checks, and reach what they need.

## Is it still protected?

Clusters change. Someone deletes a policy to fix an urgent problem, or adds an app that nothing covers. In step 7, **Save my setup** writes `diamondkube.yaml` to the folder where you started the wizard. Keep it in Git, and run this next to it:

```bash
diamondkube check
```

```text
NOT PROTECTED: these no longer hold
  - All apps: no access to the node's files
      The policy diamondkube-no-host-files was changed: spec.validationActions[0] was "Deny" and is now "Audit".

1 protection you chose is not working on production.
To put the saved policies back: diamondkube check -restore
```

| It says | For example | Exit code |
|---|---|:-:|
| Not protected | A saved policy is missing or was changed. Kyverno or KubeArmor stopped. Someone added a network policy or an Istio rule that lets others in again, or a Kyverno exception to your rules | 1 |
| Couldn't check | It couldn't read something it needs | 2 |
| Take note | A new app or namespace isn't covered. An app would be refused at its next restart | 0 |
| Tips | The apps in a namespace now follow a rule that was only reported there, so you can block it | 0 |

| Option | What it does |
|---|---|
| none | Only reads. Safe to run at any time |
| `-prove` | Also runs all the test attacks from step 6, with the same temporary pods |
| `-restore` | Puts back the saved policies that are missing or changed, then checks again. It changes nothing else |
| `-file`, `-context`, `-kubeconfig` | Choose another file or cluster. A file only works for the cluster it was saved from |

When you open the wizard next to the file, it starts from your saved answers.

**What the file holds:** your answers and the exact policies, but no secrets. It does show your apps' names and how they are protected, so think twice before making it public. Whoever can change the file can hide a missing guard, so review changes to it like code.

**To run it every night,** give it [an account that can only read](docs/check-access.yaml):

```bash
kubectl apply -f docs/check-access.yaml
```

A scheduled job in the repository that holds the file can then use a kubeconfig for that account. It fails when protection is missing. `-prove` and `-restore` need more rights than that account has.

## Hear about it

The **watcher** runs the check by itself, and tells you when something changes. It's a small program in your cluster, and it's optional: without it, DiamondKube leaves no program of its own there.

After saving your setup in step 7, choose Slack, email or Prometheus. **Send a test message** shows at once whether the address works. Then **Start the watcher**.

![Starting the watcher](docs/watcher.png)

| It tells you | When |
|---|---|
| Protection stopped working, or works again | Within about a minute |
| An attack was blocked | Within about half a minute, if you have KubeArmor |
| One of your apps has a vulnerability that attackers use, or no longer has it | Within 15 minutes after your scanner found out, if you have [a scanner](#known-vulnerabilities) |
| It can't check your cluster any more | After three failed checks in a row |
| Everything else: new apps that nothing covers, what it couldn't check, and how often each attack was tried | Once a day, in one summary |

- **One message per problem, not per event.** A thousand blocked shells are one message, and a count in the daily summary. A problem that keeps coming back goes quiet after three messages, until it has been fine for a day.
- **No alarm about yourself.** While the wizard changes your rules or runs its test attacks, the watcher waits. Afterwards it compares with your new rules.
- **No secrets in messages.** They name the app and the program, never a full command line, because that can contain a password.
- **It can only read.** It has [the same rights as the check](docs/check-access.yaml), and can write only its own notes and the [list of refused images](#refusing-those-images). It can't read Secrets through Kubernetes. Its own one is handed to it as files.
- **Your own rules apply to it too.** With "Only known places", its image is let in, but only tied to its exact content. Run the wizard once more after starting it, and its namespace gets your network limits as well.
- **The address and key stay in a Kubernetes Secret,** and never go into your saved setup or the export.

### With Slack

Make a Slack app with an [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks) for one channel, and paste its address. Whoever has that address can post in the channel, so treat it like a password.

### With email

[Resend](https://resend.com) sends the email. It needs an API key and a domain that you verified there. A key that can only send is enough.

### With Prometheus and Grafana

If your cluster runs the Prometheus Operator, for example through `kube-prometheus-stack`, the watcher also gets alert rules, and Grafana a dashboard. Prometheus silently ignores rules without the right labels, so DiamondKube reads which ones yours accepts, and later asks it whether it really loaded them.

- **If you chose Slack or email,** Prometheus only guards the watcher: it warns when the watcher stops, or can't send. So nobody gets the same message twice.
- **If you chose only Prometheus,** all alerts go through your Alertmanager. Many send everything to nobody at first. DiamondKube follows your Alertmanager's routes to see where the watcher's alert would end up, and tells you if that's nowhere.

**What if the watcher itself stops?** Prometheus notices after about 20 minutes. Without Prometheus, the only sign is that the daily summary doesn't come. That's why Watching only reaches zero trust with Prometheus, and an Alertmanager that sends its alert to someone.

### Without putting it in the cluster

The same program can run anywhere that can reach your cluster, next to your saved setup:

```bash
read -rsp 'Slack webhook address: ' DIAMONDKUBE_SLACK_WEBHOOK && export DIAMONDKUBE_SLACK_WEBHOOK
```

```bash
diamondkube watch -test
```

```bash
diamondkube watch
```

For email, set `DIAMONDKUBE_RESEND_KEY`, `DIAMONDKUBE_EMAIL_FROM` and `DIAMONDKUBE_EMAIL_TO` instead.

### Its image

CI builds the watcher's image from this repository after all tests pass, and signs it. The wizard uses the image that was made from the same commit as your program, by its exact digest. For your own build, name an image with `DIAMONDKUBE_IMAGE`. To check the signature:

```bash
cosign verify ghcr.io/cyberpunk042/diamondkube@sha256:DIGEST \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/cyberpunk042/diamondkube/.github/workflows/ci.yml@refs/heads/main
```

## Export it all to your infrastructure repository

After saving, step 7 also shows **Keep it all in your infrastructure repository**. It lists the files first, and writes them only after you agree. Or use a command, with any folder:

```bash
diamondkube export ../infra/kubernetes-protection
```

| Path | What it is |
|---|---|
| `policies/` | One file for each policy, in a folder for its side of the diamond |
| `kustomization.yaml` | All the policies together, so that `kubectl apply -k` can apply them |
| `tools/install.sh` | Installs the same tools on a new cluster. It skips the ones already there |
| `fixes/` | The fixes you saved, if any |
| `watcher/` | The watcher, if you started it |
| `monitoring/` | Its alert rules for Prometheus, and the dashboard for Grafana |
| `argocd/` | Tells Argo CD to keep the cluster like this folder, if you have Argo CD |
| `diamondkube.yaml` | Your saved setup, for `diamondkube check` |
| `README.md` | How to use the folder |

- **The same setup gives the same files,** so Git shows only real changes. Add `-dry-run` to only see them.
- **It never overwrites your edits.** If someone changed a file, it names the file and writes nothing at all.
- **No secrets.** The folder's own README says how to make the watcher's. But also no settings you changed in Kyverno or KubeArmor, because those can hold secrets.
- **It only writes files.** You look at them and commit them.

This is tested by deleting every policy from a cluster, applying the folder, and checking that nothing is missing. Flux reads the same `kustomization.yaml`, but isn't tested yet.

### With Argo CD

If Argo CD runs in your cluster, the folder also gets `argocd/application.yaml`. Commit and push the folder, then run this once:

```sh
kubectl apply -f argocd/application.yaml
```

- **Argo CD then guards the rules.** If someone changes or deletes one in the cluster, it puts it back. It also deletes a policy that you delete from the folder.
- **From then on, change things in Git.** If you turn on something else in the wizard, Argo CD undoes it until you export, commit and push.
- **Nothing is cut off on the way.** Rules that open something are applied first, and rules that close come last.
- **The address comes from your folder's Git settings,** without any password in it. If there is none, the folder's README says what to fill in. A private repository needs its own access in Argo CD.

Argo CD itself is closed like [other tools](#deny-by-default). It brings strict network rules of its own, such as who may use its Redis. DiamondKube keeps those, and adds what they lack: a limit on where Argo CD connects to.

CI runs the real Argo CD: closed and restarted, it must still deploy a new commit. Then it gets our folder, someone deletes one rule and weakens another, and both must come back.

## Safety

- **The preview is binding.** If the cluster or your choices change after the preview, Apply refuses.
- **It only touches its own policies**, marked `app.kubernetes.io/managed-by=diamondkube`. It never overwrites a policy someone else made.
- **It makes its policies exactly as previewed.** If someone added something to one of them, applying again removes it.
- **Attack tests need a control.** A harmless pod must be accepted in the same namespace first. Otherwise the result is "Test not valid".
- **Attacks inside running apps need your click.** They run a few harmless commands in one pod per app: opening a shell, asking a package manager for its version, reading one character of a credential, and running a copy of `echo` from `/tmp`, which is then deleted. A refusal only counts as KubeArmor's if KubeArmor reported it.
- **Writing fixes only reads.** With your click, the wizard runs `id`, `date`, `cat` and `find` in one pod of each weak app. `find` goes through the container's whole disk once, which can take a while for big images. Saving never replaces a file that's already there.
- **Network tests use pods of their own.** With your click, the wizard starts one small pod in each protected namespace and one in a temporary namespace. They open connections to your apps but send nothing, and are deleted afterwards. A refusal only counts if a pod in the app's own namespace could connect.
- **It stays on your computer.** It listens on `127.0.0.1` only, needs the secret in the link, and the page loads nothing from the internet. If you turn on signature checks, the program itself contacts your registries, and for GitHub signatures also [Sigstore](https://www.sigstore.dev). If you have a scanner, it fetches the list of exploited vulnerabilities from GitHub, and asks the registries of affected images for newer versions. If you set up a language model, your questions and the facts you saw go to the service you chose, and nowhere else.

## Limits

- Kyverno must already be installed. The wizard shows the command but doesn't run it.
- **On Alpine and similar images, the shell can't be blocked.** It's part of BusyBox, the same program that runs most other commands. The test in step 6 says so. The other three limits do work there.
- A signature shows who built an image, not that it's safe.
- **A brand-new image isn't scanned before it starts.** Your scanner looks at it once it runs. If it has a vulnerability that attackers use, that copy keeps running, and only later ones are refused.
- A vulnerability that isn't on the US government's list may still be used by attackers. The scanner can also miss some, for example in programs that were built from source.
- Being on the list doesn't mean that your app is open to it. The affected part may not be in use. Then make an exception.
- DiamondKube reads Trivy Operator's and Kubescape's results, not those of other scanners.
- cosign's library, which checks the signatures, includes [an old PGP package](https://pkg.go.dev/vuln/GO-2026-5932) with known weaknesses and no fixed version.
- One signer covers all the places you tick. Certificates, cloud key services (KMS) and Notary signatures aren't supported.
- For signatures made with a key, the wizard doesn't require an entry in a public log.
- Kyverno may reach registries that your computer can't, for example with a cloud account of its own. Then the preview says it couldn't check, and counts the app as blocked.
- KubeArmor covers a list of known attacks, not everything an attacker could do. A program with another name isn't recognised.
- KubeArmor can't protect apps whose pods have no labels. The preview marks them.
- KubeArmor's blocking is tested with the BPF method only. Its AppArmor method doesn't work on Kubernetes 1.37.3 or later yet ([kubernetes#143312](https://github.com/kubernetes/kubernetes/issues/143312)).
- Runtime tests cover the first container of each pod, and up to 20 apps at a time.
- The wizard can't see connections whose address is kept in a Secret, is built into an image, or uses Traefik's own route types. "Separate namespaces" and "Deny by default" would cut those off. "App by app" can show the ones that are open while you look, in images that have `cat`.
- Only "App by app" limits connections inside a namespace. Outgoing connections are only limited with that or "Deny by default".
- "Deny by default" doesn't stop data that's hidden in name lookups. A namespace that you open to the outside can reach every address there, not only the ones you had in mind. Without Cilium, that can include pods inside the cluster, because an ordinary network rule sees them as addresses too. Namespaces that are closed still refuse them, so what stays within reach are the cluster's own namespaces.
- Vault keeps its own settings inside itself. If it creates passwords for a database, or checks logins elsewhere, the wizard can't see that. The preview reminds you. In that case, leave Vault's namespace on "Only report".
- A new tool that Kubernetes itself calls, such as one with an admission webhook, can't work in a new, closed namespace until you run the wizard again. The usual namespaces of the tools above don't close by themselves for that reason.
- The 40 seconds of watching find apps that fail their health checks or restart. An app that fails quietly, or a job that runs at night, isn't noticed.
- An app that needs something new later, or a cluster whose Kubernetes address changes, needs a new run of the wizard. The check warns about both.
- Other ways of getting cloud credentials, such as EKS Pod Identity, aren't blocked.
- With the egress gateway, Istio tells apps apart by their service account. If two apps share one and both may use the gateway, each can also use the other's websites. The identity step shows which apps share an account.
- On Cilium, a website allowed by name is only as safe as the name. Whoever controls its DNS decides where it leads, and other sites on the same address can be reached too.
- With Cilium, a service of the cluster's own that isn't in DiamondKube's list, and that you install later, starts closed. Run the wizard again after installing one.
- Cilium together with Istio, Cilium's own ingress, IPv6, and the Cilium that cloud providers run for you haven't been tested.
- Network tests need to download `busybox:1.38.0` from Docker Hub. They cover TCP services, in up to 10 namespaces at a time.
- Istio's rules cover TCP. New namespaces don't get them by themselves, so run the wizard again. The check warns about new callers, and about apps that left the mesh.
- The wizard doesn't read Istio's sidecar settings (`Sidecar`, `DestinationRule`). One that turns encryption off for a caller would cut that caller off.
- The Nirmata agent isn't supported yet.
- A tool that DiamondKube doesn't know gets no exception by itself. The preview shows it as blocked, and you decide.
- KubeArmor only watches the tools that work on nodes. Blocking part of what they do could stop your other apps.
- The preview reads the pod settings in each app's definition. If another tool changes pods as they start, the real result can differ.
- Kyverno's rules cover pods as they are created or changed. Apps that are already running keep running.
- Fixes can only be based on what an app did since its container last started. The wizard can't look inside apps that aren't running, such as scheduled jobs, or images without tools like `find`. Then it says so.
- Folders that a fix makes writable start empty, and are emptied with each new pod. Files a container wrote outside a volume were already lost that way.
- Undo works until you close the program. After that, step 1 can remove the wizard's policies.
- The check compares settings, so it can't tell who changed something. The watcher looks once a minute, and doesn't notice a change that was undone in between.
- Slack and Resend were tested with stand-ins that answer like them, not with real accounts.
- The watcher only sees attacks that KubeArmor reports. What a network rule or Kyverno refused doesn't give a message.
- A watcher that you run outside the cluster can't tell DiamondKube's own test attacks from real ones, so testing gives a message.
- Someone who is cluster admin can stop the watcher, or change what it compares with. Prometheus notices the first, but not the second. The file in your Git repository is the copy to trust.
- Alert rules only install by themselves with the Prometheus Operator. For another Prometheus, the export has them as plain files.
- The check recognises Kubernetes network policies that undo yours. For Cilium's and Calico's own kinds, it only tells you that some were added.
- If other people's Calico rules cover the whole cluster, DiamondKube adds no network limits, because it can't judge how the two would work together.
- "What could an attacker reach?" reads ordinary network rules and permissions. Rules of Calico, Cilium and Istio aren't counted, and then it says so. It doesn't know every way out of a container.
- Clusters only remember what they refused for a while, usually an hour.
- A language model can be wrong, or be misled by a name in your cluster. Cleaning its answers catches commands, files and links in the forms we know, and someone may find another one. Never type something because a model said so.
- Hiding names covers the names DiamondKube sends itself. If you type something else in your question, it's sent.
- Claude was tested with a stand-in that answers like it, not with a real account. A model on the same computer was tested for real.
- System namespaces are skipped: `kube-system`, `kube-public`, `kube-node-lease`, `kyverno`, `kubearmor` and `local-path-storage`. The one exception is the network, if you close them on purpose. That was tested with kind and K3s, with the parts listed there, on one node each.
- The roles from an audit log are only as good as the log. If your audit policy leaves something out, the page can't know.
- Whether secrets are encrypted comes from the API server that happens to answer. With several, the others could be set up differently. Before Kubernetes 1.32 it doesn't say what it encrypts, and some accounts may not read `/metrics`. Then there's no answer, and that never counts as safe.
- The permissions of known tools are listed, but not judged.

## Development

```bash
go test ./...
```

These tests change the cluster they're given, so use a disposable one with Kyverno and the demo shop:

```bash
DIAMONDKUBE_TEST_KUBECONFIG=/path/to/kubeconfig go test -tags cluster -count=1 ./internal/guard/
```

Set `DIAMONDKUBE_TEST_CHART` to the YAML of Kyverno's policy chart, as [CI does](.github/workflows/ci.yml), to test that DiamondKube recognises it. Set `DIAMONDKUBE_TEST_KUBEARMOR=1` to include the runtime tests, `DIAMONDKUBE_TEST_GITHUB=1` to check a public image that GitHub Actions signed, and `DIAMONDKUBE_TEST_TOOLS=1` after running `demo/tools.sh`, which installs cert-manager and Vault. If your cluster can't download from Docker Hub, set `DIAMONDKUBE_TEST_LATEST` to a copy of BusyBox tagged `latest`. The signature tests need a registry you can throw away. This fills it, and needs `crane` and `cosign`:

```bash
demo/sign.sh REGISTRY /path/to/keys
```

Then set `DIAMONDKUBE_TEST_REGISTRY` to the registry and `DIAMONDKUBE_TEST_KEYS` to that folder. This walks through the wizard in Chrome, on the cluster `kubectl` points at:

```bash
go build -o diamondkube . && npm --prefix ui ci && npm --prefix ui run e2e
```

`npm --prefix ui run e2e-holes` walks from a known vulnerability to a cluster that refuses it. It needs `demo/old-image.yaml`, a scanner and the watcher's image. To test the same without a browser, set `DIAMONDKUBE_TEST_SCANNER` to `Trivy Operator` or `Kubescape`. Before a release, `internal/guard/kev.sh` updates the built-in list.

`npm --prefix ui run e2e-ask` walks through the questions, with a stand-in for the model that works for an attacker. It also reads an audit log. To compare with a real one, set `DIAMONDKUBE_TEST_AUDIT` to a command that prints it; `demo/audited.sh` and `demo/audited-kind.yaml` make a cluster that has one and encrypts its secrets. To ask a real model on your computer, set `DIAMONDKUBE_TEST_LLM` to its address, `DIAMONDKUBE_TEST_FACTS` to a file with facts, `DIAMONDKUBE_TEST_QUESTIONS` to your questions with `|` in between, and run `go test -v -run TestRealModel ./internal/assist`.

`npm --prefix ui run e2e-apps` walks through "App by app", with an app whose only connection is kept in a Secret.

`npm --prefix ui run e2e-watch` walks through the watcher in the same way. It needs the watcher's image in the cluster, with its name in `DIAMONDKUBE_IMAGE`.

After changing the interface, rebuild its styles:

```bash
npm --prefix ui ci && npm --prefix ui run build
```

## License

[Apache 2.0](LICENSE). The bundled fonts keep their own license, the SIL Open Font License: [Inter](internal/web/static/inter-LICENSE.txt) and [JetBrains Mono](internal/web/static/jetbrains-mono-LICENSE.txt).
