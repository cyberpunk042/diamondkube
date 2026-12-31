[DiamondKube](../README.md#guides) › Safety and limits

# Safety and limits

The first part says what DiamondKube does to stay safe. The second says what it can't do, doesn't know, or hasn't been tested with. Read that part before you trust it with anything that matters.

## Safety

- **The preview is binding.** If the cluster or your choices change after the preview, Apply refuses.
- **It only touches its own policies**, marked `app.kubernetes.io/managed-by=diamondkube`. It never overwrites a policy someone else made.
- **It makes its policies exactly as previewed.** If someone added something to one of them, applying again removes it.
- **A change doesn't open what's closed.** Not even for the seconds in which the new rules arrive. That's tested with an app that keeps trying to get in.
- **Attack tests need a control.** A harmless pod must be accepted in the same namespace first. Otherwise the result is "Test not valid".
- **Attacks inside running apps need your click.** They run a few harmless commands in one pod per app: opening a shell, asking a package manager for its version, reading one character of a credential, and running a copy of `echo` from `/tmp`, which is then deleted. A refusal only counts as KubeArmor's if KubeArmor reported it.
- **Writing fixes only reads.** With your click, the wizard runs `id`, `date`, `cat` and `find` in one pod of each weak app. `find` goes through the container's whole disk once, which can take a while for big images. Saving never replaces a file that's already there.
- **Network tests use pods of their own.** With your click, the wizard starts one small pod in each protected namespace and one in a temporary namespace. They open connections to your apps but send nothing, and are deleted afterwards. A refusal only counts if a pod in the app's own namespace could connect.
- **It stays on your computer.** It listens on `127.0.0.1` only, needs the secret in the link, and the page loads nothing from the internet. If you turn on signature checks, the program itself contacts your registries, and for GitHub signatures also [Sigstore](https://www.sigstore.dev). If you have a scanner, it fetches the list of exploited vulnerabilities from GitHub, and asks the registries of affected images for newer versions. If you set up a language model, your questions and the facts you saw go to the service you chose, and nowhere else.
- **It reads secrets in only three places.** To check signatures, the registry passwords in Kyverno's own namespace. When you set up the watcher, the watcher's own secret with its addresses and keys. And one secret of any kind, whose content it ignores: that makes Kubernetes count whether it was stored encrypted. The watcher and the learner in the cluster may not read secrets through Kubernetes at all.

## Limits

### The app itself

- On Macs with Intel's processor and on Windows for ARM, each release is only opened once, with a pretend cluster. [What was tested where](install.md#start-it).
- Kyverno must already be installed. The wizard shows the command but doesn't run it.
- The preview reads the pod settings in each app's definition. If another tool changes pods as they start, the real result can differ.
- Undo works until you close the program. After that, step 1 can remove the wizard's policies.
- The Nirmata agent is recognised in step 2, but DiamondKube doesn't drive it: it needs an account at Nirmata and a language model of its own. Its namespace is left alone.
- [Old Kyverno policies](old-policies.md) are only rewritten if they validate. Those that change or make objects, check signatures or clean up need a person. The new ones aren't part of the saved setup, so the check doesn't watch them.
- [A setup from another cluster](clusters.md#use-the-same-setup-on-another-cluster) is matched by names only. DiamondKube can't tell whether two apps with the same name do the same.
- System namespaces are skipped: `kube-system`, `kube-public`, `kube-node-lease`, `kyverno`, `kubearmor` and `local-path-storage`. The one exception is the network, if you close them on purpose. That was tested with kind and K3s, with the parts listed there, on one node each.
- Whoever may scale Kyverno to zero, or uninstall it, switches off its rules. [The second lock](production.md#the-second-lock) keeps the rules for pods, but not signatures, vulnerabilities, reports, and the network rules that Kyverno writes for new namespaces. The check and the watcher tell you.
- It hasn't been tried on a managed cloud cluster. [What we did try](production.md), and [what a managed cluster would ask of it](production.md#a-managed-cloud-cluster).
- Kyverno's rules cover pods as they are created or changed. Apps that are already running keep running.

### Starting apps, and the fixes

- A container that someone adds to a running pod, with `kubectl debug` or Kubernetes 1.38's `pods/dynamic`, follows the rules too. One is left out for `kubectl debug`: it may write to its own files, because it's there to bring tools.
- Rules that only report don't notice those containers, because Kyverno has no permission to report on them.
- A tool that DiamondKube doesn't know gets no exception by itself. The preview shows it as blocked, and you decide.
- Fixes can only be based on what an app did since its container last started. It can't look inside images without tools like `find`, or inside a job that has finished. For those, [it can wait for the next run](apps.md#jobs-that-arent-running). A job that's over within seconds can be too quick for that. Then it says so.
- `hostUsers: false` needs Kubernetes 1.33, Linux 6.3 and a recent container runtime on every node. DiamondKube reads what your nodes say about that. A node can still be wrong about it, for example with an unusual storage driver. The nodes of kind are always wrong about it, so there it isn't offered. Elsewhere, try it with one app first. If it can't work, the new pod doesn't start. In a Deployment the old pod keeps running meanwhile, and the pod's events say what's wrong.
- An app that's root inside its own pod can still change everything in that pod. The CIS benchmark counts it as root too, so [the report](reports.md) still lists it.
- [A pull request with fixes](git.md#as-a-pull-request) only reaches apps that have a file of their own in the repository. It can't change a Helm chart. It's tested with the real `git`, but not with a real account at GitHub or GitLab: only the links and options for them are.
- Folders that a fix makes writable start empty, and are emptied with each new pod. Files a container wrote outside a volume were already lost that way.

### Images and vulnerabilities

- A signature shows who built an image, not that it's safe.
- **A brand-new image isn't scanned before it starts, unless you ask for that.** Your scanner looks at it once it runs. If it has a vulnerability that attackers use, that copy keeps running, and only later ones are refused. With Trivy Operator, [new images can wait](vulnerabilities.md#scan-first-start-later). Kubescape can't look at an image before it runs.
- When new images wait:
  - A name with a version can get new content later. Only an image named by its digest is certain to be the one that was scanned.
  - DiamondKube believes the scanner's reports. Whoever may write `VulnerabilityReport` objects in a namespace can claim that an image was scanned. Give that right only to the scanner.
  - A pod that names its own node can't wait, because Kubernetes doesn't allow it. It's refused until its image was scanned. That includes `kubectl debug node/…`.
  - Containers that someone adds to a running pod with `kubectl debug` aren't checked for a scan. The other rules still hold for them.
  - An app that stops its old copy before it starts the new one, such as a StatefulSet with one copy, is away for as long as the scan takes.
  - An image that the scanner can't open never starts. After 15 minutes, the check says which one.
  - Our own network tests use one small image, by its exact digest. That one counts as scanned from the start.
- A vulnerability that isn't on the US government's list may still be used by attackers. The scanner can also miss some, for example in programs that were built from source.
- Being on the list doesn't mean that your app is open to it. The affected part may not be in use. Then make an exception.
- DiamondKube reads Trivy Operator's and Kubescape's results, not those of other scanners.
- cosign's library, which checks the signatures, includes [an old PGP package](https://pkg.go.dev/vuln/GO-2026-5932) with known weaknesses and no fixed version, and Notary's library pulls [go-ntlmssp](https://pkg.go.dev/vuln/GO-2026-5543), which can panic on a malformed NTLM challenge. DiamondKube never calls either part, and a fixed version of go-ntlmssp exists but its parents pin the old one.
- One signer covers all the places you tick.
- A key in a cloud's key service works, but as its public half that you paste. When you replace the key, paste the new one. cosign itself can't sign with a P-384 or P-521 key in Vault.
- Private repositories on GitHub sign with a Sigstore of GitHub's own. Kyverno's public one doesn't know it, so `actions/attest` in a private repository doesn't count here. `cosign sign` there does, and leaves the repository's name in a public log.
- With "Only version tags", and one workflow shared between repositories, the tag is that of the shared workflow. "One branch" also looks at the repository that called it.
- Notary signatures count without their time stamps, so they end with their certificate. A certificate that names a list of withdrawn ones needs Kyverno to reach that address. Proof of build and lists of contents need cosign or GitHub.
- A proof says what the signer stated. We check who stated it, not whether the list of contents is complete.
- For signatures made with a key, the wizard doesn't require an entry in a public log. Set `DIAMONDKUBE_REQUIRE_TLOG=1` to require one; the policy the wizard writes and the preview both follow the setting.
- Kyverno may reach registries that your computer can't, for example with a cloud account of its own. Then the preview says it couldn't check, and counts the app as blocked.

### Running apps, with KubeArmor or Tetragon

- **On Alpine and similar images, the shell can't be blocked.** It's part of BusyBox, the same program that runs most other commands. The test in step 6 says so. The other three limits do work there.
- They cover a list of known attacks, not everything an attacker could do. A program with another name isn't recognised.
- They can't protect apps whose pods have no labels. The preview marks them.
- KubeArmor's blocking is tested with the BPF method only. Its AppArmor method doesn't work on Kubernetes 1.37.3 or later yet ([kubernetes#143312](https://github.com/kubernetes/kubernetes/issues/143312)).
- KubeArmor 1.7.8 can switch itself off shortly after it started, while Kubernetes still calls it ready. DiamondKube reads that in KubeArmor's log and tells you. An account that may not read that log can't see it.
- Tetragon can refuse the reading of credentials in about 36 policies on each node, [counting yours](apps.md#kubearmor-or-tetragon). DiamondKube uses at most 30, and says which apps it only watches.
- Tetragon's support is tested with version 1.8.0, without its runtime hooks.
- With Tetragon, attacks through `kubectl exec` are only reported on nodes that use cgroup v2, as every current Linux does by default. They're stopped either way.
- Runtime tests cover the first container of each pod, and up to 20 apps at a time.
- Tools that work on nodes are only watched. Blocking part of what they do could stop your other apps.

### The network

- The wizard can't see connections whose address is kept in a Secret, is built into an image, or uses Traefik's own route types. "Separate namespaces" and "Deny by default" would cut those off. "App by app" can show the ones that are open while you look, in images that have `cat`. With Cilium or Calico, [listen for some days](learning.md) first.
- Apps with `dnsPolicy: Default` ask their node's name servers, and Kubernetes doesn't show which those are. The preview names such apps, and they can't look up names until you [allow the server](network.md#your-own-name-servers).
- Only "App by app" limits connections inside a namespace. Outgoing connections are only limited with that or "Deny by default".
- A database that an operator runs only gets closed if it's CloudNativePG, RabbitMQ's own operator or Strimzi. With any other, the namespace stays open, and Kafka's ports for clients stay as Strimzi set them. [More about databases](infrastructure.md#what-it-doesnt-do).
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
- If other people's Calico rules cover the whole cluster, DiamondKube adds no network limits, because it can't judge how the two would work together.

### Istio

- Without sidecars, Istio keeps the tunnel between two pods open for five minutes after its last use, and sends new calls through it. A network rule only stops new tunnels. So a connection that you close there can go on until one of the two pods restarts, or until they haven't talked for five minutes. Istio's own rules count at once.
- With sidecars, Istio only encrypts calls that go through a Service. An app that calls a pod by its address is refused once only encrypted calls are let in. The picture of an attack still shows that way as open, because an attacker can take the other one.
- Istio's rules cover TCP. New namespaces don't get them by themselves, so run the wizard again. The check warns about new callers, and about apps that left the mesh.
- The wizard doesn't read Istio's sidecar settings (`Sidecar`, `DestinationRule`). One that turns encryption off for a caller would cut that caller off.

### Linkerd

- Linkerd keeps a connection between two pods open while they use it, and for five seconds after. A network rule only stops new ones. So if two apps talk all the time, closing that with a network rule may only count once one of their pods restarts. Linkerd's own rules count at once.
- Its rules cover TCP, one port at a time. A port that no app, service or connection of yours names stays as the pod started, usually open. The preview shows how to close those.
- The exact address that a health check asks answers everyone.
- Rules by path or method, from `HTTPRoute`, aren't read. If someone else made one for a port of ours, look at it yourself.
- Its own namespace can't be closed yet, and more than one cluster in one mesh hasn't been tested.

### The check and the watcher

- The check compares settings, so it can't tell who changed something. The watcher looks once a minute, and doesn't notice a change that was undone in between.
- Slack and Resend were tested with stand-ins that answer like them, not with real accounts.
- The watcher only sees attacks inside apps that KubeArmor or Tetragon reports.
- [Refused connections](watching.md#refused-connections) only give a message if something reports them: Cilium with Hubble Relay, Istio without sidecars, Linkerd, or Calico for a watcher on your computer. In a very busy mesh, some can be missed. If a pod is gone before the watcher looks, its refusals are only counted.
- [The history](watching.md#better-or-worse-over-time) knows when a change was *noticed*. It only shows levels: something can get worse without changing one. The watcher doesn't judge the side Watching, because that needs the right to talk to every pod. That side only changes when someone opens the home screen.
- Kubernetes keeps its notes about refused pods for an hour. After [the second lock](production.md#the-second-lock) refused a pod that someone made by hand, it only counts it, by rule. So the watcher can say that it happened, and not who or where. An audit log can.
- Whoever may start pods can name one like our test pods. Its refused connections then only show up in the daily summary.
- A watcher that you run outside the cluster can't tell DiamondKube's own test attacks from real ones, so testing gives a message.
- Someone who is cluster admin can stop the watcher, or change what it compares with. Prometheus notices the first, but not the second. The file in your Git repository is the copy to trust.
- Alert rules only install by themselves with the Prometheus Operator. For another Prometheus, the export has them as plain files.
- The check recognises Kubernetes network policies that undo yours. For Cilium's and Calico's own kinds, it only tells you that some were added.

### Ask, and permissions

- "What could an attacker reach?" and "How would an attack go on?" are worked out from rules: those of Kubernetes, Calico, Cilium, Istio and Linkerd, and from permissions. They don't know every way out of a container. The tests compare them with real connections on each of these networks, but not for every kind of rule.
- Some rules depend on what the cluster doesn't show: the path of a web request, a name on the internet, a login, or another cluster. Those count as open, and the page says so. Rules of the kinds `AdminNetworkPolicy` and `ClusterNetworkPolicy` aren't counted, and then it says that too.
- In Istio, a rule for a waypoint isn't counted, because an attacker can call the app behind it directly. With sidecars, an attacker inside an app can go around its proxy. So a rule that only refuses a name doesn't stop them there.
- "How would an attack go on?" doesn't know which apps have a hole. It counts how many an attacker would need, and shows one way to each thing, not all of them. A dashed line means that DiamondKube sees nothing that needs this connection. It can't see [every one](#the-network).
- Clusters only remember what they refused for a while, usually an hour.
- A language model can be wrong, or be misled by a name in your cluster. Cleaning its answers catches commands, files and links in the forms we know, and someone may find another one. Never type something because a model said so.
- Hiding names covers the names DiamondKube sends itself. If you type something else in your question, it's sent.
- Claude was tested with a stand-in that answers like it, not with a real account. A model on the same computer was tested for real.
- The roles from an audit log are only as good as the log. If your audit policy leaves something out, the page can't know.
- Whether secrets are encrypted comes from the API server that happens to answer. With several, the others could be set up differently. Before Kubernetes 1.32 it doesn't say what it encrypts, and some accounts may not read `/metrics`. Then there's no answer, and that never counts as safe.
- The permissions of known tools are listed, but not judged.
- "What may they do in your cloud?" is worked out from [the files you give it](cloud.md), and was tested with files that we wrote ourselves, in the form that the clouds document. It wasn't tested with a real account yet. It knows the rights that matter most, and not every service of each cloud. Rules above the account, and rules on a bucket or key itself, aren't in those files.
- "What could your AI do?" recognises [AI apps](ai.md) by their images, by what installed them, and by the AI services in their settings. An agent that gets its key some other way isn't on the list. It can't know which texts an agent reads, or what its tools can do elsewhere. Addresses that you opened are named as a way out, but not judged.
- The rule for code from agents covers pods of Agent Sandbox. It checks that a sandbox is asked for, and not how good that sandbox is.
