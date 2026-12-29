[DiamondKube](../README.md#guides) › Who is calling? With Istio

# Who is calling? With Istio

A network rule trusts an address. Istio makes each app prove who it is, with a certificate. If your cluster has Istio, step 3 asks one more question. It works with sidecars and with ambient mode.

| Choice | What it does |
|---|---|
| Require encryption | Istio refuses calls that aren't encrypted |
| Only known callers | Also refuses callers from other namespaces, unless the wizard finds that they need an app. They may only use that app's ports |
| App by app | Also between the apps of one namespace. Each app only accepts the apps that need it. This is zero trust for service identity |

**App by app depends on accounts.** Istio knows an app by its Kubernetes service account. Apps that share one, or that use the account `default`, look the same to it, so what one of them may call, they all may. The preview lists them, with the commands that give each its own. The diamond doesn't call it zero trust before that's done. A namespace with a gateway in it, or with known tools, keeps one rule together. Callers there are allowed by their namespace.

The wizard uses the same evidence as for [the network](network.md). It's as careful too: a temporary rule keeps calls open while the rules arrive, it watches your apps for 40 seconds, and it puts everything back if one breaks.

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
