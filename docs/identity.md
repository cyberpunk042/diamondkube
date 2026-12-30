[DiamondKube](../README.md#guides) › Who is calling?

# Who is calling? With Istio or Linkerd

A network rule trusts an address. A service mesh makes each app prove who it is, with a certificate. If your cluster has Istio or Linkerd, step 3 asks one more question. With Istio, it works with sidecars and with ambient mode. [Linkerd](#with-linkerd) differs in a few points.

| Choice | What it does |
|---|---|
| Require encryption | The mesh refuses calls that aren't encrypted |
| Only known callers | Also refuses callers from other namespaces, unless the wizard finds that they need an app. They may only use that app's ports |
| App by app | Also between the apps of one namespace. Each app only accepts the apps that need it. This is zero trust for service identity |

**App by app depends on accounts.** A mesh knows an app by its Kubernetes service account. Apps that share one, or that use the account `default`, look the same to it, so what one of them may call, they all may. The preview lists them, with the commands that give each its own. The diamond doesn't call it zero trust before that's done. A namespace with a gateway in it, or with known tools, keeps one rule together. Callers there are allowed by their namespace.

The wizard uses the same evidence as for [the network](network.md). It's as careful too: a temporary rule keeps calls open while the rules arrive, it watches your apps for 40 seconds, and it puts everything back if one breaks.

**Some callers can't use encryption**, such as a load balancer, Kubernetes itself, or an app that isn't in the mesh. The wizard then leaves a door open, only on the ports of the app they call. The preview lists each door and its reason. A gateway that's in the mesh, in front of that app, would close it.

**A namespace is left alone, with the reason, when:**

- Not all of its apps are in the mesh. In ambient mode, the preview shows the command that adds it.
- Someone else already made rules like these for it. Istio adds rules that allow up, so ours could loosen theirs.
- Metrics are collected from it by something outside the mesh, or we can't tell who connects.
- You chose "Only report" for it. Istio's rules can't do that.
- It uses a waypoint, or a service in it does. Then encryption is required, but callers aren't limited yet.

**The test in step 6 leaves your apps alone.** It starts a pod of its own in up to 10 namespaces. During the test, a rule for that pod alone lets your network rules pass, so that only the mesh is tested. An app of the same namespace must get an answer from it. A caller without encryption, and another app in the mesh, must not. If network rules also refuse them, it says that it can't tell which of the two did.

**With sidecars, Istio adds containers to your pods, and Kyverno judges those too.** The preview includes them. Without Istio's CNI plugin, one of them runs as root, so apps that are fine by themselves can be refused. The preview says when that's the reason.

## With Linkerd

The choices, the evidence and the test are the same. These points differ:

| | Istio | Linkerd |
|---|---|---|
| A rule covers | A namespace, with exceptions | One port of one app. So the wizard writes one for each port that an app or a service names |
| "Only report" | Not possible, so the namespace is left alone | Works. Linkerd lets every call in, and its proxy logs the ones that your rules don't allow |
| While rules arrive | A temporary rule keeps calls open | Not needed. The permissions arrive first, and the rule that refuses comes last |
| To join the mesh | Ambient mode needs no restart | The apps restart, because each gets a proxy into its pod |

**Ports that nobody mentions need one more step.** What Linkerd does with a port that has no rule is decided when the pod starts, and usually it lets everyone in. The preview names the apps where that's so, with the commands that change it. The diamond doesn't call it zero trust before that's done:

```sh
kubectl patch deployment db -n shop -p '{"spec":{"template":{"spec":{"containers":[{"name":"db","ports":[{"containerPort":3306}]}]}}}}'
kubectl annotate namespace shop config.linkerd.io/default-inbound-policy=deny diamondkube.io/linkerd-default-before= --overwrite
kubectl rollout restart deployment,statefulset,daemonset -n shop
```

The first command is only there for an app whose own definition doesn't name the port that others use. Without it, Linkerd looks up the rule when a call comes in, and refuses that call until it knows. After a few quiet seconds, that starts again. For a database, this would look like a failure that comes and goes.

**Undo comes in two steps after that.** Linkerd now refuses every call that no rule allows, so without our rules the namespace would stop answering. The second note in the command above remembers what the setting was before. Undo sees that, changes nothing, and gives you the commands that open the namespace again. After those, it works as usual. The same happens if you turn service identity off. If Argo CD or something else puts the rules in place, follow the same order.

**The address of a health check answers everyone.** If an app's health check asks `/healthz`, Linkerd lets anyone ask exactly that address on that port, whatever the rules say. Without this, Kubernetes couldn't check the app. So don't show anything secret there.

**Databases that speak first keep working.** MySQL, for example, waits for nobody and greets the caller. Linkerd has a list of such ports, and a rule for a port replaces what the list says. So ours repeat it, also if you changed the list for a namespace, an app or a service.

**A namespace with rules of its own is left alone.** Where two rules name the same port, Linkerd uses the older one, so ours would do nothing. The preview names the rule it found.

**Linkerd's own namespace stays open.** The wizard can't close it yet.

**Its proxies need some rights to start.** Without Linkerd's CNI plugin, a container that sets up the network needs more than Kyverno's rules allow, so apps can be refused. The preview says when that's the reason.

## How it's tested

CI runs all of this on the real Istio, once with ambient mode and once with sidecars, and on the real Linkerd. Apps are restarted behind the rules, and must still get their certificate, pass their health checks, and reach what they need.
