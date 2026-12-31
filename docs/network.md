[DiamondKube](../README.md#guides) › The network

# The network

By default, every app in Kubernetes can connect to every other one, and to the whole internet. So one app that's hacked is a way to all the others. This page explains how DiamondKube closes that, and how you open what you need.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/connections-dark.svg">
  <img alt="With deny by default, only four connections are open: visitors through the gateway to the storefront, the storefront to checkout, a connection you opened from the old worker to checkout, and checkout to one website through the egress gateway. Everything else is refused." src="images/connections-light.svg">
</picture>

| | A connection that's open | Where it comes from |
|:-:|---|---|
| ① | Visitors, through the gateway | [You opened it](#a-way-in-for-visitors), for one name |
| ② | The storefront to `checkout-api` | DiamondKube saw it in the storefront's settings |
| ③ | `legacy-worker` to `checkout-api` | [You opened it](#open-a-connection), because it's in no setting |
| ④ | `checkout-api` to one website | You allowed its name, through [an egress gateway](#an-egress-gateway) or [Cilium](#with-cilium) |

**Find what you need:** [the four choices](#the-four-choices) · [deny by default](#deny-by-default) · [app by app](#app-by-app) · [open a connection](#open-a-connection) · [visitors](#a-way-in-for-visitors) · [websites](#an-egress-gateway) · [Calico](#with-calico) · [Cilium](#with-cilium) · [Istio](#with-istio) · [cert-manager, Vault and other tools](#tools-such-as-cert-manager-and-vault) · [databases and queues](infrastructure.md)

## The four choices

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
- **Something collects metrics from it that we can't find or tell apart**, an [operator that we don't know](infrastructure.md#operators) runs one of its apps, or an app uses a port on its node. Then we can't tell exactly who needs to connect. Cloud keys are still protected.
- **The cluster has parts of a service mesh, but nothing that controls them**, or it has both Istio and Linkerd. A service mesh can carry connections over its own port, which our rules would block. Cloud keys are still protected. [With Istio](#with-istio) or [Linkerd](#with-linkerd) alone, the rules fit the mesh.
- **A Google Cloud service account is linked to it.** Then its apps need the cloud address, so only that part stays off.

## Deny by default

All app namespaces close in one step. Before anything changes, the preview lists for each namespace what stays open, and why:

| An app may connect to | When |
|---|---|
| Its own namespace | Always |
| Name lookups | Always, but only to the servers that your cluster uses, and to those that an app names itself. [More](#your-own-name-servers) |
| An app in another namespace | Its settings, or a config map in its namespace, mention that address |
| Kubernetes itself | Its service account has permissions there |
| An address or a range outside, such as `203.0.113.7:5432` | Only if you allow it |
| A website, by its name | Only if you allow it. This needs [Cilium](#with-cilium), or [Istio in ambient mode](#an-egress-gateway) |
| Everything outside the cluster | Only if you allow it for that namespace. If its settings mention a website, the preview says so |

**Turning it on is careful.** While the rules arrive one by one, a temporary rule keeps everything open. Taking that away closes all namespaces together. A namespace that's closed already stays closed when you change your setup later: new rules arrive first, and the old ones leave last. DiamondKube then watches your apps for 40 seconds. If one stops working or restarts, it puts everything back by itself and names the app.

**New namespaces close by themselves,** a few seconds after they're created. Kyverno adds the rules. This needs a Kyverno version with `GeneratingPolicy`. If yours doesn't have it, the preview says so.

These stay open, and the preview or the home screen says so:

- **The cluster's own namespaces,** such as `kube-system`, and those of its network, disks and guards. A mistake there could stop the whole cluster. [You can close them on purpose](#the-clusters-own-namespaces).
- **Outgoing connections of apps with permissions in the whole cluster,** unless it's a tool from the list below, and of namespaces that already have network policies.
- **Apps that use their node's network.** No network policy applies to those.

### Your own name servers

Almost every connection starts with a name lookup, so an app that can't reach its name server is cut off from everything. DiamondKube finds these by itself:

| Where names are looked up | What stays open |
|---|---|
| CoreDNS or any other DNS service with pods in your cluster, such as Pi-hole | That service, for every app |
| CoreDNS asks your company's servers further | Nothing more is needed: your apps only ask CoreDNS. If you close `kube-system`, CoreDNS may still ask name servers, on the ports in its settings |
| A cache on each node (NodeLocal DNSCache), also at an address you chose | That address |
| The cluster's DNS service leads to servers outside the cluster | Those servers |
| Your nodes send pods somewhere else, such as Google's Cloud DNS or EKS Auto Mode | The address that the nodes name |
| An app names servers itself, in `dnsConfig` | Those servers, only for the namespace of that app. The preview says which app names them |
| An app has `dnsPolicy: Default`, so it asks whatever its node asks | **Nothing, until you allow it.** Kubernetes doesn't show which servers those are, so the preview names these apps and asks you. Allow the server like any [address outside](#deny-by-default), such as `10.0.0.2:53` |

- To learn what the nodes tell pods, the wizard asks up to 50 of them, with your own rights. That takes the permission `nodes/proxy`. Without it, DiamondKube goes by the cluster's DNS services. The nightly check and the watcher don't get this permission, because it also lets one run commands in pods. They go by what the wizard noted on its rules.
- Google's Cloud DNS answers at `169.254.169.254`, where the cloud also hands out credentials. DiamondKube opens only the port for name lookups there.
- This is tested with a name server on a node, with Cilium, Calico and kind's own network. Google's Cloud DNS and EKS Auto Mode follow their documentation, and aren't tested on a real cloud.

## The cluster's own namespaces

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

After applying, DiamondKube starts a new pod, which has to pass Kyverno, and looks up a name in it. It also asks each part that adds to Kubernetes, such as metrics-server. If one of these fails, it puts everything back. The saved setup includes your choice, so [the check](watching.md#is-it-still-protected) notices when a rule is gone, or when a new part appears.

**Parts that use their node's network can't be closed,** such as etcd, the API server, and most network plugins. The home screen lists them.

## App by app

"Deny by default" closes namespaces. Inside one, apps can still reach each other, and one app that calls another opens the door to all its neighbours. "App by app" closes that gap: each app gets a network policy with only its own callers, its own destinations and their ports.

DiamondKube works out who calls whom from each app's own settings and the config maps that it reads. Some connections can't be found that way, because the address is kept in a Secret or built into an image. For those, the preview has three answers:

- **Look at live connections.** It runs `cat /proc/net/tcp` once in each app, and lists the open connections that no setting explains. Nothing changes until you allow one. Only allow what you recognise: a surprise could be an attacker's.
- **[Learn from real traffic](learning.md).** With Cilium or Calico, it listens for days, so it also hears a job that runs at night.
- **[Open a connection](#open-a-connection) that you know of.** This works everywhere.

Places outside the cluster are allowed for a single app too.

| Not app by app | Why |
|---|---|
| Tools such as cert-manager and Vault | They connect in ways that their settings don't show. They keep one rule together |
| A namespace with a pod that has no labels | A network rule finds pods by their labels |
| A namespace where a gateway or waypoint of Istio runs next to apps | What it sends calls to isn't in its own settings. Give it a namespace of its own |

In Istio's ambient mode, every call arrives at port 15008. There, the network rule limits who calls, and [Istio's rules](identity.md) limit the port.

## Open a connection

![Two connections opened by hand: visitors of shop.example.com to the storefront, and legacy-worker to checkout-api](images/07-connections.png)

In step 4, in the tab **Connections**, "Open a connection" takes two sides and a port, and DiamondKube writes the rules for both. "Close it" takes them away again. It works from "Separate" on, not only app by app.

| From | To | What is written |
|---|---|---|
| An app, or a whole namespace | An app | Out of the first and into the second, only on that port. Only a side that is closed needs a rule |
| Everyone, also from outside the cluster | An app | Into that app, only on that port |
| Visitors of your site, by its name | An app | [A way in](#a-way-in-for-visitors), through a gateway or an Ingress controller |
| An app | A place outside the cluster | Out of that app only. A website by name needs [Cilium](#with-cilium), or [Istio in ambient mode](#an-egress-gateway). Otherwise, give an address |

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/mesh-dark.svg">
  <img alt="Opening a connection in and out of Istio’s mesh. Between two apps in the mesh, the caller proves who it is. From outside the mesh, one port accepts unencrypted calls, limited by the network rule. From the mesh to outside, the network rule decides." src="images/mesh-light.svg">
</picture>

**In and out of Istio's mesh.** With [Istio's rules](identity.md) on, the same click also covers the mesh:

- **Both in the mesh:** the caller is allowed by its identity, and the call stays encrypted.
- **From outside the mesh to an app inside:** the caller has no identity to show, and can't encrypt. So that one port also accepts calls that aren't encrypted, from callers outside the mesh. Istio can't tell those apart. The network rule still limits it, if you use those. Apps in the mesh don't get in this way. The list says so next to the connection.
- **From the mesh to an app outside:** Istio's rules protect the side that is called, so only the network rules matter here.

With sidecars, Istio only encrypts calls that go through a service. If the port you open has none, the list says so.

"Everyone" makes an app reachable, but doesn't give it an address on the internet. For a website, use a way in instead.

## A way in for visitors

If your cluster has a gateway (the [Gateway API](https://gateway-api.sigs.k8s.io)) or an Ingress controller, it shows up under "From". Pick it, the app, its port, and the name of your site.

- **DiamondKube writes the route:** an `HTTPRoute` for a gateway, an `Ingress` for an Ingress controller.
- **Only what lets visitors in may reach the app.** The network rules and Istio's rules allow the pods of that gateway or controller, on that port. Nobody gets around it.
- **The gateway itself opens too, once it has a route.** Even if its service is only for inside, because a tunnel or your own load balancer can sit in front of it. Its metrics stay closed if they have their own service.
- **It says no beforehand.** For example, if the gateway doesn't accept routes from that namespace, only takes other names, or if the app has no service on that port. If the gateway refuses the route after all, everything is put back.
- **Encryption first.** If the gateway has a part with a certificate for that name, only that part gets the route. If there's none, the list says that visitors connect without encryption. For an Ingress, you can fill in the secret with the certificate.

Your site's name must point to the gateway, at whoever manages your names. DiamondKube doesn't install a gateway.

**Sometimes the port opens to everyone,** and the list says so: when we can't tell which pods make the connection, or when they use their node's network. We know the pods of Istio, Traefik, Envoy Gateway, Contour, Kong, HAProxy, NGINX, ingress-nginx, and of every gateway that labels its pods with its name.

CI sends real visitors through Traefik, as a gateway and as an Ingress controller, through Envoy Gateway, Contour and Kong, and through Istio's gateway in both modes. HAProxy, NGINX and ingress-nginx are recognised from their makers' own files, without that test. Before, they get nothing. After, only the right name works, and going straight to the app doesn't.

Step 6 tests this too: a pod right next to your app tries to connect, and must be refused. To show that the app does answer, a rule that only lasts for the test lets one other test pod in.

## An egress gateway

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/egress-dark.svg">
  <img alt="The egress gateway. The allowed app calls a website by name. Istio sends the call to the gateway, which checks who calls and passes the encrypted connection on. Going around the gateway is refused, and so is another app." src="images/egress-light.svg">
</picture>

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

## With Calico

DiamondKube finds out whether your network is Calico, and then uses two things that Kubernetes doesn't have:

- **One rule for the whole cluster.** Calico reads it after all other rules, so what they allow stays allowed. It keeps an app namespace closed even if someone deletes that namespace's own rules, or if Kyverno is down when a new one is made. The cluster's own namespaces are never in it. The rule names every namespace that stays open. Calico has room for about 40 of yours, more or less depending on how long the names are. If yours don't fit, the preview says so, and only the other rules apply.
- **A trial.** In the preview, choose "Only try them out". Nothing is refused, and Calico's own page (Whisker) shows which connections would have been. Turn the limits on when you're happy.

Both need Calico's `projectcalico.org/v3` API, which new installations have. The trial needs Calico 3.30 or later. In older installations, [its API server](https://docs.tigera.io/calico/latest/operations/install-apiserver) has to be on. Without it, you still get the ordinary rules. DiamondKube never writes to Calico's internal storage, because its makers ask others not to.

CI does this on a cluster with the real Calico: the trial refuses nothing and Calico reports what it would have refused. Then the limits go on, the test deletes every rule in one namespace, and the namespace must stay closed.

## With Cilium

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

## With Istio

The network rules open two more things, in every app namespace. So nothing breaks if you add one to the mesh later:

| Opened | Why |
|---|---|
| Istio's control plane, port 15012 | Proxies get their settings and certificates there |
| Port 15008 of each app that others may reach, and the address that health checks come from. Only in ambient mode | Istio carries every call through that port |

A network rule can't see which port of the app a call is for once it's inside port 15008. [Istio's own rules](identity.md) can, so use both.

If visitors come in through a gateway of Istio, an app only stays open to that gateway's namespace, not to everyone.

## With Linkerd

The same idea, with other ports:

| Opened | Why |
|---|---|
| Linkerd's control plane, ports 8080, 8086 and 8090 | Proxies get their certificates, addresses and rules there |
| Port 4143 of each app that others may reach | Linkerd carries every call between apps in the mesh through that port |
| Ports 4190 and 4191, if its dashboard is installed, and only for that | It reads the numbers of each proxy, and can watch calls live |

Here too, a network rule can't see which port of the app a call is for. [Linkerd's own rules](identity.md#with-linkerd) can, so use both.

## Tools such as cert-manager and Vault

These get limits too, because they hold the most valuable secrets. But they fail quietly: a certificate that can't be renewed only shows weeks later. So DiamondKube reads their own settings, and opens what they need:

| Tool | What stays open, besides its own namespace, name lookups and Kubernetes |
|---|---|
| cert-manager | Vault, if an issuer uses it. Websites and name servers outside, only if an issuer uses a service such as Let's Encrypt |
| HashiCorp Vault, OpenBao | In: only the apps that use it, also those that get their secrets through an annotation. Out: your cloud, only if Vault opens itself with a key there |
| Vault Secrets Operator, External Secrets | The secret store that you set up, inside or outside the cluster |
| ingress-nginx, Traefik, Contour, Kong, HAProxy, NGINX, Envoy Gateway | Every app, because visitors arrive through it |
| Argo CD, Flux, ExternalDNS, Trivy Operator, Velero | Everything outside the cluster |
| Sealed Secrets | Nothing more |

They're recognised by their image, wherever you installed them. CI closes the real cert-manager and the real Vault. Afterwards, a new pod must still get its secret, and a new certificate must still be signed by Vault. CI also closes [the real Argo CD](git.md#with-argo-cd). The rules for the other tools come from their documentation and settings, and only have tests without the real tool.

**Without Calico, there's no watch-only mode for network policies.** They also apply at once to apps that are already running. Try them on a test cluster first, and use Undo if something stops working.
