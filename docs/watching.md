[DiamondKube](../README.md#guides) › Is it still protected?

# Is it still protected?

Protection that nobody watches goes away without a sound. There are two ways to notice: run [the check](#the-check) yourself, or let [the watcher](#hear-about-it) run it every minute.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/watching-dark.svg">
  <img alt="The watcher compares the cluster with your saved setup every minute and hears about blocked attacks. It sends Slack or email messages, or Prometheus alerts. Prometheus also notices when the watcher itself stops." src="images/watching-light.svg">
</picture>

## The check

Clusters change. Someone deletes a policy to fix an urgent problem, or adds an app that nothing covers. In step 7, **Save on this computer** writes `diamondkube.yaml` to the folder where you started the wizard. Keep it in Git, and run this next to it:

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
| Not protected | A saved policy is missing or was changed. Kyverno, KubeArmor or Tetragon stopped, or Tetragon couldn't load a policy. Someone added a network policy or an Istio rule that lets others in again, or a Kyverno exception to your rules | 1 |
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

**To run it every night,** give it [an account that can only read](check-access.yaml). This needs a checkout of this repository:

```bash
kubectl apply -f docs/check-access.yaml
```

Or fetch it directly, without the checkout:

```bash
kubectl apply -f https://raw.githubusercontent.com/cyberpunk042/diamondkube/main/docs/check-access.yaml
```

A scheduled job in the repository that holds the file can then use a kubeconfig for that account. It fails when protection is missing. `-prove` and `-restore` need more rights than that account has.

## Better or worse over time

The home screen shows how each side of the diamond changed, when, and what we saw that was new.

![Over time: a bar for each side, and every change in words. This is a made-up example](images/history.png)

- **It starts when you save your setup,** and includes how it was when you opened DiamondKube before that.
- **Without the watcher,** a change gets the date when someone next opened the home screen. **With it,** DiamondKube looks once an hour, also while you're away. A change only counts if a second look sees it too, so an update that's just going on doesn't.
- **It's in a file next to your setup,** `diamondkube-history.json`. In Git, your whole team sees the same history. It names your apps and what's weak about them, like the setup itself.
- **The [auditor's report](reports.md) has it too,** as a list with dates.

## Hear about it

The **watcher** runs the check by itself, and tells you when something changes. It's a small program in your cluster, and it's optional: without it, DiamondKube leaves no program of its own there.

After saving your setup in step 7, choose Slack, email or Prometheus. **Send a test message** shows at once whether the address works. Then **Start the watcher**.

![Starting the watcher](images/watcher.png)

| It tells you | When |
|---|---|
| Protection stopped working, or works again | Within about a minute |
| An attack was blocked | Within about half a minute, if you have KubeArmor or Tetragon |
| One of your apps has a vulnerability that attackers use, or no longer has it | Within 15 minutes after your scanner found out, if you have [a scanner](vulnerabilities.md) |
| An app can't start new pods any more, because a rule, a quota or anything else refuses them | Within about 5 minutes |
| Someone tried to start a pod that could take over its node | Within about 5 minutes, or 15 if Kubernetes itself refused it |
| An app was refused a connection, or looks around for one | [Within about 2 minutes](#refused-connections), if your network reports it |
| New images can't start, although they [wait for a scan](vulnerabilities.md#scan-first-start-later) | Within about a minute |
| A side of the diamond [lost a level](#better-or-worse-over-time) | Within an hour and a half, if you didn't get a message about the cause already |
| It can't check your cluster any more | After three failed checks in a row |
| Everything else: new apps that nothing covers, what it couldn't check, other pods that were refused, sides of the diamond that changed, and how often each attack or connection was tried | Once a day, in one summary |

- **One message per problem, not per event.** A thousand blocked shells are one message, and a count in the daily summary. A problem that keeps coming back goes quiet after three messages, until it has been fine for a day.
- **No alarm about yourself.** While the wizard changes your rules or runs its test attacks, the watcher waits. Afterwards it compares with your new rules.
- **No secrets in messages.** They name the app and the program, never a full command line, because that can contain a password.
- **It can only read.** It has [the same rights as the check](check-access.yaml), also for the cluster's events and Kubernetes' own numbers, and can write only its own notes and the [list of refused images](vulnerabilities.md#refusing-those-images). There's one exception, which you turn on yourself: if [new images wait for their scan](vulnerabilities.md#scan-first-start-later), it also writes the list of scanned images, and lets waiting pods start. A policy makes sure that it can't change anything else in a pod. It can't read Secrets through Kubernetes. Its own one is handed to it as files.
- **Your own rules apply to it too.** With "Only known places", its image is let in, but only tied to its exact content. Run the wizard once more after starting it, and its namespace gets your network limits as well.
- **The address and key stay in a Kubernetes Secret,** and never go into your saved setup or the export.

### Refused connections

A closed network refuses in silence. That's either an app that you forgot, or someone inside an app who looks for a way on. So the watcher tells you:

```text
Refused on production: connections of 2 apps

- checkout-api in payments may not reach mail.example.com, port 587
   Cilium refused it.
- storefront in frontend looks around
   It was refused at 10 different places or more: cache in data, port 6379, ledger in books, port 7070, …
```

- **Each pair of apps is told once,** and all of an hour come together. After ten places, one app isn't told place by place any more: it *looks around*. An ordinary app knows where it wants to go.
- **Visitors from outside and nodes are only counted,** in the daily summary.

Who can report this depends on what you run. Step 7 shows what the watcher hears from.

| You have | Who reports it | What to know |
|---|---|---|
| Cilium with [Hubble Relay](learning.md#what-you-need) | Cilium | Right away. If you turn the relay on later, update the watcher once |
| Istio without sidecars | Istio's proxy on each node | What Istio's own rules refuse. Within a minute |
| Linkerd | Its proxy next to each app | What Linkerd's own rules refuse. Within 15 minutes, for up to 300 pods. Between two apps in the mesh, the port is missing, because Linkerd sends all of it through one of its own |
| Calico with Whisker | Calico, but not to a program in your cluster | Run [the watcher on your computer](#without-putting-it-in-the-cluster) |
| Another network, or Istio with sidecars | Nobody | The rules work all the same. You just don't hear of it |

### With Slack

Make a Slack app with an [incoming webhook](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks) for one channel, and paste its address. Whoever has that address can post in the channel, so treat it like a password.

### With email

[Resend](https://resend.com) sends the email. It needs an API key and a domain that you verified there. A key that can only send is enough.

### With Prometheus and Grafana

If your cluster runs the Prometheus Operator, for example through `kube-prometheus-stack`, the watcher also gets alert rules, and Grafana a dashboard. Prometheus silently ignores rules without the right labels, so DiamondKube reads which ones yours accepts, and later asks it whether it really loaded them.

- **If you chose Slack or email,** Prometheus only guards the watcher: it warns when the watcher stops, or can't send. So nobody gets the same message twice.
- **If you chose only Prometheus,** all alerts go through your Alertmanager. Many send everything to nobody at first. DiamondKube follows your Alertmanager's routes to see where the watcher's alert would end up, and tells you if that's nowhere.

**What if the watcher itself stops?** Prometheus notices after about 20 minutes. Without Prometheus, the only sign is that the daily summary doesn't come. That's why Watching only reaches zero trust with Prometheus, and an Alertmanager that sends its alert to someone.

Grafana also shows the level of each side over time.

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

For email, set `DIAMONDKUBE_RESEND_KEY`, `DIAMONDKUBE_EMAIL_FROM` and `DIAMONDKUBE_EMAIL_TO` instead. The default sending address is `https://api.resend.com/emails`. `DIAMONDKUBE_RESEND_URL` replaces it, for a Resend-compatible service of your own: the key is sent as a bearer token to that address, so it must be one you trust. Plain `http://` is only accepted on your own network.

### Letting Prometheus read it

Add `-listen 127.0.0.1:9464` to serve `/metrics` (and `/healthz`) for Prometheus. There is no authentication on those paths: anyone who can reach the port learns your app names, attack types and exploited CVE ids. Bind it on your own network only — `127.0.0.1:9464` or the address of this computer — and run Prometheus next to it. The program warns when you bind it to every interface (`:9464` or `0.0.0.0`).

### Its image

CI builds the watcher's image from this repository after all tests pass, signs it, and adds [proof of how it was built and a list of what's inside](signatures.md#what-else-they-must-prove). The wizard uses the image that was made from the same commit or version as your program, by its exact digest. It does not check the signature itself: if you want that check, run `cosign verify` on the digest the wizard printed (below). For your own build, name an image with `DIAMONDKUBE_IMAGE` — that skips the digest pin too, so it is for trying things, not for a cluster you keep. To check the signature:

```bash
cosign verify ghcr.io/cyberpunk042/diamondkube@sha256:DIGEST \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/cyberpunk042/diamondkube/.github/workflows/ci.yml@refs/heads/main
```
