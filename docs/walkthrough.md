[DiamondKube](../README.md#guides) › Walkthrough

# Walkthrough

This page goes through DiamondKube once, from a shop with weak apps to one that's closed and tested.

**The screenshots are real.** [A script](../ui/capture.js) did everything on this page on one cluster, in this order, and took them. That cluster also has Cilium, Istio, Traefik and Trivy Operator. With only Kyverno, you can follow every step, but you won't get the question about Istio, or a gateway to choose in step 6.

**No cluster at hand?** [The demo](https://cyberpunk042.github.io/diamondkube/) runs in your browser, with a small shop of its own.

**Prefer to attack it yourself?** [The example shop](https://github.com/cyberpunk042/diamondkube-example) starts with seven real attacks that work, and ends with seven that don't.

1. [Get ready](#1-get-ready)
2. [See where you are](#2-see-where-you-are)
3. [Think like an attacker](#3-think-like-an-attacker)
4. [Choose how strict to be](#4-choose-how-strict-to-be)
5. [Preview, and fix the weak apps](#5-preview-and-fix-the-weak-apps)
6. [Open what you need](#6-open-what-you-need)
7. [Turn it on](#7-turn-it-on)
8. [Prove it](#8-prove-it)
9. [Keep it that way](#9-keep-it-that-way)
10. [Look again](#10-look-again)

## 1. Get ready

Use a cluster that you can throw away, for example with [kind](https://kind.sigs.k8s.io). You also need Go 1.27, `kubectl` and Helm.

```bash
kind create cluster
```

```bash
helm install kyverno oci://ghcr.io/kyverno/charts/kyverno --version 3.10.0 --namespace kyverno --create-namespace --wait
```

[Install DiamondKube](install.md), or build it. The demo shop is in the same repository:

```bash
git clone https://github.com/cyberpunk042/diamondkube && cd diamondkube && go build -o diamondkube .
```

```bash
kubectl apply -f demo/shop.yaml
```

The shop has four apps, and three of them are weak on purpose:

| App | Namespace | What's wrong |
|---|---|---|
| `storefront` | `frontend` | Nothing. Customers use it, and it calls `checkout-api` |
| `checkout-api` | `payments` | It can change its own files, so an attacker could too |
| `legacy-worker` | `batch` | It runs as root |
| `analytics-job` | `data-eng` | It uses the node's network and files |

Now start it, and open the link that it prints:

```bash
./diamondkube
```

## 2. See where you are

![The home screen: the cluster isn’t at Baseline yet, and one of eight sides reached it](images/01-home.png)

This is [your diamond](diamond.md): eight sides of your cluster's protection. The ring fills up as a side gets better. In the middle, you see how many sides reached the first level.

- **Do this first** picks the most important gap.
- **Click a side** to see what DiamondKube saw, the next step, and what each level asks for.

It only read your cluster. Nothing has changed.

## 3. Think like an attacker

Click **Ask**. Suppose that someone breaks into the storefront, because customers can reach it. What could they do next?

![An attacker in the storefront could reach 8 of 8 other apps, on any port, and anything outside the cluster](images/02-attacker-before.png)

**All 8 other apps, on any port, and the whole internet.** That's normal for Kubernetes: without network rules, everything may connect to everything. Remember this picture for [the end](#10-look-again).

Go back to the diamond, and click **Open the wizard**.

## 4. Choose how strict to be

Step 1 lists your apps, and which rules they break today:

![Step 1: ten apps in seven namespaces, and which of them need work](images/03-connect.png)

The shop's four apps are in there, next to the tools of this cluster. Step 2 checks that everything is ready. Then step 3 asks its questions:

![The questions of step 3, with Production, Block now, App by app and Only known callers chosen](images/04-choose.png)

| Question | Choose here | Why |
|---|---|---|
| What is this cluster for? | **Production** | All seven [rules for starting an app](apps.md#the-rules-for-starting-an-app) |
| What about apps with problems? | **Block now** | On your own cluster, start with "Report only" or "Step by step" |
| What if someone switches Kyverno off? | **Kubernetes refuses too** | [The rules then hold without Kyverno](production.md#the-second-lock) |
| Protect apps while they run? | Off | It needs KubeArmor or Tetragon. If you have one, choose **Watch first** |
| Who may apps talk to? | **App by app** | The strictest: [each app gets a rule of its own](network.md#app-by-app) |
| Must services prove who they are? | **Only known callers** | Only if you have [Istio](identity.md) |

One more, off until you ask: **what to call what it makes.** Answer a name and every policy, network rule and guard carries that brand instead of `diamondkube`, for example `acme-no-privilege-gain`. It stays a DNS-1123 label. With no name, nothing changes.

The other questions are about [signed images](signatures.md), [vulnerabilities](vulnerabilities.md), and whether [a new image waits for its scan](vulnerabilities.md#scan-first-start-later). Leave them as they are for now.

## 5. Preview, and fix the weak apps

![The preview: three apps would be blocked](images/05-preview.png)

Nothing has changed yet. DiamondKube tested every app against the same rules that Kyverno will use: **three apps would be blocked.** They would keep running for now, but couldn't restart.

Click **Write the fixes**. It looks into one running pod of each weak app, to see who the app runs as and which files it writes. Then pick `checkout-api` in the list below:

![The fix for checkout-api: read-only files, except for /tmp](images/06-fixes.png)

The app only wrote to `/tmp`. So the fix makes everything else read-only, and changes nothing more. It says **Check first**, because the app has only run for a minute: it may not have shown all that it does.

Click **Save 3 fixes**, and run the commands that it shows. They change your apps, so DiamondKube leaves that to you. Then click **Test my apps again**.

**One app is left:** `analytics-job` reads the node's files, and only its owner can say why. Pick it, and click **Only report in data-eng for now**. Now nothing would be blocked.

## 6. Open what you need

DiamondKube saw in the storefront's settings that it calls `checkout-api`, so that stays open. Two connections aren't in any setting. Open them yourself, in the tab **Connections**, under **Open a connection**:

| From | To | Port | What for |
|---|---|---|---|
| `legacy-worker` | `checkout-api` | 8080 | Between two apps |
| The gateway `traefik-gateway` | `storefront` | 8080 | For visitors of `shop.example.com` |

![Under Open a connection: visitors of shop.example.com to the storefront, and legacy-worker to checkout-api](images/07-connections.png)

Each one takes one click, and **Close it** takes it away again. DiamondKube writes the rules for both sides, the route for the gateway, and Istio's rules if you use those. It also says what isn't perfect: this gateway has no certificate, so visitors connect without encryption.

[All the kinds of connections](network.md#open-a-connection), also in and out of Istio's mesh, and to websites.

## 7. Turn it on

Go to step 5, and click the button.

![The rules are on](images/08-apply.png)

It first checks that the cluster is still the one you previewed. Then the rules go on, and it watches every app for 40 seconds. If one breaks, it [puts everything back](how-it-works.md#how-it-turns-rules-on-without-breaking-your-apps). **Undo** does the same whenever you want.

## 8. Prove it

A rule that exists may still not work. So step 6 tries it, in two parts: unsafe pods, and real connections.

![Seven unsafe pods, each refused by the policy that should refuse it](images/09-prove.png)

Each refusal names the policy that did it. DiamondKube also tries to connect to your apps from places that shouldn't get in.

## 9. Keep it that way

![The report: 24 of 24 test attacks stopped, and 6 that couldn’t be tested](images/10-keep.png)

The report counts what was really tested: **24 of 24 test attacks were stopped.** Another 6 couldn't be tried here. They don't count as stopped, and step 6 gives the reason for each.

Click **Download everything**. You get a `.zip` with the policies, the fixes, and `diamondkube.yaml`: your answers and the exact policies. Unpack it into your Git repository. From then on, one command in that folder compares your cluster with it. **Save on this computer** writes only `diamondkube.yaml`, next to the program:

```bash
./diamondkube check
```

```text
Still protected: default matches your saved setup (87 policies).
```

Now play the colleague who deletes a rule on a Friday evening:

```bash
kubectl delete networkpolicy -n payments diamondkube-deny-all
```

```bash
./diamondkube check
```

```text
NOT PROTECTED: these no longer hold
  - payments: connections are denied by default
      The policy diamondkube-deny-all is missing.

1 protection you chose is not working on default.
To put the saved policies back: diamondkube check -restore
```

Put it back:

```bash
./diamondkube check -restore
```

```text
Put back diamondkube-deny-all in payments

Still protected: default matches your saved setup (87 policies).
```

You don't have to run this by hand. [The watcher](watching.md#hear-about-it) does it every minute, and tells you through Slack, email or Prometheus. And [the export](git.md) writes everything as files for Git, also for Argo CD.

## 10. Look again

Click **Ask** once more, for the same storefront:

![Now an attacker in the storefront reaches 2 of 8 apps on named ports, and nothing outside](images/12-attacker-after.png)

| An attacker in the storefront | Before | Now |
|---|---|---|
| Other apps | 8 of 8, on any port | 2 of 8, only on named ports |
| Outside the cluster | Anything | Nothing |

One of the two is `checkout-api`, which the storefront needs. The other is Istio's own control plane, where every app in the mesh gets its certificate.

![The diamond afterwards: two of eight sides reached Baseline, and the network side says what’s left](images/11-home-after.png)

**There's still work to do, and the diamond says so.** Two sides reached Baseline. The network didn't, because of the one namespace that we left on "Only report": `analytics-job` can still reach everything. The diamond always counts the weakest spot, because that's where an attacker starts.

**Where to go from here:**

- Give `analytics-job` the fix that only a person can make. [The example shop shows it](https://github.com/cyberpunk042/diamondkube-example/blob/main/shop/fixed/analytics-job.yaml).
- Install KubeArmor or Tetragon, and [limit what running apps can do](apps.md#the-limits-for-running-apps).
- Follow the example shop to [zero trust on all eight sides](https://github.com/cyberpunk042/diamondkube-example#zero-trust).

**Clean up:** click **Undo** in step 5, or delete the cluster with `kind delete cluster`.
