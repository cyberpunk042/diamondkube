# DiamondKube — Kubernetes Security Orchestration & Continuous Assurance

[![CI](https://github.com/cyberpunk042/diamondkube/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberpunk042/diamondkube/actions/workflows/ci.yml)

> Discover, harden, verify and continuously monitor Kubernetes security across your existing security stack, using the tools you already trust.

**Protection for Kubernetes from every side, with the tools you already have.** DiamondKube finds the gaps in your cluster, shows what would break before it changes anything, closes them, and proves that it worked. Up to full zero trust, if you want.

![Your diamond: eight sides of your cluster's protection, and what to do first](docs/images/01-home.png)

**[Try it in your browser](https://cyberpunk042.github.io/diamondkube/)** · [Follow the walkthrough](docs/walkthrough.md) · [How it works](docs/how-it-works.md) · [Install](docs/install.md) · [All guides](#guides) · [An example shop, attacked and protected](https://github.com/cyberpunk042/diamondkube-example)

**Status: young.** Every change is tested on real clusters with the real tools, also with six nodes of which some die, and with 2,000 apps. It hasn't been tried on a managed cloud cluster, so begin on a copy of yours. [What we tried, and what not](docs/production.md).

## What it does

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.svg">
  <img alt="DiamondKube runs on your computer. It reads your cluster, applies policies after you agree, and writes files for Git. The tools in the cluster enforce the policies." src="docs/images/overview-light.svg">
</picture>

| Part | What it does |
|---|---|
| **[Your diamond](docs/diamond.md)** | Judges eight sides of your protection, from Baseline to Zero trust, and says what to do first |
| **[Ask](docs/ask.md)** | What could an attacker reach from this app? How would an attack go on, and what cuts it off? Why was my app refused? What may apps do? It needs no AI for this, but you can add a language model |
| **[The wizard](docs/how-it-works.md#the-wizards-seven-steps)** | Turns a few answers into policies. Shows which apps would be blocked and [writes the fixes](docs/apps.md#fixing-the-weak-apps). Applies, watches your apps, and puts everything back if one breaks. Then attacks it to prove that it works |
| **[Open a connection](docs/network.md#open-a-connection)** | Between any two apps, in and out of the mesh, for visitors, or to a website. One click opens it, one click closes it |
| **[The check and the watcher](docs/watching.md)** | Tell you when protection is gone, an attack was blocked, or an app was refused a connection or can't start, through Slack, email or Prometheus |
| **[Report for an auditor](docs/reports.md)** | What your cluster really refuses, next to the CIS Benchmark and two NIST standards |
| **[All your clusters](docs/clusters.md)** | Side by side, the weakest first. Take a setup from one to the next, and see where they differ |
| **[Export](docs/git.md)** | Everything as files for your infrastructure repository, also for Argo CD |

It runs on your computer. It leaves no program in your cluster, unless you start the watcher.

## Try it

**Without a cluster:** [open the demo](https://cyberpunk042.github.io/diamondkube/). It's the real program in your browser, next to a pretend cluster. Attack a small shop, protect it, and attack it again. Nothing is installed, and nothing leaves the page. [What's real in it, and what isn't](docs/demo.md).

**On a cluster of yours:** you need `kubectl` access to a test cluster, and Kyverno 1.20. Without Kyverno, the wizard shows the command that installs it. All other tools are optional.

[Download DiamondKube](docs/install.md) for Linux, Mac or Windows. There's also [Homebrew](docs/install.md#with-homebrew), [a plugin of kubectl](docs/install.md#as-a-plugin-of-kubectl), and Go 1.27.5 or newer:

```bash
go install github.com/cyberpunk042/diamondkube@latest
```

Start a shop that's weak on purpose, if you like:

```bash
kubectl apply -f https://raw.githubusercontent.com/cyberpunk042/diamondkube/main/demo/shop.yaml
```

```bash
diamondkube
```

Open the link it prints. `--context` and `--kubeconfig` choose another cluster. The demo shop has weak apps on purpose, and [the walkthrough](docs/walkthrough.md) goes through all of it.

## Which tools it uses

DiamondKube finds out what's in your cluster, and adjusts.

| Tool | What DiamondKube does with it |
|---|---|
| [Kyverno](https://kyverno.io) | Refuses [unsafe apps](docs/apps.md), [unsigned images](docs/signatures.md) and [images with known holes](docs/vulnerabilities.md). The wizard needs it |
| [KubeArmor](https://kubearmor.io) or [Tetragon](https://tetragon.io) | [Limits what running apps can do](docs/apps.md#the-limits-for-running-apps) |
| Kubernetes' network policies, [Calico](docs/network.md#with-calico), [Cilium](docs/network.md#with-cilium) | Limit who apps can talk to |
| [Istio](https://istio.io), ambient or sidecars | [Checks who is calling](docs/identity.md), and [lets apps out to websites by name](docs/network.md#an-egress-gateway) |
| [Linkerd](https://linkerd.io) | [Checks who is calling](docs/identity.md#with-linkerd) |
| Gateway API, Ingress controllers | [Let visitors in](docs/network.md#a-way-in-for-visitors) |
| [Trivy Operator](https://github.com/aquasecurity/trivy-operator), [Kubescape](https://kubescape.io) | Find [vulnerabilities](docs/vulnerabilities.md) |
| Prometheus, Grafana, Slack, Resend | [Tell you about it](docs/watching.md#hear-about-it) |
| [Argo CD](docs/git.md#with-argo-cd) | Keeps the rules like your repository |
| PostgreSQL, MySQL, MongoDB, Redis, Kafka, RabbitMQ and others, in the cluster or outside | [Only the apps that use one get in](docs/infrastructure.md) |
| cert-manager, Vault, Longhorn and others | Get [the exceptions](docs/apps.md#tools-that-need-more) and [connections](docs/network.md#tools-such-as-cert-manager-and-vault) that they need, and no more |

[All the tools it knows](docs/tools.md), how well, and which ones it doesn't.

## Guides

**Start here**

| Guide | What's in it |
|---|---|
| [Install](docs/install.md) | The downloads for each system, how to check them, and updates |
| [Walkthrough](docs/walkthrough.md) | From weak to tested in ten steps, with screenshots |
| [The demo](docs/demo.md) | What to try in your browser, and what's real in it |
| [How it works](docs/how-it-works.md) | The guards, the wizard's steps, and how it avoids breaking your apps |
| [The security control plane](docs/control-plane.md) | Why we built reliable mutation, revisions, declarative intent and governance; current behavior and the remaining architecture roadmap |
| [Your diamond](docs/diamond.md) | The eight sides and three levels |

**One subject at a time**

| Guide | What's in it |
|---|---|
| [Starting and running apps](docs/apps.md) | The rules, the exceptions for tools, the fixes, and the limits for running apps |
| [Old Kyverno policies](docs/old-policies.md) | Rules that Kyverno 1.20 doesn't run any more, rewritten and tried |
| [Signed images](docs/signatures.md) | Only images that you signed, from places and branches that you know, with proof of how they were built |
| [Known vulnerabilities](docs/vulnerabilities.md) | Which ones matter first, refusing those images, and scanning new ones before they start |
| [The network](docs/network.md) | Deny by default, opening connections, gateways, Calico, Cilium |
| [Your infrastructure](docs/infrastructure.md) | Databases, queues and tools: what runs where, and who may use it |
| [Learn from real traffic](docs/learning.md) | Hear who connects to whom for some days, before you close anything |
| [Who is calling?](docs/identity.md) | Istio or Linkerd: encryption and identities |
| [Is it still protected?](docs/watching.md) | The check, the watcher and its messages |
| [Into your cloud](docs/cloud.md) | What your apps may do in your AWS, Google Cloud or Azure account |
| [AI apps and agents](docs/ai.md) | What a stranger's text could make an agent do, open model servers, and code that agents wrote |
| [Ask](docs/ask.md) | The questions, permissions, and the language model |
| [Keep it all in Git](docs/git.md) | The export, and Argo CD |
| [Reports for auditors](docs/reports.md) | What the report measures, and what it doesn't claim |
| [Several clusters](docs/clusters.md) | One view of all of them, the same setup on another cluster, and a check for your pipeline |

**Before you rely on it**

| Guide | What's in it |
|---|---|
| [Ready for production](docs/production.md) | Several nodes, upgrades, a large cluster, and what we haven't tried |
| [Security](SECURITY.md) | How to report a problem, and how releases are protected |
| [Changelog](CHANGELOG.md) | What's new in each version |
| [Safety and limits](docs/limits.md) | What it does to stay safe, and what it can't do |
| [The tools it knows](docs/tools.md) | What works with what, and what's missing |
| [Inside the code](docs/code.md) | How a click becomes a policy, what's where, and how to add something |
| [Development](docs/development.md) | The tests, and how to run them |
| [The plan](docs/plan.md) | What was asked, what's built, and what's next |

## License

[Apache 2.0](LICENSE). The browser demo contains [Kyverno's standard policies](internal/play/standard.yaml), by the Kyverno authors, under the same license. Every release lists the licenses of all its parts in `LICENSES.txt`. The bundled fonts keep their own license, the SIL Open Font License: [Inter](internal/web/static/inter-LICENSE.txt) and [JetBrains Mono](internal/web/static/jetbrains-mono-LICENSE.txt).
