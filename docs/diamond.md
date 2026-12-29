[DiamondKube](../README.md#guides) › Your diamond

# Your diamond

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/diamond-dark.svg">
  <img alt="The diamond has eight sides. Each side has three levels: Baseline, Intermediary and Zero trust. The cluster has the level of its weakest side." src="images/diamond-light.svg">
</picture>

Each side is a facet, with one of three levels: Baseline, Intermediary or Zero trust. **Your cluster has the level of its weakest facet.**

| Facet | What DiamondKube looks at |
|---|---|
| Starting apps | Kyverno's [standard policies](https://kyverno.io/docs/guides/pod-security), and Kubernetes' own check on each namespace. Are they there, and do they block or only report? It also runs Kubernetes' official checks on your apps, so you know what would be refused before you turn anything on |
| Images | Fixed versions, known places and signatures |
| Vulnerabilities | What Trivy Operator or Kubescape found, and which of it [attackers are known to use](vulnerabilities.md) |
| Running apps | KubeArmor or Tetragon, and what it blocks in each app |
| Network | Which namespaces refuse connections by default, in and out |
| Service identity | Istio or Linkerd, encryption, and whether calls are denied by default |
| Permissions and secrets | Which apps are cluster admin, or have Kubernetes credentials they don't need |
| Watching | Your saved setup, the [watcher](watching.md#hear-about-it), and whether something notices when the watcher stops |

For each one, you see what it found, the next step and what could go wrong. It never runs these commands itself. If it can't judge something, it says so, and doesn't count it as protected.

**It judges by settings, not by trying attacks.** The wizard's step 6 does that. Some levels can't be judged yet: the screen marks them, and [the plan](plan.md#the-leaps) says when they come.
