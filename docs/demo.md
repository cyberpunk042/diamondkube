[DiamondKube](../README.md#guides) › The demo

# The demo

**[Open the demo](https://cyberpunk042.github.io/diamondkube/).** It runs in your browser. You need no cluster, no account and no installation, and nothing leaves the page.

![The demo after the wizard: the attacks that worked before are stopped](images/demo.png)

- [What to try](#what-to-try)
- [What's real, and what isn't](#whats-real-and-what-isnt)
- [What it can't show](#what-it-cant-show)
- [How it works](#how-it-works)
- [If it doesn't start](#if-it-doesnt-start)

## What to try

The pretend cluster has a small shop with weak spots. This takes about ten minutes:

1. **See the worst first.** *Vulnerabilities* on the home screen leads to `product-search`. It has Log4Shell, a hole that attackers really use, and it may change almost everything in its namespace.
2. **Think like an attacker.** Choose *Ask*, and then what an attacker could reach from `product-search`.
3. **Open the wizard.** Choose *Block* for running apps, and *Deny by default* for the network.
4. **Look at the preview.** It shows which apps would break, and one connection that no setting mentions: `checkout-api` keeps its database's address in a Secret. Let the wizard write the fixes.
5. **Turn it on, and attack it.** All three tests in step 6 really try to break in.
6. **Take the files with you.** *Download everything* in step 7 gives you a real `.zip`: the policies, the fixes and your answers. Later you can open its `diamondkube.yaml` in step 1, to start where you stopped.
7. **Go on.** Under *Starting apps* and next to the fixes, *Run it in the demo* carries out the command that you'd otherwise run in a terminal.

*Undo* puts everything back. So does reloading the page, because nothing is stored.

## What's real, and what isn't

| Part | In the demo |
|---|---|
| DiamondKube | **Real.** The same Go code, compiled for the browser. It doesn't know that it's in a demo |
| The policies | **Real.** The demo writes them, and they decide. If a rule had a mistake, the attack would get through here too |
| Kyverno's standard policies | **Real.** They're Kyverno's own, from version 1.20.0 |
| How Kyverno decides | Its rules are evaluated with the same language and library as in Kyverno, but by our own small program |
| Kubernetes, Calico, KubeArmor | **Pretend.** One program in memory answers like they do |
| The shop and its pods | **Pretend.** No container runs. A pod knows which programs its image has, and what they'd answer |
| The attacks | DiamondKube sends the real commands. The pretend cluster answers them by the rules that are on |
| What Trivy found | Made up for this shop. The hole itself is real, and so is the list of holes that attackers use |
| Waiting | Ten times faster than in a real cluster |

**How do we know that the pretend cluster is right?** Twenty-one tests that were written for real clusters also run against it, on every change, and so do three walks through the page in a browser. [More about that](code/tests.md#the-pretend-cluster).

**It's still no proof for your cluster.** A real network, a real kernel and a real registry have surprises that a program in memory doesn't have. That's why DiamondKube is [tested on real clusters](code/pipelines.md), and why it attacks yours after it changed something.

## What it can't show

- **Messages, a language model, signatures and registries.** They need the internet, and the demo has no connection to it. It says so when you try. Never type a real key into a demo.
- **The watcher.** It would have nobody to tell.
- **The highest levels.** The pretend cluster has no service mesh, and it doesn't say whether secrets are encrypted. So *Service identity* stays below Baseline, and with it the whole diamond.
- **Cilium, Istio, Linkerd, Tetragon and Argo CD.** [The walkthrough](walkthrough.md) shows some of them with screenshots of a real cluster.
- **Real load.** Seconds and memory in the demo say nothing about a cluster.

## How it works

```mermaid
flowchart LR
  subgraph B[Your browser]
    P[The page] -->|clicks| D
    subgraph W[A worker in the background]
      D[DiamondKube] -->|the Kubernetes API| C[The pretend cluster]
      D --> F[Files in memory]
    end
  end
  G[GitHub Pages] -->|once, about 20 MB| B
```

Everything is in one file of WebAssembly. DiamondKube connects to the pretend cluster as it would to a real one, only that the connection stays within the program. [The licenses](https://cyberpunk042.github.io/diamondkube/LICENSES.txt) of everything in it are next to the page. The page may load files from its own address, and connect to nothing else. Your browser enforces that.

[The code of the demo](code/demo.md) explains each part.

## If it doesn't start

- It needs a browser from 2023 or newer, and about 500 MB of memory. A computer works better than a phone.
- The first visit loads about 20 MB.
- Some companies forbid WebAssembly in their browsers. Then [the walkthrough](walkthrough.md) is the next best thing.
