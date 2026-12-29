[DiamondKube](../README.md#guides) › How it works

# How it works

DiamondKube is one program on your computer. The tools in your cluster do the protecting. DiamondKube finds out what you have, works out the rules, shows you what they would do, and tests them.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/overview-dark.svg">
  <img alt="DiamondKube runs on your computer. It reads your cluster, applies policies after you agree, and writes files for Git. The tools in the cluster enforce the policies." src="images/overview-light.svg">
</picture>

- **Looking changes nothing.** Your diamond, Ask, the check and the preview only read.
- **Nothing is applied without your yes,** and only what you saw in the preview.
- **It works without DiamondKube afterwards.** The policies are ordinary ones, for ordinary tools. Export them, and you can delete the program.

## Six guards, one after the other

No single tool sees everything. Kyverno can't look inside a running container. KubeArmor and Tetragon don't check who built an image. A network rule believes a label. So an attacker has to get past several guards, and each one looks at something else.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/layers-dark.svg">
  <img alt="An app passes six guards: its image, starting, running, connecting, being called, and time. Each guard refuses something else." src="images/layers-light.svg">
</picture>

| Guard | Read more |
|---|---|
| 1. Its image | [Signed images](signatures.md), [known vulnerabilities](vulnerabilities.md) |
| 2. It starts | [The rules for starting an app](apps.md#the-rules-for-starting-an-app) |
| 3. It runs | [The limits for running apps](apps.md#the-limits-for-running-apps) |
| 4. It connects | [The network](network.md) |
| 5. It's called | [Who is calling?](identity.md) |
| 6. Time passes | [Is it still protected?](watching.md) |

You don't need all of these tools. DiamondKube uses what it finds, and [your diamond](diamond.md) shows what's missing. Only Kyverno has to be there for the wizard.

## The wizard's seven steps

| Step | What it really does |
|---|---|
| 1. Connect | Reads your apps, namespaces and installed tools |
| 2. Check | Tests your permissions and whether Kyverno and KubeArmor or Tetragon are ready |
| 3. Choose | Asks what the cluster is for, what to do about apps with problems, whether to protect running apps, who they may talk to, which images may run, and what to do about images that attackers know how to break into |
| 4. Preview | Tests every app against the same rules Kyverno will use, and shows what would be blocked or only watched while it runs, which connections stay open and why, and which images aren't signed. [Writes the fixes](apps.md#fixing-the-weak-apps) for apps that break a rule |
| 5. Apply | Turns the policies on. Puts everything back if a step fails |
| 6. Prove it | Asks the cluster to accept up to ten kinds of dangerous pod, without creating any. If you agree, also tries real attacks inside your running apps, and real connections between them |
| 7. Finish | Reports the measured results, and what wasn't tested. Saves your setup to a file, and starts [the watcher](watching.md#hear-about-it) |

[The walkthrough](walkthrough.md) shows each step on a real cluster.

## How it turns rules on without breaking your apps

Turning rules on is the dangerous moment. If half of the rules for a connection are there, it's cut off, and a network rule also applies to apps that already run. So with "Deny by default", "App by app" and Istio's rules, it goes like this:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/apply-dark.svg">
  <img alt="Applying: check that nothing changed since the preview, open everything with a temporary rule, add the rules, take the temporary rule away, and watch the apps for 40 seconds. If anything fails, everything is put back." src="images/apply-light.svg">
</picture>

**The other choices are simpler.** They also check that the cluster is the same, and put everything back if a step fails. But they don't watch your apps afterwards. That includes "Separate namespaces", so look at your apps yourself, and use Undo if one stops working.

**What it can't see in 40 seconds:** an app that fails quietly, or a job that only runs at night. [Watch out for those](limits.md#the-network), and keep Undo at hand.

## How it knows what your apps need

It reads, and never guesses silently. Each connection that stays open has its reason next to it in the preview.

| It looks at | To find |
|---|---|
| Settings and config maps that name another service | Which app calls which |
| Services, Ingresses and gateways | What visitors use |
| Webhooks and other parts that Kubernetes calls | What must stay open for the cluster itself |
| Accounts and their permissions | Which apps use Kubernetes |
| The settings of tools such as cert-manager and Vault | What they connect to |
| Open connections right now, if you click for it | What none of the above shows |

What nobody wrote down, it can [hear from your network](learning.md), if you let it listen for some days. Or you [open the connection](network.md#open-a-connection) yourself.

## How it proves that it works

A policy that exists isn't yet a policy that works. Your network may ignore network rules, for example. So step 6 really tries:

- **Unsafe pods:** it asks the cluster to accept them. All checks run, but no pod is created.
- **Connections:** small pods of its own try to connect to your apps, and must be refused.
- **Attacks inside your running apps,** only if you click for it: opening a shell, for example.

**Each test needs a control.** A harmless pod must be accepted in the same place, and an allowed connection must work. Otherwise a refusal proves nothing, and the result is "Test not valid" instead of "Blocked".
