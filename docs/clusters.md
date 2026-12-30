[DiamondKube](../README.md#guides) › Several clusters

# Several clusters

An attacker picks your weakest cluster. This shows which one that is, and what to do there first.

![Two clusters side by side: one with eight levels, and one that couldn't be read](images/clusters.png)

On the home screen, under **All your clusters**, click **Look at all of them**. It appears when your kubeconfig has more than one context. Nothing contacts the other clusters before you click.

Or in a terminal:

```bash
diamondkube clusters
```

It signs in to each cluster with your own rights, and only reads. It installs nothing, and it doesn't send what it finds anywhere.

## Reading it

- **The weakest comes first.** A cluster has the level of its weakest side. Among equals, the one with fewer protected sides comes first.
- **"To do before production"** counts the open points of [the other list](production.md) on each cluster's home screen.
- **"Also called"** means that several contexts lead to the same cluster. It's only there once.
- **"Not known"** means that it didn't answer within 45 seconds, or refused you. It comes last, but that doesn't mean it's safe.

To work on another cluster, start DiamondKube with its name:

```bash
diamondkube -context production-eu
```

## Use the same setup on another cluster

You worked out a setup on staging, and want the same on production. Save it there in step 7, as `diamondkube.yaml` or in the [download](git.md). Then start DiamondKube on production, and in step 1 click **Open your diamondkube.yaml**.

DiamondKube sees that the file is from another cluster, and compares it with what runs here:

![A setup from a staging cluster: a namespace with another name, one address to decide on, two answers that fit, and one that was left out](images/move.png)

| Part | What it means |
|---|---|
| The answers of step 3 | Come along if this cluster has the tools they need. Without KubeArmor or Tetragon, for example, the limits for running apps are off, and it says so |
| **Do these have another name here?** | `payments-staging` there can be `payments` here. If one looks the same, there's a button for it. Everything that names it then follows: connections, websites, exceptions and ways in |
| **You decide** | It could work, but probably differs: addresses, ways in for visitors, and the places where Kubernetes itself answers. These are off until you turn them on |
| **Fits here** | What it names is here too. Turn off what you don't want |
| **Left out** | It names something that isn't here, or an exception that ended. Each one says why |
| **New here** | Namespaces that the setup knew nothing about. They get the same protection |

Then click **Use what's on**, and go on as usual. Policies are never copied. They're worked out anew for this cluster, and the preview shows what they would block.

- **Look at what's open.** A setup doesn't only close things. It also holds connections, websites and exceptions, and whoever could change the file could add one. That's why each of them is on the list with a switch of its own.
- **Nothing is opened in advance.** If an app isn't here, its connections are left out. Otherwise whoever creates something with that name later would get them.
- **A suggestion for a name is a guess.** It comes from the apps' names, or from a word like `staging`. Match two namespaces only if they really are the same thing.

## See where two setups differ

> Not in v0.2.0 yet: this command is in the [next release](../CHANGELOG.md#next). Install the next release, or build from this source, to use it.

```bash
diamondkube compare staging/diamondkube.yaml production/diamondkube.yaml
```

```text
Strictness:
  staging/diamondkube.yaml: Block now
  production/diamondkube.yaml: Step by step
Only in staging/diamondkube.yaml:
  - Every app in batch may connect to anything outside the cluster
```

It compares your answers, and contacts no cluster. A namespace with another name counts as a difference. To see whether a cluster still matches its own file, use [the check](watching.md).

It ends with 0 if the answers are the same, 1 if they differ, and 2 if it couldn't read a file. `-json` gives the same as data.

## In a pipeline

This fails if one of your clusters drops below a level:

```bash
diamondkube clusters -least baseline
```

| Exit code | Meaning |
|---|---|
| 0 | Every cluster has at least that level |
| 1 | At least one is below it |
| 2 | At least one couldn't be read |

`-json` gives the same as data. Name contexts at the end to look at only those.

## What it can't do

- It looks when you ask. To hear about changes, run [the watcher](watching.md) in each cluster.
- It doesn't change several clusters at once. Move the setup to one after the other, and look at each preview. In Git, use [the exported files](git.md) with a folder for each cluster. Don't apply one cluster's folder to another: its rules name that cluster's apps and addresses.
- A moved setup doesn't bring your alerts or the watcher. Set those up in each cluster.
- **Watching** only counts as a saved setup for the cluster that your `diamondkube.yaml` belongs to.
