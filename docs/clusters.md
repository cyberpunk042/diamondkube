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
- It doesn't change several clusters at once. Use [the exported files](git.md) for that, with a folder for each cluster.
- **Watching** only counts as a saved setup for the cluster that your `diamondkube.yaml` belongs to.
