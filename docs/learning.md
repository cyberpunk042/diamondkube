[DiamondKube](../README.md#guides) › Learn from real traffic

# Learn from real traffic

DiamondKube reads your apps' settings to find out who calls whom. That misses an address that's kept in a Secret or built into an image. If you close everything then, that app stops working, perhaps only when its job runs next Sunday.

So DiamondKube can also listen to your network for some days, and show you what the settings don't.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/learning-dark.svg">
  <img alt="The learner hears from Hubble Relay who connects to whom, and compares that with the apps’ settings. It shows connections that no setting mentions, and jobs that have not run yet. You allow what you recognise, and the rest is closed." src="images/learning-light.svg">
</picture>

## What you need

| Your network | Where it listens | What you need |
|---|---|---|
| Cilium | A small program in your cluster | [Hubble Relay](https://docs.cilium.io/en/stable/observability/hubble/setup/). If it's off, the preview shows the command that turns it on |
| Calico 3.30 or later | Your computer | [Whisker](https://docs.tigera.io/calico/latest/observability/enable-whisker), which new installations have |
| Another one | Nowhere yet | [Look at live connections](network.md#app-by-app) instead. It shows what's open at that moment |

**Why not the same for both?** Calico only remembers the last hour, and lets no other program in the cluster read it. Changing that would weaken Calico's own protection. Your computer may read it, with your own rights.

## Do it

In the wizard's step 4, in the tab **Connections**, under **Learn from real traffic**:

- **With Cilium,** click **Start learning**. Come back after some days, or after a week if you have weekly jobs.
- **With Calico,** run this next to your saved setup, and leave it on. Interrupt it for less than an hour, and it misses nothing:

```bash
diamondkube learn
```

`-for 24h` stops by itself after a day. With Cilium, this command works too.

![After listening: two connections that no setting shows, and two jobs that haven't run yet](images/learning.png)

## Can you trust what it heard?

Something that didn't happen while it listened isn't in the list. So it tells you what it can't know:

| It says | Because |
|---|---|
| How long it listened, and for how long nobody did | A restart or a closed laptop leaves a gap |
| Which jobs didn't finish a run in that time | Those can still need something that you haven't seen |
| Which apps it heard nothing of | Perhaps nobody used them yet |
| When a node didn't answer, or the network was too busy to write everything down | Something rare may be missing |
| What it heard, but can't open for you | UDP, and the cluster's own namespaces |

**You decide.** Nothing opens by itself, because an attacker who's already inside also makes connections. Allow what you recognise, and look into what surprises you.

**After you close everything, keep it on.** It then also lists what your rules refuse. That's either an app that you forgot, or someone who shouldn't be there. [The watcher](watching.md#refused-connections) can tell you about those by itself, without the learner.

It also works the other way: "In your settings, but not heard" lists connections that stay open because a setting mentions them, though nobody uses them.

## What it may do, and what it keeps

- **The program in your cluster has one right:** to write its own notes, the config map `diamondkube-traffic` in the namespace `diamondkube`. It can't read your apps, their settings or your secrets.
- **It notes who connects to whom, on which port, and on how many days.** For places outside, also the address, and the name if Cilium knows it. Never what's in a connection.
- **Its notes stay small.** For an app that connects to more than 100 places outside, it only notes that. If all of it doesn't fit, it says so.
- **Stop learning** removes the program and keeps the notes. **Forget it** deletes those too.

## Limits

- **In Istio's ambient mode, the port is hidden,** because the mesh carries every call over its own. DiamondKube then offers the ports that the app's settings name.
- **Calico doesn't say which place outside** an app connects to, only that it does. Its flows also don't tell a node from another private address.
- Cilium only knows a website's name if it also follows name lookups. That's so once you allow a website by name. Before that, you see addresses.
- A Hubble Relay that asks its callers for a certificate isn't supported yet.
- DiamondKube's own test connections, visitors, and pods that belong to no app are left out.

CI does all of this with the real Cilium 1.20 and Calico 3.33. An app and a job, whose only address is in a Secret, are heard and allowed. Everything else is closed. Then a stranger tries, and that must be listed as refused.
