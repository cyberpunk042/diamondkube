[DiamondKube](../README.md#guides) › Starting and running apps

# Starting and running apps

An app can be dangerous in two ways: by how it's set up, and by what it does. Kyverno looks at the first before a pod starts. KubeArmor stops the second while it runs. This page explains the rules for both, and what happens to apps that can't follow them.

## The rules for starting an app

| Rule | Development | Staging | Production |
|---|:-:|:-:|:-:|
| No privileged containers | ✓ | ✓ | ✓ |
| No access to the node's network or processes | ✓ | ✓ | ✓ |
| No access to the node's files | ✓ | ✓ | ✓ |
| Apps don't run as root | | ✓ | ✓ |
| Apps can't gain extra privileges | | ✓ | ✓ |
| Images use a fixed version | | ✓ | ✓ |
| Apps can't change their own files | | | ✓ |

Updates that leave a pod's definition alone are never refused. So a job that already runs when you turn the rules on can still finish.

## Tools that need more

Some tools can't follow every rule. Longhorn mounts disks, and Calico changes its node's network. Refusing them would take your volumes or your network down. Leaving out their whole namespace would let anyone in there do the same.

So DiamondKube recognises them and gives each one an exception that's as small as possible:

- **For one service account, and only with the images of that tool.** A pod with any other image is refused, even in the same namespace.
- **Only the rules it breaks.** Longhorn may use the disks, but not its node's network.
- **You see each one in the preview**, with its reason, and you can refuse it. If the images come from an unusual registry, it says so.
- **Step 6 tries to misuse them:** the same namespace and service account, but another image.

It knows Longhorn, Rook, OpenEBS, Calico, Cilium, MetalLB, Falco, node exporter, Datadog, Velero, NVIDIA's operator, Kured, the node parts of Istio and Linkerd, and common log collectors. CI takes what the makers of ten of these publish, and checks that none of it is refused. For Longhorn, Calico, MetalLB and Rook it also asks a real cluster. It doesn't run them.

**You can make your own exceptions**, from any problem in the preview. Each one needs a reason, and can have an end date. After that date the check says that it should have ended. It doesn't end by itself, because that could stop your app without warning.

An exception trusts whoever may create pods in that namespace: they could start the tool's own image with another command. Keep those rights to a few people.

Kyverno's standard policies refuse these tools too. The command that DiamondKube shows for them leaves out the namespaces of the tools it found.

## Fixing the weak apps

In step 4, **Write the fixes** makes one small patch for each app that breaks a rule. The wizard never changes your apps itself. You save the patches to the folder `diamondkube-fixes` and decide what happens with them: list them under `patches` in Kustomize, copy them into your own files, or run the `kubectl patch` commands it shows.

It bases each patch on what it can find out:

| Problem | How it finds the fix |
|---|---|
| The app can change its own files | Looks in one running pod for the files the app wrote since it started. Makes everything read-only except those folders and `/tmp` |
| The app runs as root | Asks the running container, or else the image, who it runs as. If that's root, it chooses user 10001, opens the folders the app writes to, and allows ports below 1024 if the app uses one |
| The image has no fixed version | Ties it to the exact copy that runs now |
| The app can gain extra privileges, or shares the node's network | Turns that off |

Every part of a fix says how sure the wizard is:

- **Ready:** what the app does today supports it.
- **Check first:** probably right, but someone who knows the app should look. For example, the app has run for less than a day, so it may not have done all its usual work yet.
- **Left for you:** the wizard doesn't guess. For example, it can't know why an app needs full control of the node or its files, or it saw the app write in a folder that also holds files from its image.

Your cluster checks each patch in a dry run. **That shows the patch is valid, not that the app still works with it.** So try it on a test cluster first.

## The limits for running apps

These need KubeArmor. The wizard writes one policy per app and limit.

| Limit | What it stops | The wizard only watches, and says why, when the app |
|---|---|---|
| Nobody opens a shell | `sh`, `bash` and others, in any folder. This includes `kubectl exec` with a shell | uses a shell in its start command, health checks or hooks, or hides its start command in the image |
| Nobody installs packages | `apt`, `apk`, `dnf` and others | uses one in its definition |
| Nothing runs from temporary folders | Programs in `/tmp`, `/var/tmp` and `/dev/shm` | starts from one |
| Nothing reads the app's Kubernetes credentials | Reading the service account token | has its own service account |

It also only watches if KubeArmor's log shows the app doing the thing already. Nobody can tell everything an app does from its settings, so for important apps:

1. Choose **Watch first**. Nothing is blocked.
2. Let the apps do their normal work for a few days, including any scheduled jobs.
3. Come back and choose **Block**. Whatever the apps were seen doing stays allowed.

KubeArmor's log only goes back as far as its relay pod has been running, so check that it hasn't restarted.
