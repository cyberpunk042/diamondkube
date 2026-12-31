[DiamondKube](../README.md#guides) › Starting and running apps

# Starting and running apps

An app can be dangerous in two ways: by how it's set up, and by what it does. Kyverno looks at the first before a pod starts. KubeArmor or Tetragon stops the second while it runs. This page explains the rules for both, and what happens to apps that can't follow them.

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

**"Apps don't run as root" also accepts an app that's only root inside its own pod.** With `hostUsers: false`, Kubernetes gives a pod users of its own. The app still sees itself as root, but on the node it's an ordinary user without rights. So whoever breaks out of the container has no power there. Kubernetes' own Pod Security Standards accept this too.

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

In step 4, **Write the fixes** makes one small patch for each app that breaks a rule. The wizard never changes your apps itself. You save the patches to the folder `diamondkube-fixes` and decide what happens with them: [put them in a pull request](git.md#as-a-pull-request), list them under `patches` in Kustomize, copy them into your own files, or run the `kubectl patch` commands it shows.

It bases each patch on what it can find out:

| Problem | How it finds the fix |
|---|---|
| The app can change its own files | Looks in one running pod for the files the app wrote since it started. Makes everything read-only except those folders and `/tmp` |
| The app runs as root | Asks the running container, or else the image, who it runs as. If that's root, it chooses user 10001, opens the folders the app writes to, and allows ports below 1024 if the app uses one |
| The app can't do without root: it wrote where only root may, or it has extra rights | Lets it stay root, but only inside its own pod (`hostUsers: false`), if every node can do that and its files allow it. If not, it says why |
| The image has no fixed version | Ties it to the exact copy that runs now, or that a job's last run used |
| The app can gain extra privileges, or shares the node's network | Turns that off |

Every part of a fix says how sure the wizard is:

- **Ready:** what the app does today supports it.
- **Check first:** probably right, but someone who knows the app should look. For example, the app has run for less than a day, so it may not have done all its usual work yet.
- **Left for you:** the wizard doesn't guess. For example, it can't know why an app needs full control of the node or its files, or it saw the app write in a folder that also holds files from its image.

### Jobs that aren't running

Nobody can look inside a job that has finished: its container is gone. So for a Job or CronJob that isn't running, the first fix only knows about `/tmp`, and says so. Then click **Wait for the next run**:

1. **It waits, for up to 25 hours,** as long as DiamondKube is open. You can go on with other things.
2. **When the job starts, it looks inside, again and again** until the job ends. Many jobs only write their files at the end.
3. **Click "Write the fixes again".** The new fix has a place for every folder that it saw the job write to.

- **It never starts a job by itself,** because a job does real work. If an extra run does no harm, the page shows the command that starts one now.
- **A run that failed doesn't count.** It may have stopped before its work was done.
- **Such a fix still says "Check first",** because the wizard can't see a job's very last moments, and another day may bring other work. A job that finishes within a second or two can be over before anyone looks. Then it says that too.

Your cluster checks each patch in a dry run. **That shows the patch is valid, not that the app still works with it.** So try it on a test cluster first.

## The limits for running apps

These need [KubeArmor](https://kubearmor.io) or [Tetragon](https://tetragon.io), whichever you have. You only need one, and [they differ a little](#kubearmor-or-tetragon).

| Limit | What it stops | The wizard only watches, and says why, when the app |
|---|---|---|
| Nobody opens a shell | `sh`, `bash` and others, in any folder. This includes `kubectl exec` with a shell | uses a shell in its start command, health checks or hooks, or hides its start command in the image |
| Nobody installs packages | `apt`, `apk`, `dnf` and others | uses one in its definition |
| Nothing runs from temporary folders | Programs in `/tmp`, `/var/tmp` and `/dev/shm` | starts from one |
| Nothing reads the app's Kubernetes credentials | Reading the service account token | has its own service account |

It also only watches if your tool's log shows the app doing the thing already. Nobody can tell everything an app does from its settings, so for important apps:

1. Choose **Watch first**. Nothing is blocked.
2. Let the apps do their normal work for a few days, including any scheduled jobs.
3. Come back and choose **Block**. Whatever the apps were seen doing stays allowed.

Those logs only go back as far as the tool's pods have been running, so check that they haven't restarted. For KubeArmor that's its relay, and for Tetragon the pod on each node.

### KubeArmor or Tetragon?

If neither is there, DiamondKube suggests Tetragon on a cluster with Cilium, because it comes from the same makers, and KubeArmor on others. If both are there, it stays with the one that already holds your limits.

| | KubeArmor | Tetragon |
|---|---|---|
| A forbidden program | is refused | is stopped before its first instruction. The app that started it goes on |
| Reading the credentials | is refused | is refused |
| Policies | one for each app and limit | apps with the same limits share one |
| Whether a policy works | only the test in step 6 shows it | DiamondKube asks Tetragon after each change, and in [every check](watching.md) |
| When a limit changes | we didn't measure it | there's a gap of about a second, because Tetragon first removes the old one |

**Why Tetragon's policies are shared.** We measured Tetragon 1.8.0 on Linux 7.0, with one policy for each app:

| How a policy stops something | Policies that worked on one node |
|---|---|
| Through the kernel's security modules (LSM) | 18 |
| By refusing the call (`Override`) | 36 |
| By stopping the program (`Sigkill`) | no limit up to 60, where we stopped |

**The cluster accepts the policies beyond that limit, and Tetragon doesn't load them.** They look fine in `kubectl`, and protect nothing. So DiamondKube:

- lets apps share policies, and stops programs instead of refusing them;
- refuses only the reading of credentials, because the app itself does that, and stopping it would stop the app. It does so in at most 30 policies, which leaves room for yours. Beyond that it only watches, and the preview says so;
- asks Tetragon on every node whether it loaded each policy. If one failed, everything is put back, and you hear why.

To see what Tetragon really loaded:

```bash
kubectl exec -n kube-system daemonset/tetragon -c tetragon -- tetra tracingpolicy list
```

**If you installed Tetragon yourself,** step 2 of the wizard checks what it writes to its log. Its usual settings leave out attacks that come in through `kubectl exec`, because Tetragon can't tell which pod those are in. DiamondKube's policies report the container, so it can. The attacks are stopped either way, but nobody would hear about them.

**A pod that just started** was protected from its first moment in our measurements, but Tetragon doesn't promise that. Its [runtime hooks](https://tetragon.io/docs/concepts/runtime-hooks/) do. They can also stop new pods from starting while Tetragon is down, so DiamondKube leaves that choice to you.
