# Changelog

What changed for people who use DiamondKube, the newest version first. The numbers follow [Semantic Versioning](https://semver.org). Before version 1, a change in the second number can mean that you have to do something. Then it says so here.

## Next

- **Added: a setup can say what to call what it makes.** Answer `name` in the wizard (or `Choices.Name` in a saved file) and every policy, network rule and guard it writes carries that brand, for example `acme-no-privilege-gain`. The mark of ours never changes, so a renamed setup still owns what it made, and with no name the plan is exactly what it always was.
- Fixed: the demo cluster could be made to crash. A pod without a `spec`, a deployment without a `spec.template`, or `cat` with no arguments reached a panic instead of the refusal a real API server gives. All three are refused now, with the reason.
- Fixed: looking at several clusters could leak a goroutine for each one that didn't answer, for as long as the program ran. Now at most eight sign-in helpers may be stuck at once; the rest are skipped with a word.
- Fixed: undoing a big change could time out after a minute and leave the cluster half-reverted. Undo now gets at least double the time the change took, up to the twenty minutes that applying gets.
- Fixed: a malformed line in a streaming answer no longer ends the whole stream. The page skips it, says how many it skipped, and carries on.
- **Fixed: a fix for a job could forget a folder that the job writes to.** If the job ended at the very moment we looked inside, DiamondKube took the missing answer for "the image has files there". So the fix left out `/tmp`, or said that a folder couldn't be fixed. Now a look that was cut short doesn't count. If you saved fixes for jobs with an earlier version, write them again, or check that they mention `/tmp`.
- **Fixed: an app could stay "Not scanned yet" for good.** Trivy Operator tries each app once. If that scan fails, it doesn't try again, and doesn't always say so. DiamondKube told you to wait or to read the log, which didn't help. Now it notices that no scan is running, and shows the command that starts the missing ones again. The check says it too, for a new image that waits for its scan.

## v0.4.0

31 December 2026. See how an attack would go on, and stop it even when Kyverno is off.

**If you already use DiamondKube,** do this after you update it:

1. Open your setup, look at the new questions in step 3, and turn your rules on again.
2. Update the watcher in step 7, if you use it.
3. Apply `docs/check-access.yaml` again, if you use the nightly check.

What's new:

- **[Old Kyverno policies, brought back to life](docs/old-policies.md).** Kyverno 1.20 keeps policies of its first kind, but doesn't run them any more. Step 2 finds yours, writes the new policy for each rule, tries it on your apps, and puts it in when you say so. A new one refuses exactly what the old one refused, or you get the reason why there's none. We compared 334 published rules in both versions of Kyverno, without a difference.
- **[A second lock](docs/production.md#the-second-lock).** Whoever switched Kyverno off could start anything. Now Kubernetes itself can follow the rules for apps too, with nothing running for that. It's a new question in step 3, and new setups start with it. A setup from before keeps its answers, so choose **Kubernetes refuses too** there. This needs Kubernetes 1.30 or later. The accounts for the nightly check and the watcher need their permissions again, as below.
- **The rules for apps now also cover `kubectl debug`.** Before, only the rules for images looked at a container that someone adds to a running pod. The others let in a privileged one, from anyone who may debug that app. Turn your rules on again to get this. If you debug apps where rules are strict, use `kubectl debug --profile=restricted` with an image that has a version, or a namespace that only reports.
- **[Root, but only in its own pod](docs/apps.md#fixing-the-weak-apps).** Some apps can't do without root. If your nodes can do it, their fix now gives the pod users of its own (`hostUsers: false`): inside it's still root, and on the node it's an ordinary user without rights. The rule "Apps don't run as root" accepts that.
- **[What could your AI do?](docs/ai.md)** *Ask* has a new page for agents and other apps with AI in them. An agent does what a text tells it to, also a stranger's. The page shows where three things come together: something private, a stranger's text, and a way out. It also finds model servers that anybody can use, and they're part of your infrastructure now. If Agent Sandbox runs in your cluster, step 3 has a new rule: code that agents wrote only runs in a real sandbox, such as gVisor.
- **[What may they do in your cloud?](docs/cloud.md)** Some apps have rights in your AWS, Google Cloud or Azure account. *Ask* now shows each of them: who the app is there, keys that never end, and which apps can take the credentials of a node. Give it the files that your cloud's own tool writes, and it says what each one may do there, and what of that would help an attacker. DiamondKube never signs in to your cloud. An app of your own with such a key now also keeps "Permissions and secrets" from reaching zero trust.
- **[How would an attack go on?](docs/ask.md#how-an-attack-would-go-on)** *Ask* now draws the easiest ways from outside to a node, the whole cluster, your cloud or your data. It shows which connections nothing needs, and which single step would cut off the most ways.
- **"What could an attacker reach?" now counts every rule.** Before, rules of Calico, Cilium, Istio and Linkerd were left out, and it said so. Now it follows them too, and the tests compare it with real connections on each.
- **[Scan first, start later](docs/vulnerabilities.md#scan-first-start-later).** Usually a scanner looks at an image once it already runs. Now a new image can wait until Trivy Operator has looked at it, and an image that attackers know how to break into never starts. That's a new question in step 3, and it's off until you choose it. It needs the watcher. The accounts for the nightly check and the watcher need one more right for it: apply `docs/check-access.yaml` again, and start the watcher again.
- **[Where does this image come from?](docs/signatures.md)** Your images can now have to prove how they were built (SLSA provenance) and what's inside (SBOM), and the preview shows what they say. With GitHub, they can have to come from one branch, or from version tags: before, anyone who may push could sign an image from a branch of their own. Keys in AWS, Google Cloud, Azure or Vault work, longer keys too, and so do Notary's signatures.
- **The watcher's image proves the same about itself.** It carries its proof of build and its list of contents from this version on.
- **[Hear what was refused](docs/watching.md#refused-connections).** A closed cluster refuses in silence. Now the watcher tells you when an app was refused a connection, when one app tries many places, when an app can't start new pods any more, and when someone tried to start a pod that could take over its node. Each only once, and the rest in the daily summary. Update the watcher in step 7 to get this: it needs to read the cluster's events and Kubernetes' own numbers now. For the nightly check, apply `docs/check-access.yaml` again.
- **[Better or worse over time](docs/watching.md#better-or-worse-over-time).** The home screen now shows how each side of the diamond changed, when, and why. The watcher notes it while you're away, and tells you when a side loses a level. It's also in the auditor's report, in Grafana, and in a file for Git. The watcher may now read roles, to judge permissions.
- **[Fixes and your setup as a pull request](docs/git.md#as-a-pull-request).** A fix goes into the file that defines the app: only the lines that must change, with your comments and your style kept. You see every line first. It uses `git` on your computer, so DiamondKube needs no token, and works with any Git server.
- **[Install it with Homebrew, or as a plugin of kubectl](docs/install.md#with-homebrew).** Each release now updates both by itself.
- **Step 4 is much shorter.** Your apps, connections and infrastructure each have a tab, and "Everything" shows it all on one page. What you should know before you turn the rules on is now right next to that button.
- **[Your own name servers](docs/network.md#your-own-name-servers) keep working.** "Deny by default" only knew the cluster's own DNS service. An app that names a server itself was cut off, and so was every app where the nodes send lookups elsewhere, as with Google's Cloud DNS. Now both stay open, and the preview names the apps whose server only you can know.
- While your rules are turned on, the list says where each one counts. Before, the same name came back several times.
- **Fixed: KubeArmor could be off while everything looked fine.** When it can't load everything from Kubernetes in its first minute, it switches itself off, and Kubernetes still calls it ready. DiamondKube believed that. Now the home screen, the check and the watcher say so, with the command that starts it again.
- Fixed: Trivy Operator often never scanned apps with several containers, because their scans locked each other out. The install command in step 2 now avoids that. If you have Trivy Operator already, add `--set trivy.configFile.cache.backend=memory` to your next `helm upgrade`.
- The CI now scans the whole history for secrets with gitleaks. Two test fixtures are allowed by their exact path; a real secret fails the job.
- The demo shop in the README no longer pins an old tag.
- Fixed: with "Deny by default", apps that use EKS Pod Identity could no longer get their AWS credentials. Now that one address on the node stays open for them.
- **Tested with Kubernetes 1.38.** It has a new, optional way to add containers to a running pod (`pods/dynamic`). The rules cover it.
- Fixed: "What an attacker could reach" didn't notice who may add a container to other apps, because it looked for the wrong permission.
- What your cluster warns about is shown once in the terminal, and not at every request.
- The accounts for the nightly check and the watcher may now also read Kyverno's old kinds of policy. Apply `docs/check-access.yaml` again if you use it.

## v0.3.0

30 December 2026. Move a setup to another cluster, and safer inside.

- **[Use a setup on another cluster](docs/clusters.md#use-the-same-setup-on-another-cluster).** Open its `diamondkube.yaml` in step 1. DiamondKube shows what fits here, what isn't here, and what you should decide. A namespace may have another name.
- **[`diamondkube compare`](docs/clusters.md#see-where-two-setups-differ)** shows where two saved setups differ, also in a pipeline.
- **[Better fixes for jobs](docs/apps.md#jobs-that-arent-running).** A job that has finished can't be looked into. Now the wizard can wait for its next run, and see which files it writes while it lasts. A job's last run also tells which copy of its image to use.
- Fixed: the wizard never found the pods of a CronJob whose pods have no labels, even while they ran.
- Fixed: opening a second saved setup could keep answers of the first one, if the second didn't mention them.
- **The Nirmata agent is recognised.** Step 2 says when a Nirmata Service Agent runs here and opens pull requests with fixes. DiamondKube doesn't drive one: it needs an account at Nirmata, or your own language model and Git credentials.
- **A saved setup that exists but won't parse is an error, not "not saved".** `diamondkube report`, `diamondkube clusters` and the fleet view say so instead of quietly reporting the cluster as unsaved.
- **The EKS test cluster can be fenced.** `deploy/cloud/eks` takes an `api_cidrs` variable; empty stays open (a throwaway cluster), set it to your own address to keep the API off the internet.
- **Signature checks for key-signed images now ask for a public-log entry only when you ask.** Set `DIAMONDKUBE_REQUIRE_TLOG=1` to require one; the default (no log entry) is unchanged from v0.2.0, and `docs/limits.md` says so.
- **The wizard uses the watcher image by its exact digest, and says so plainly.** The program does not check the image's signature itself; `docs/watching.md` keeps the `cosign verify` command for anyone who wants the check. `DIAMONDKUBE_IMAGE` overrides the pin entirely, for your own builds only.
- **The saved setup file is private to your account** (`0600` instead of `0644`).
- **A Claude address that isn't Anthropic's no longer inherits your environment's key.** Before, with no key typed, `ANTHROPIC_API_KEY` went to whatever address you had filled in. If you did that, make a new key.
- **KubeArmor is installed at a pinned version** (1.7.8), like Tetragon and Kyverno.
- **`DIAMONDKUBE_RESEND_URL` points email at your own Resend-compatible service.** The default is `https://api.resend.com/emails`; the key is sent as a bearer token to the address you name, so it must be one you trust, and plain `http://` is only accepted on your own network.
- **Demo downloads are checked before they reach the cluster.** Every manifest the `demo/*.sh` scripts fetch goes through a SHA-256 checksum first, and the release build refuses a dirty tree.
- **Ctrl+C lets a change that's running finish.** Before, stopping DiamondKube while it turned your rules on could leave half of them. Press it twice to stop at once.
- **The watcher keeps its settings if new ones can't be saved.** Before, it lost the old ones first.
- Fixed: the demo's list pages clamped a negative or unreadable `continue` page instead of panicking; a watcher Deployment with no container is reported, not a panic; `diamondkube export` no longer prints file states before checking for an error.

## v0.2.0

30 December 2026. Take everything with you from the browser.

- **Fixed: the watcher didn't start after `go install …@v0.1.0`,** if images may only come from known places. DiamondKube's own rule refused it. Turn your rules on again with this version, and then start the watcher.
- **Download everything as a `.zip`** in the last step, without saving first. The fixes in step 4 can be downloaded too.
- **Open a saved setup in the browser,** to start from its answers.
- **Every command has a button to copy it,** and the preview has buttons that jump to its parts.
- In the demo, picking an audit log works now. Before, the file never reached the program.

## v0.1.0

30 December 2026. The first release.

**What it does**

- **[Your diamond](docs/diamond.md):** eight sides of your cluster's protection, from Baseline to Zero trust, and what to do first.
- **[The wizard](docs/how-it-works.md):** turns a few answers into policies for Kyverno, KubeArmor or Tetragon, and your network. It shows what would break, writes fixes, applies, watches your apps, puts everything back if one breaks, and then attacks it to prove that it works.
- **[The network](docs/network.md):** deny by default with ordinary network policies, Calico or Cilium. [Who may call whom](docs/identity.md) with Istio or Linkerd. [Databases and queues](docs/infrastructure.md) are recognised.
- **[Ask](docs/ask.md):** what an attacker could reach, why an app was refused, and what apps may do.
- **[The check and the watcher](docs/watching.md):** tell you when protection is gone.
- **[Export](docs/git.md)** to Git, [reports for auditors](docs/reports.md), and [several clusters](docs/clusters.md).
- **[A demo in your browser](docs/demo.md),** without a cluster.

**Before you use it**

- It's young. Every change is tested on real clusters with the real tools, but it hasn't been tried on a managed cloud cluster. [What we tried](docs/production.md).
- It needs Kyverno 1.20. All other tools are optional.
- [What it can't do](docs/limits.md) is part of the documentation. Read it before you trust it with anything that matters.
- After `go install`, the watcher is refused if images may only come from known places. Fixed in v0.2.0.
