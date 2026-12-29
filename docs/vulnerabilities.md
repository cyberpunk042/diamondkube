[DiamondKube](../README.md#guides) › Known vulnerabilities

# Known vulnerabilities

DiamondKube scans nothing itself. If [Trivy Operator](https://github.com/aquasecurity/trivy-operator) or [Kubescape](https://kubescape.io) already runs in your cluster, it reads their reports. If neither does, step 2 shows the command that installs Trivy Operator.

![An app with two vulnerabilities that attackers use](images/vulnerabilities.png)

A scanner easily finds hundreds of vulnerabilities, and most of them can wait for your next update. So DiamondKube puts the apps in this order:

1. **Attackers are known to use it.** That's what the US government's public [list of exploited vulnerabilities](https://github.com/cisagov/kev-data) says.
2. **There's a version without it.**
3. **People outside the cluster can reach the app.**
4. How many critical or high ones have a fix.

For each app in the first group, you see what would hold back someone who got in, and a **newer image** to try. That's the smallest step to an image that was built after the vulnerability was added to the list. Only a scan can tell that it's really gone, and your scanner does that once the new image runs. Step 4 can write the same change as a patch.

## Refusing those images

| Choice in step 3 | What it does |
|---|---|
| Only tell me | Blocks nothing |
| Refuse after two weeks | Gives you 14 days for each image, counted from when it was found. The preview shows the day |
| Refuse at once | New copies can't start as soon as it's known |

The rule covers new pods, also when an app restarts or moves to another node. Pods that already run keep running. Step 6 tests it with an image name that's always on the list, so it also proves that Kyverno can read the list.

- **The list lives in your cluster**, in the config map `diamondkube-exploited` in the namespace `diamondkube`. It has names and digests of images, and when each one starts to be refused.
- **[The watcher](watching.md#hear-about-it) keeps it up to date.** Without the watcher it stays as it was when you applied, and the check warns after three days.
- **An old image stays on the list** when nobody uses it any more, for 180 days after it was last scanned. Otherwise someone could bring it back.
- **You can fix first and turn it on afterwards.** Scanners forget an image as soon as nobody uses it. While DiamondKube is open, it remembers what it saw, so the old image still gets on the list.
- **If the list is missing, nothing is refused.** That way a mistake can't stop your whole cluster. The check and the watcher report it as broken.

## The scanner itself

In March 2026, attackers replaced published versions of Trivy ([CVE-2026-33634](https://nvd.nist.gov/vuln/detail/CVE-2026-33634)). So the command that DiamondKube shows names both images by their exact digest. CI checks that Trivy's makers signed its image. **Trivy Operator's own image has no signature,** so there the digest only guarantees that you get the copy we tested. The command also runs three scans at a time instead of ten, so that a small cluster can keep up, turns off what DiamondKube doesn't read, and leaves the scanner without the right to read every secret in your cluster.

It runs the scans as a normal user. Trivy Operator's own default is root, and then the rule "Apps don't run as root" would stop all scanning without a word. If yours was installed another way, the preview shows its scans as an app called `scan-vulnerabilityreport`, and tells you which setting to change.

## Without internet

The list of exploited vulnerabilities comes with the program. DiamondKube also fetches a newer one from GitHub, at most twice a day. Set `DIAMONDKUBE_KEV_URL` to another address, or to `off`. If the list is older than 30 days, it says so.
