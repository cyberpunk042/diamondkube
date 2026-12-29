[DiamondKube](../README.md#guides) › Signed images

# Signed images

Anyone who can replace an image can run their own program in your cluster. These rules refuse images that aren't yours. They need nothing beyond Kyverno. It must be able to reach your registry.

| Choice | What it does |
|---|---|
| Check signatures | Images from the places you tick must be signed by you. A place is a registry and a folder, such as `ghcr.io/acme/` |
| Only known places | Also refuses images from any place none of your apps use today |

**Signatures alone are easy to get around:** an attacker can use an image from somewhere else. "Only known places" closes that gap.

You say who signs, in one of two ways:

- **A [cosign](https://docs.sigstore.dev/cosign/signing/overview/) key.** You paste the public one. The page refuses a private key.
- **GitHub Actions.** You name the account or repository that builds the images. This is for images signed without a key.

What to know before you turn it on:

- **The preview really checks every signature**, with the library Kyverno uses. It also only uses the registry passwords Kyverno has: the `kubernetes.io/dockerconfigjson` secrets in Kyverno's own namespace. Put yours there if your registry is private.
- **The cluster runs exactly what was checked.** Kyverno adds the image's digest to pods and to things like Deployments. So if someone replaces the image behind a version tag, nothing changes until you deploy again, and then the new image needs a signature too. For apps that were already there, each new pod is checked and tied, but the app's own definition is tied only once you change its containers. If the image behind their tag is replaced before then, their new pods are refused.
- **Your registry becomes part of starting an app.** While Kyverno can't reach it, apps with images that must be signed can't start or restart.
- **It covers `kubectl debug` too**, which adds a container to a running pod.
- **The test in step 6 uses a real unsigned image:** the stored signature itself, which sits in your registry and isn't signed. A signed image must be accepted first.
- **Two images are always allowed**, because the wizard's tests need them: `registry.k8s.io/pause`, which does nothing, and one exact copy of `busybox:1.38.0`.
