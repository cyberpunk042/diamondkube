[DiamondKube](../README.md#guides) › Signed images

# Signed images

Anyone who can replace an image can run their own program in your cluster. These rules refuse images that aren't yours, or that can't say where they come from. They need nothing beyond Kyverno. It must be able to reach your registry.

| Choice | What it does |
|---|---|
| Check signatures | Images from the places you tick must be signed by you. A place is a registry and a folder, such as `ghcr.io/acme/` |
| Only known places | Also refuses images from any place none of your apps use today |

**Signatures alone are easy to get around:** an attacker can use an image from somewhere else. "Only known places" closes that gap.

## Who signs them

![The questions about who signs: a cosign key, GitHub Actions or Notary, the branch, and what else the images must prove](images/signers.png)

| Signer | What you give | What to know |
|---|---|---|
| A [cosign](https://docs.sigstore.dev/cosign/signing/overview/) key | The public key. The page refuses a private one | The key can also live in AWS KMS, Google Cloud KMS, Azure Key Vault or HashiCorp Vault, see below |
| GitHub Actions | The account or repository that builds the images, and [from which branch](#only-from-your-main-branch) | For images signed without a key |
| [Notary](https://notaryproject.dev) (`notation sign`) | The certificate of the signer, or of the authority that issued it | [Certificates end](#when-a-certificate-ends) |

**A key in a cloud never has to leave it.** Kyverno only needs the public half. This prints it, for a key in Vault:

```bash
cosign public-key --key hashivault://images
```

Paste that into the page. Kyverno could also ask the cloud for the key each time. We don't do that: it would need an account in your cloud, and no app could start while the cloud's key service is away. The price is that you paste the new key when you replace the old one.

### Only from your main branch

Anyone who may push to a repository can start a workflow on a branch of their own, and GitHub signs what it builds. So a signature by "your account" says little about who reviewed the code. Choose **One branch**, such as `main`, or **Only version tags**, and images from anywhere else are refused, also those of pull requests.

That's as strong as the protection of that branch or tag on GitHub, so protect it there too. We compare two things that GitHub's servers write into each signature, and that a workflow can't choose: which workflow ran, with its branch, and the branch of the repository that started it. For tags, only the first can be compared. If your repositories share one workflow, the tag is then that of the shared workflow.

### When a certificate ends

With Notary, a certificate that has ended no longer counts, not even for older images. Those can't start again until you sign them with a new one. The preview shows the day for each image, in yellow during the last 30 days. Signatures with a time stamp would last longer. We don't support those yet.

If you give the certificate of an authority, everybody with a certificate from there can sign. Your own signer's certificate is stricter.

## What else they must prove

A signature says who. Two more questions are worth asking, and the same signer has to answer them:

| Proof | It says | Formats |
|---|---|---|
| How it was built | The repository, the commit and the workflow | [SLSA provenance](https://slsa.dev/spec/v1.1/provenance) 1 and 0.2 |
| What's inside | All its parts, also called an SBOM. After the next Log4Shell, you only have to search | SPDX and CycloneDX |

On GitHub, [`actions/attest`](https://github.com/actions/attest) adds both, once with nothing and once with `sbom-path`:

```yaml
permissions: {id-token: write, attestations: write, packages: write, contents: read}
steps:
- uses: actions/attest@v4
  with: {subject-name: ghcr.io/acme/shop, subject-digest: "${{ steps.build.outputs.digest }}", push-to-registry: true}
- uses: actions/attest@v4
  with: {subject-name: ghcr.io/acme/shop, subject-digest: "${{ steps.build.outputs.digest }}", sbom-path: sbom.json, push-to-registry: true}
```

With a key, `cosign attest` does it. Each app in the preview that falls short shows the command.

**The preview shows what your images say:** "Built from acme/shop, branch main at commit 0123456, by release.yml". It only believes statements by the signer you chose.

Why ask for each proof by its name, if there's a signature already? Kyverno counts any statement by the right signer as a signature, in the newer format. So an image with only a list of its parts passes as "signed". The other way round, a signature is never taken for a proof.

DiamondKube's own [watcher image](watching.md#its-image) carries both, and our pipeline checks it with the same rule before it counts as published.

## What to know before you turn it on

- **The preview really checks every signature**, with the library Kyverno uses. It also only uses the registry passwords Kyverno has: the `kubernetes.io/dockerconfigjson` secrets in Kyverno's own namespace. Put yours there if your registry is private.
- **The cluster runs exactly what was checked.** Kyverno adds the image's digest to pods and to things like Deployments. So if someone replaces the image behind a version tag, nothing changes until you deploy again, and then the new image needs a signature too. For apps that were already there, each new pod is checked and tied, but the app's own definition is tied only once you change its containers. If the image behind their tag is replaced before then, their new pods are refused.
- **Your registry becomes part of starting an app.** While Kyverno can't reach it, apps with images that must be signed can't start or restart.
- **It covers `kubectl debug` too**, which adds a container to a running pod.
- **The test in step 6 uses a real unsigned image:** the stored signature itself, which sits in your registry and isn't signed. A signed image must be accepted first.
- **Two images are always allowed**, because the wizard's tests need them: `registry.k8s.io/pause`, which does nothing, and one exact copy of `busybox:1.38.0`.
