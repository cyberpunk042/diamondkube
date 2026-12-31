[DiamondKube](../README.md#guides) › The tools it knows

# The tools it knows

DiamondKube doesn't protect anything by itself. It works with the tools that are there. This page says how well it knows each one, and what's missing. Looked up in December 2026.

| Word | What it means |
|---|---|
| **Works with it** | DiamondKube sets it up or writes its rules, and CI tries that with the real tool |
| **Makes room for it** | DiamondKube recognises it, and gives it the exceptions or connections that it needs. It doesn't use it |
| **Sees it** | The diamond mentions it, and doesn't judge it |
| **Missing** | DiamondKube doesn't know it, or can't use it yet |

## By job

| Job | Works with it | Makes room for it, or sees it | Missing |
|---|---|---|---|
| Refuse unsafe apps | Kyverno, Kubernetes' Pod Security Standards | Gatekeeper, Kubewarden and Kubernetes' own ValidatingAdmissionPolicies (sees them) | OpenShift's security context constraints |
| Limit running apps | [KubeArmor, Tetragon](apps.md#kubearmor-or-tetragon) | Falco, Tracee, NeuVector (sees them) | Security Profiles Operator |
| Network rules | Kubernetes' own, [Calico](network.md#with-calico), [Cilium](network.md#with-cilium) | Antrea and Flannel. We didn't try Kubernetes' own rules with Antrea. Flannel alone follows none | Rules for the whole cluster with Antrea, or with Kubernetes' coming ClusterNetworkPolicy |
| Who is calling | [Istio](identity.md), ambient and sidecars, and [Linkerd](identity.md#with-linkerd) | Linkerd's own namespace, which can't be closed yet | Rules by path or method |
| Let visitors in | Traefik, Envoy Gateway, Contour, Kong, Istio, and every gateway that labels its pods with its name | HAProxy, NGINX, ingress-nginx: same rules, only tested with their makers' files | Traefik's and Contour's own kinds of routes |
| Hear the network | [Cilium with Hubble Relay, Calico with Whisker](learning.md) | | Hubble Relay that asks for a certificate |
| Find vulnerabilities | [Trivy Operator, Kubescape](vulnerabilities.md) | | Scanners outside the cluster, such as your registry's |
| Sign images, and prove how they were built | [cosign with a key, also from a cloud or Vault, GitHub Actions, and Notary](signatures.md) | | Time stamps of Notary, and the Sigstore of private GitHub repositories |
| Keep data | [CloudNativePG, RabbitMQ's operator, Strimzi](infrastructure.md#operators), and ordinary databases, caches and queues | Databases [outside the cluster](infrastructure.md), by their address | Closing what other operators run |
| Tell people | [Slack, Resend, Prometheus with Alertmanager, Grafana](watching.md) | | |
| Keep it in Git | [Argo CD](git.md#with-argo-cd), and any tool that applies a folder | Flux: apps that it manages are recognised. The [Nirmata agent](#the-nirmata-agent): recognised in step 2, never driven | Objects for Flux in the export |

**ingress-nginx is retired.** Kubernetes [stopped maintaining it in March 2026](https://www.kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/), so new holes stay open. Your diamond says so if you still run it.

## Tools that need more than an app

These get [exceptions](apps.md#tools-that-need-more) as small as possible, tied to their image and account: Longhorn, Rook, OpenEBS, Calico, Cilium, Antrea, Flannel, MetalLB, Istio, Linkerd, Tetragon, Falco, Tracee, NeuVector, node exporter, Datadog, Velero, NVIDIA's operator, Kured and log collectors.

These get [the connections](network.md#tools-such-as-cert-manager-and-vault) that their settings show: cert-manager, HashiCorp Vault, OpenBao, Vault Secrets Operator, External Secrets, Sealed Secrets, Argo CD, Flux, ExternalDNS, Velero, and everything that lets visitors in.

CI checks these exceptions against the files that the makers publish. If a new version needs more, that test fails.

## The Nirmata agent

The [Nirmata agent](https://docs.nirmata.io/docs/ai/service-agents) watches Kyverno's reports, asks a language model for a fix, and opens a pull request with it. DiamondKube recognises one in step 2, and says whether it runs. It never drives one: the agent needs an account at Nirmata (or your own language model and Git credentials), and DiamondKube can't decide what it should fix. Its namespace is left alone.

## How we chose

We looked for tools that many clusters run for each of these jobs, in the CNCF's surveys and each project's own pages. We found no numbers that compare all of them fairly, so this isn't a ranking. Is yours missing? [Open an issue](https://github.com/cyberpunk042/diamondkube/issues).
