[DiamondKube](../../README.md#guides) › [Inside the code](../code.md) › A cluster to test on a cloud

# A cluster to test on a cloud

DiamondKube hasn't been tried on a managed cloud cluster — [EKS, GKE or AKS](../production.md#a-managed-cloud-cluster) — and that's the last environment between it and "tested everywhere it matters". The folders in [`deploy/cloud`](../../deploy/cloud) make one of those clusters in about fifteen minutes, so the test is a routine instead of a project.

This page is the tutorial: what each folder makes, why it makes exactly that, and how to run the validation pass on it from start to finish.

- [What you need](#what-you-need)
- [Pick a provider](#pick-a-provider)
- [Make the cluster](#make-the-cluster)
- [Run the test](#run-the-test)
- [What each folder makes, and why](#what-each-folder-makes-and-why)
- [Tear it down](#tear-it-down)
- [Change the size](#change-the-size)

## What you need

- **Terraform 1.10 or newer** — `terraform version`. The folders pin their providers in a lock file, so the first `init` downloads exactly the versions the tests were run with.
- **Credentials for the cloud you pick, in your environment** — never in a file:
  - EKS: the AWS CLI's credentials. `aws sts get-caller-identity` must print who you are.
  - GKE: `gcloud auth application-default login`, and a project with the Container API enabled.
  - AKS: `az login`, and a subscription you may create things in.
- **About $0.10/hour** of cloud bills while a cluster runs, and nothing while it's destroyed. Check your region's prices; the outputs warn you.

## Pick a provider

One folder per cloud. They all make the same shape — a managed control plane, three worker nodes, nothing else — so a result on one says something about the others:

| Folder | Cloud | Why this shape |
|---|---|---|
| [`deploy/cloud/eks`](../../deploy/cloud/eks) | AWS EKS | Its own VPC with public subnets only: the nodes pull images from the internet, and a test cluster needs no private plumbing. EKS 1.33, the current stable |
| [`deploy/cloud/gke`](../../deploy/cloud/gke) | Google GKE | A **regional** cluster, because DiamondKube's tests include a node dying without a word, and a regional cluster survives a zone loss the way a real one must |
| [`deploy/cloud/aks`](../../deploy/cloud/aks) | Azure AKS | A resource group with the cluster, a system-assigned identity only, and no add-ons beyond what Azure insists on |

## Make the cluster

```bash
cd deploy/cloud/eks        # or gke, or aks
terraform init             # downloads the pinned providers, once
terraform plan             # read it: what it will make, and change
terraform apply            # 10-15 minutes; it prints the outputs at the end
```

Two variables are worth setting before you apply, in `terraform.tfvars` (Git ignores it) or on the command line:

```bash
terraform apply -var='region=ca-central-1' -var='nodes=3'
```

GKE is the exception: it needs your project, which has no default on purpose.

```bash
terraform apply -var='project=your-project'
```

When it's done, `terraform output` gives you the kubeconfig command for that cloud:

```bash
aws eks update-kubeconfig --name dk-test --region <region>          # EKS
gcloud container clusters get-credentials dk-test --region <region> --project <project>  # GKE
az aks get-credentials --resource-group <rg> --name dk-test         # AKS
```

and where to find the cluster's own address range — the one thing [step 4 of the wizard](../network.md) asks you to name, because managed clouds move the Kubernetes address in upgrades.

## Run the test

The order matters, and it's the one [production.md](../production.md#a-managed-cloud-cluster) says:

1. **Install the shop** the walkthrough uses, so there are weak apps to find:

   ```bash
   kubectl apply -f https://raw.githubusercontent.com/cyberpunk042/diamondkube/main/demo/shop.yaml
   ```

2. **Run DiamondKube** (`diamondkube`, or the release build) and open the link it prints.
3. **Read step 2 first.** On a cloud account it's where permissions show up: it checks, with the API server itself, whether you may create the policies, network rules and test pods DiamondKube writes. Anything missing is named there instead of failing mid-wizard.
4. **Choose "Only report"** for everything until step 6 passes. A managed cluster's network is the provider's, and the real-connection tests are the only proof the rules are enforced the way you think.
5. **Name the Kubernetes range** in step 4, from the `terraform output` of the folder. Then turn the network on.
6. **Let step 6 run.** It starts real pods, opens real connections, and attacks on purpose. On a cloud, a refusal that doesn't come back is the provider's network, not yours — that's exactly what this test is for.
7. **Run the cluster tests if you want the whole gate:**

   ```bash
   DIAMONDKUBE_TEST_KUBECONFIG=~/.kube/config go test -tags cluster -count=1 ./internal/guard/
   ```

   They change the cluster they're given, which is why the folder exists.

## What each folder makes, and why

Every decision in the Terraform follows one rule: **make the plainest cluster the cloud allows**, so the test measures DiamondKube against the provider's real network — not against add-ons we chose.

Each folder also carries a lock file — [`eks/.terraform.lock.hcl`](../../deploy/cloud/eks/.terraform.lock.hcl), [`gke/.terraform.lock.hcl`](../../deploy/cloud/gke/.terraform.lock.hcl), [`aks/.terraform.lock.hcl`](../../deploy/cloud/aks/.terraform.lock.hcl) — the exact provider versions `terraform init` downloaded for the run that validated the folder, so a test today builds the same cluster next year. [`deploy/cloud/README.md`](../../deploy/cloud/README.md) is the quick reference: providers, costs, and the test order.

**EKS** ([`main.tf`](../../deploy/cloud/eks/main.tf)):

- A VPC of `10.88.0.0/16` with an internet gateway and three public subnets, one per availability zone. Public-only because nodes pull images from the internet; a private test would add plumbing that tests nothing.
- The cluster's endpoint is public and its private access is off: this cluster lives and dies in an hour, and a private endpoint would need a bastion to reach. `var.api_cidrs` fences it when you want one: `endpoint_public_access_cidrs` takes your own addresses, and the default `[]` leaves it open for a throwaway cluster.
- The node group uses the three managed policies EKS insists on (worker node, CNI, registry read-only) and nothing else. No IRSA, no extra roles — [cloud credential paths](../limits.md) are part of what the test watches.
- `scaling_config` fixes min = max = the node count: a test cluster that scales by itself measures the scaler.

**GKE** ([`main.tf`](../../deploy/cloud/gke/main.tf)):

- Regional, three zones, one node per zone by default — the smallest regional cluster GKE makes, and still the shape that survives a zone loss.
- `remove_default_node_pool` plus an explicit node pool: the default pool is invisible in the config, and a test you can't read is a test you can't trust.
- `deletion_protection = false` on purpose: GKE's protection exists so production clusters don't die by accident. A folder whose whole purpose is dying by accident turns it off — and the README says so.
- Default service account, default scopes, default VPC. GKE's own network mode (Dataplane V1 or eBPS) is what the test must cope with; changing it would hide the difference.

**AKS** ([`main.tf`](../../deploy/cloud/aks/main.tf)):

- A resource group named after the prefix, so `destroy` removes the group and everything in it in one command.
- System-assigned identity only, no add-ons, no Azure Policy or Defender — the same plainness rule.
- The Log Analytics workspace is the one thing Azure's `oms_agent` block insists on; it's the provider's own monitoring, kept at the smallest retention Azure allows (30 days).

**All three:** every resource is tagged or named `dk-test`, so nothing else can adopt it and `destroy` can't miss it. No variables hold secrets — the providers read credentials from your environment, and a `tfvars` file that tried to hold one would be a leak waiting to happen.

## Tear it down

```bash
terraform destroy
```

It removes everything the folder made: clusters, node pools, VPCs, resource groups. The providers keep nothing but billing records. Run it the moment the test is done — the cost warning in the outputs is not decoration.

If a destroy ever fails, the usual cause is a resource with a deletion protection or a finalizer the cloud added; the error names it, and `terraform state list` shows what's left. Delete that one thing by hand, then destroy again.

## Change the size

The variables are the only knobs, and they're validated:

| Variable | Folders | Default | Range |
|---|---|---|---|
| `region` | all | a US region | any the provider serves |
| `nodes` | EKS, AKS | 3 | 2–6 |
| `node_size` | all | a small general-purpose machine | whatever your budget is |
| `project` | GKE | none — you must set it | your project |
| `prefix` | AKS | `dk-test` | anything; it names the group and cluster |

More nodes test nothing new — the tests already cover a node dying, a node being drained, and Kyverno restarting. If you believe a cloud needs more, change the count and say why in the pull request; the validation says so in the code.