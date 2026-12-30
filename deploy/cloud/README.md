# A cluster to test DiamondKube on

These folders make a small, throwaway Kubernetes cluster on each cloud DiamondKube
hasn't been tried on: EKS, GKE and AKS. They exist so the validation pass in
[docs/production.md](../../docs/production.md#a-managed-cloud-cluster) is one command, not an
afternoon of clicking.

**They make a cluster you can destroy.** Everything is small (three nodes each, the
smallest sensible size), named `dk-test`, and tagged so nothing else touches it. `terraform destroy`
removes all of it. Costs while a cluster runs are roughly $0.10/hour on EKS, $0.10/hour
on GKE (e2-standard-4 nodes plus the cluster fee), and about the same on AKS — check
your own region's prices. They cost nothing while destroyed.

## Before you start

You need credentials for the cloud you pick, and Terraform 1.17 or newer:

```bash
terraform version
```

- **EKS:** the AWS CLI's credentials (`aws sts get-caller-identity` works)
- **GKE:** `gcloud auth application-default login`, and a project with the container
  API enabled
- **AKS:** `az login`, and a subscription you can create resources in

## Make, test, destroy

Pick one folder:

```bash
cd deploy/cloud/eks    # or gke, or aks
terraform init
terraform plan         # read it. It says what it will make and change.
terraform apply        # makes the cluster; takes 10-15 minutes
```

When it's done, the folder's `terraform output` has the commands:

```bash
aws eks update-kubeconfig --name dk-test --region <region>   # EKS
gcloud container clusters get-credentials dk-test --region <region>  # GKE
az aks get-credentials --resource-group dk-test --name dk-test       # AKS
```

Then run DiamondKube against it, as [production.md](../../docs/production.md#a-managed-cloud-cluster)
says: begin with **Only report**, read step 2, name the Kubernetes range, and let step 6's
tests run on the real network. The shop from the walkthrough helps:

```bash
kubectl apply -f https://raw.githubusercontent.com/cyberpunk042/diamondkube/main/demo/shop.yaml
diamondkube
```

When you're done, and not before:

```bash
terraform destroy
```

## What each one sets up

All three make the same shape: a managed control plane, three worker nodes in one
region, and nothing else — no add-ons beyond what the provider insists on, so the
cluster is as close to a plain one as the cloud allows. Kyverno is installed by the
wizard's own command, not by Terraform, because that's the path DiamondKube tests.

| Folder | Cloud | Notes |
|---|---|---|
| `eks/` | AWS EKS | VPC with public subnets only; nodes get the AWS-managed AMI. The control-plane range it prints is the one to name in DiamondKube's step 4 |
| `gke/` | Google GKE | Regional cluster, default VPC peering; `terraform output` prints the master and pod ranges to name in step 4 |
| `aks/` | Azure AKS | Resource group with the cluster; system-assigned identity only |

## Rules these folders follow

- **Nothing persistent.** No volumes, no static addresses, no data. Destroying removes
  everything; the providers keep nothing but billing records.
- **No secrets in the files.** Credentials come from your own environment, never from
  these folders or `terraform.tfvars`. If a variable asks for one, it's a name or a
  number, not a key.
- **Small on purpose.** If a test needs more nodes, change the count in `variables.tf`
  and say why in the pull request.