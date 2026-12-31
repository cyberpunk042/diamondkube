[DiamondKube](../README.md#guides) › Into your cloud

# Into your cloud

Many apps need something of your cloud account: files in a bucket, a secret, a queue. For that they get rights there. Those rights are outside your cluster, so no network rule and no Kyverno policy limits them. Whoever breaks into the app has them too.

Open **Ask**, and pick **What may they do in your cloud?**

![An app with a role in AWS, and what that role would let an attacker do. On the right, the command that writes the file](images/cloud.png)

## What your cluster knows

This part needs nothing but the cluster:

| Way in | How it's recognised |
|---|---|
| **AWS: a role for the app's account** (IRSA) | A note on the account |
| **AWS: EKS Pod Identity** | What Amazon adds to a pod when it starts. The cluster doesn't know the role |
| **Google Cloud: a service account** | A note on the account |
| **Azure: Microsoft Entra Workload ID** | A note on the account, and a label on the pod |
| **A key** | A setting such as `AWS_SECRET_ACCESS_KEY`, or a mounted file with a key. DiamondKube sees the name, and never the key |
| **The node itself** | The app can connect to `169.254.169.254`, where each machine in a cloud gets its own credentials |

**A key is the worst of these.** The others give an app credentials that end after some hours. A key works from anywhere, until somebody takes it away. As long as one of your own apps holds one, "Permissions and secrets" doesn't reach zero trust.

**The node's credentials** are the ones that people forget. The wizard closes them: choose any answer other than "Off" for connections.

## What only your cloud knows

What an identity may do there is only in your cloud. DiamondKube never signs in to it, and never asks for its credentials. The page shows the commands for your cluster, you run them, and then you pick the files:

```sh
# AWS
aws iam get-account-authorization-details --filter Role LocalManagedPolicy AWSManagedPolicy --output json > aws-roles.json
# Google Cloud
gcloud projects get-iam-policy YOUR-PROJECT --format=json > google-roles.json
# Azure
az role assignment list --all --include-inherited --output json > azure-roles.json
az identity list --output json > azure-identities.json
```

They only read. For EKS Pod Identity there's one more, which the page shows if you need it. The files hold no keys, but they do say who may do what in your account, so delete them afterwards. DiamondKube reads them on your computer and keeps nothing.

Then you see for each app:

- **What helps an attacker**, such as "Read every secret", "Give itself more rights" or "Start things with any role". It only says so if the right covers *everything* of that kind. One bucket for one app is how it should be.
- **Who else can use the same identity.** On AWS, a role's trust says which accounts may take it. If that part is missing or has a star in it, any account in your cluster may do. On Google Cloud, a right can be given to a whole namespace or cluster.
- **Roles that any account in the cluster could take**, also if no app uses them today.
- **All it may do**, in short.

On Google Cloud, a right can be given to an app without any trace in the cluster. Only the file shows those.

## What to do about it

1. Take keys away first. Give the app's account an identity instead: [on AWS](https://docs.aws.amazon.com/eks/latest/userguide/service-accounts.html), [on Google Cloud](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/workload-identity), [on Azure](https://learn.microsoft.com/azure/aks/workload-identity-overview).
2. Give each app an identity of its own, for only the bucket, secret or queue that it needs.
3. Close the way to the node's credentials with the wizard.

**With "Deny by default"**, an app that uses AWS by EKS Pod Identity keeps the way to Amazon's agent on its node. The services themselves are outside the cluster, so open those that the app uses, such as `s3.eu-west-1.amazonaws.com`. With a role by IRSA, also open `sts.eu-west-1.amazonaws.com`, with your own region.

## What it can't see

- Rules above the account, such as service control policies of AWS, and rights that Google Cloud gives a folder or organization. The first can take rights away, and the second can add some.
- Rules on a thing itself, such as a bucket's own policy.
- What a role of your own allows on Google Cloud and Azure. It names the role.
- Keys in a Secret that an app takes in as a whole, with `envFrom`.

More is in [the limits](limits.md#ask-and-permissions).
