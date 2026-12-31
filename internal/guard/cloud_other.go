package guard

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// googleGrant gives a role to members, in the policy of a project.
type googleGrant struct {
	Role      string   `json:"role"`
	Members   []string `json:"members"`
	Condition *struct {
		Title string `json:"title"`
	} `json:"condition"`
}

// googleDangers are roles that help an attacker, for a whole project.
var googleDangers = map[string]string{
	"roles/owner": "Do anything in the project", "roles/editor": "Change almost anything in the project", "roles/viewer": "Read almost anything in the project",
	"roles/iam.securityAdmin": "Give itself, or anyone, more rights", "roles/resourcemanager.projectIamAdmin": "Give itself, or anyone, more rights", "roles/iam.roleAdmin": "Give itself, or anyone, more rights",
	"roles/iam.serviceAccountAdmin": "Give itself, or anyone, more rights", "roles/iam.serviceAccountKeyAdmin": "Make a key for every service account", "roles/iam.serviceAccountTokenCreator": "Act as every service account",
	"roles/iam.serviceAccountUser": "Start things as every service account", "roles/iam.workloadIdentityUser": "Act as every service account",
	"roles/secretmanager.admin": "Read every secret", "roles/secretmanager.secretAccessor": "Read every secret", "roles/cloudkms.admin": "Control every key",
	"roles/cloudkms.cryptoKeyDecrypter": "Decrypt with every key", "roles/cloudkms.cryptoKeyEncrypterDecrypter": "Decrypt with every key",
	"roles/storage.admin": "Read, change or delete the files in every bucket", "roles/storage.objectAdmin": "Read, change or delete the files in every bucket", "roles/storage.objectUser": "Read, change or delete the files in every bucket", "roles/storage.objectViewer": "Read the files in every bucket",
	"roles/bigquery.admin": "Read and change every table in BigQuery", "roles/bigquery.dataOwner": "Read and change every table in BigQuery", "roles/bigquery.dataEditor": "Read and change every table in BigQuery", "roles/bigquery.dataViewer": "Read every table in BigQuery",
	"roles/compute.admin": "Control every machine", "roles/compute.instanceAdmin.v1": "Control every machine", "roles/compute.instanceAdmin": "Control every machine", "roles/container.admin": "Control every Kubernetes cluster", "roles/container.developer": "Change the apps in every Kubernetes cluster",
	"roles/cloudsql.admin": "Control every database in Cloud SQL", "roles/cloudfunctions.admin": "Change every function's code", "roles/cloudfunctions.developer": "Change every function's code", "roles/run.admin": "Change every service in Cloud Run", "roles/run.developer": "Change every service in Cloud Run",
}

// members says who an account of Kubernetes is for Google Cloud. The value says who else has the same right, if a
// member stands for more than this account.
func (f *cloudFacts) members(ns, name string) func(member string) (ok bool, wide string) {
	own := regexp.MustCompile(`^principal(?:Set)?://iam\.googleapis\.com/projects/[0-9]+/locations/global/workloadIdentityPools/([^/]+)\.svc\.id\.goog/(.+)$`)
	return func(member string) (bool, string) {
		m := own.FindStringSubmatch(member)
		if m == nil || f.project != "" && m[1] != f.project {
			return false, ""
		}
		switch rest := m[2]; {
		case rest == "subject/ns/"+ns+"/sa/"+name, f.uids[ns+"/"+name] != "" && rest == "kubernetes.serviceaccount.uid/"+f.uids[ns+"/"+name]:
			return true, ""
		case rest == "namespace/"+ns:
			return true, "every app in " + ns
		case rest == "*", strings.HasPrefix(rest, "kubernetes.cluster/"):
			return true, "every app in the cluster"
		}
		return false, ""
	}
}

// google fills in what the accounts of Google Cloud may do in the project of the export.
func (x *cloudExport) google(f *cloudFacts, out *Cloud) {
	if len(x.grants) == 0 {
		return
	}
	give := func(a *CloudAccess, g googleGrant) {
		a.Known = true
		tied := ""
		if g.Condition != nil {
			tied = " (under a condition)"
		}
		a.May = append(a.May, g.Role+tied)
		if d := googleDangers[g.Role]; d != "" && !slices.Contains(a.Dangerous, d+tied) {
			a.Dangerous = append(a.Dangerous, d+tied)
		}
		if strings.HasPrefix(g.Role, "projects/") || strings.HasPrefix(g.Role, "organizations/") {
			a.Unsure = append(a.Unsure, g.Role+" is a role of your own. The export doesn't say what it allows.")
		}
	}
	for i := range out.Access {
		for _, g := range x.grants {
			if a := &out.Access[i]; a.Cloud == google && a.Identity != "" && slices.Contains(g.Members, "serviceAccount:"+a.Identity) {
				give(a, g)
			}
		}
	}
	// Google Cloud can also name an account of Kubernetes itself. Then nothing in the cluster shows it.
	for _, k := range slices.Sorted(maps.Keys(f.users)) {
		ns, name, _ := strings.Cut(k, "/")
		is := f.members(ns, name)
		a, wide := f.one(k, google, "Workload Identity Federation, as itself", ""), []string{}
		for _, g := range x.grants {
			for _, m := range g.Members {
				if ok, more := is(m); ok {
					give(&a, g)
					if text := "Google Cloud gives " + g.Role + " to " + more + ". Name this account instead."; more != "" && !slices.Contains(wide, text) {
						wide = append(wide, text)
					}
				}
			}
		}
		if a.Known {
			a.Problems = append(a.Problems, wide...)
			out.Access = append(out.Access, a)
		}
	}
}

// azureGrant gives a role to someone, for a part of Azure.
type azureGrant struct {
	Principal string `json:"principalId"`
	Name      string `json:"principalName"`
	Role      string `json:"roleDefinitionName"`
	Scope     string `json:"scope"`
	Condition string `json:"condition"`
}

// azureIdentity is a managed identity. It has two names: the cluster knows one, and a grant the other.
type azureIdentity struct {
	client, object string
}

// azureDangers are roles that help an attacker.
var azureDangers = map[string]string{
	"Owner": "Do anything", "Contributor": "Change almost anything", "User Access Administrator": "Give itself, or anyone, more rights", "Role Based Access Control Administrator": "Give itself, or anyone, more rights",
	"Key Vault Administrator": "Read and change every secret and key", "Key Vault Secrets Officer": "Read and change every secret", "Key Vault Secrets User": "Read every secret", "Key Vault Crypto User": "Decrypt with every key", "Key Vault Crypto Officer": "Control every key",
	"Storage Blob Data Owner": "Read, change or delete the files in every storage account", "Storage Blob Data Contributor": "Read, change or delete the files in every storage account", "Storage Blob Data Reader": "Read the files in every storage account",
	"Storage Account Contributor": "Get the keys of every storage account", "Storage Account Key Operator Service Role": "Get the keys of every storage account",
	"Virtual Machine Contributor": "Control every machine", "Managed Identity Operator": "Start things with every identity", "Managed Identity Contributor": "Control every identity",
	"Azure Kubernetes Service RBAC Cluster Admin": "Control every Kubernetes cluster", "Azure Kubernetes Service Cluster Admin Role": "Control every Kubernetes cluster", "Azure Kubernetes Service Contributor Role": "Control every Kubernetes cluster",
}

// place says how much of Azure a grant covers, and whether that's more than a single thing.
func (g azureGrant) place() (text string, wide bool) {
	p := strings.Split(strings.Trim(g.Scope, "/"), "/")
	switch {
	case len(p) < 2:
		return "all of Azure that you have", true
	case strings.EqualFold(p[0], "providers") && len(p) == 4 && strings.EqualFold(p[1], "Microsoft.Management"):
		return "the management group " + p[3], true
	case strings.EqualFold(p[0], "subscriptions") && len(p) == 2:
		return "the whole subscription " + p[1], true
	case len(p) == 4 && strings.EqualFold(p[2], "resourceGroups"):
		return "the resource group " + p[3], true
	}
	return p[len(p)-1], false
}

// azure fills in what the identities of Azure may do.
func (x *cloudExport) azure(out *Cloud) {
	for i := range out.Access {
		a := &out.Access[i]
		if a.Cloud != azure || a.Key {
			continue
		}
		object := ""
		for _, id := range x.ids {
			if strings.EqualFold(id.client, a.Identity) {
				object, a.Known = id.object, true
			}
		}
		for _, g := range x.roles {
			if !strings.EqualFold(g.Name, a.Identity) && (object == "" || !strings.EqualFold(g.Principal, object)) {
				continue
			}
			a.Known = true
			where, wide := g.place()
			if where = " in " + where; g.Condition != "" {
				where += " (under a condition)"
			}
			a.May = append(a.May, g.Role+where)
			if d := azureDangers[g.Role]; d != "" && (wide || g.Role == "Owner" || g.Role == "User Access Administrator") {
				a.Dangerous = append(a.Dangerous, d+where)
			}
		}
	}
}
