package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

const (
	amazon = "AWS"
	google = "Google Cloud"
	azure  = "Azure"

	awsNote    = "eks.amazonaws.com/role-arn"
	googleNote = "iam.gke.io/gcp-service-account"
	azureNote  = "azure.workload.identity/client-id"
	azureLabel = "azure.workload.identity/use"

	// Where the agent of EKS Pod Identity answers, on each node.
	podIdentityAddress  = "169.254.170.23"
	podIdentityAddress6 = "fd00:ec2::23"
)

// CloudAccess is one way from an app into your cloud account.
type CloudAccess struct {
	Cloud     string   `json:"cloud"`
	Namespace string   `json:"namespace"`
	Account   string   `json:"account,omitempty"` // the account in Kubernetes, unless it's a key
	Apps      []string `json:"apps"`
	Tool      string   `json:"tool,omitempty"` // a tool that we know
	Way       string   `json:"way"`
	Identity  string   `json:"identity,omitempty"` // who it is in the cloud, if we know it
	Key       bool     `json:"key"`                // a key that doesn't end by itself
	Problems  []string `json:"problems"`
	// These need the cloud's own export.
	Known     bool     `json:"known"`
	Shut      bool     `json:"shut"` // the role doesn't let this account in
	May       []string `json:"may"`
	Dangerous []string `json:"dangerous"`
	Unsure    []string `json:"unsure"`
}

// Cloud is what the apps of this cluster may do in your cloud account.
type Cloud struct {
	Name   string        `json:"name"` // the cloud that the nodes run in, if we know it
	Access []CloudAccess `json:"access"`
	// Node are the apps that can ask for the credentials of the node itself, and NodeRoles what those allow.
	Node      []string      `json:"node"`
	NodeRoles []CloudAccess `json:"nodeRoles"`
	// Open are roles in the export that any account in this cluster could take.
	Open     []string `json:"open"`
	Commands []string `json:"commands"` // that write the export
	Read     bool     `json:"read"`     // there was an export
}

// cloudFacts is what the cluster itself knows about the cloud.
type cloudFacts struct {
	name    string
	project string // of Google Cloud, or the subscription of Azure
	issuer  string // the cluster's own name for its accounts, without https://
	inner   bool   // Google's own server on each node keeps the node's credentials from pods
	users   map[string][]Workload
	notes   map[string]map[string]string // annotations of an account
	uids    map[string]string
	agent   map[string]bool // accounts whose pods get credentials by EKS Pod Identity
	roles   []string        // of the nodes, on Amazon
	reach   map[string]bool // apps that can connect to where the node's credentials are
}

// usesPodIdentity tells whether a pod gets its credentials from Amazon's agent on the node. Amazon adds this when the
// pod starts, so an app's own definition doesn't show it.
func usesPodIdentity(p corev1.Pod) bool {
	return slices.ContainsFunc(p.Spec.Containers, func(c corev1.Container) bool {
		return slices.ContainsFunc(c.Env, func(e corev1.EnvVar) bool {
			return e.Name == "AWS_CONTAINER_CREDENTIALS_FULL_URI" && (strings.Contains(e.Value, podIdentityAddress) || strings.Contains(e.Value, podIdentityAddress6))
		})
	})
}

// cloudFacts reads the cluster. It asks nothing of the cloud.
func (c *Cluster) cloudFacts(ctx context.Context, reach []Reach) (*cloudFacts, error) {
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	f := &cloudFacts{users: map[string][]Workload{}, notes: map[string]map[string]string{}, uids: map[string]string{}, agent: map[string]bool{}, reach: map[string]bool{}}
	for _, w := range ws {
		k := w.Namespace + "/" + account(w)
		f.users[k] = append(f.users[k], w)
	}
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	for _, n := range nodes.Items {
		f.name, f.project = cmp.Or(f.name, cloudOf(n.Spec.ProviderID)), cmp.Or(f.project, projectOf(n.Spec.ProviderID))
		f.inner = f.inner || n.Labels["iam.gke.io/gke-metadata-server-enabled"] == "true"
	}
	sas, err := c.kube.CoreV1().ServiceAccounts("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list service accounts: %w", err)
	}
	for _, s := range sas.Items {
		f.notes[s.Namespace+"/"+s.Name], f.uids[s.Namespace+"/"+s.Name] = s.Annotations, string(s.UID)
	}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	for _, p := range pods.Items {
		if usesPodIdentity(p) {
			f.agent[p.Namespace+"/"+cmp.Or(p.Spec.ServiceAccountName, "default")] = true
		}
	}
	// Not every account may read these two. Without them we only know less.
	if m, err := c.kube.CoreV1().ConfigMaps("kube-system").Get(ctx, "aws-auth", metav1.GetOptions{}); err == nil {
		f.roles = nodeRoles(m.Data["mapRoles"])
	}
	if b, err := c.kube.Discovery().RESTClient().Get().AbsPath("/.well-known/openid-configuration").DoRaw(ctx); err == nil {
		var x struct{ Issuer string }
		if json.Unmarshal(b, &x) == nil {
			f.issuer = strings.TrimPrefix(x.Issuer, "https://")
		}
	}
	for _, r := range reach {
		f.reach[r.Namespace+"/"+r.Kind+"/"+r.Name] = r.Cloud
	}
	return f, nil
}

// cloudOf names the cloud of a node by the ID that the cloud gave it.
func cloudOf(id string) string {
	for start, name := range map[string]string{"aws://": amazon, "gce://": google, "azure://": azure} {
		if strings.HasPrefix(id, start) {
			return name
		}
	}
	return ""
}

// projectOf finds the project of Google Cloud, or the subscription of Azure, in a node's ID.
func projectOf(id string) string {
	if rest, ok := strings.CutPrefix(id, "gce://"); ok {
		p, _, _ := strings.Cut(rest, "/")
		return p
	}
	if m := regexp.MustCompile(`(?i)^azure:///subscriptions/([^/]+)/`).FindStringSubmatch(id); m != nil {
		return m[1]
	}
	return ""
}

// nodeRoles finds the roles of the nodes in Amazon's old list of who may enter the cluster.
func nodeRoles(text string) (out []string) {
	var l []struct {
		Role   string   `json:"rolearn"`
		Groups []string `json:"groups"`
	}
	if yaml.Unmarshal([]byte(text), &l) != nil {
		return nil
	}
	for _, x := range l {
		if slices.Contains(x.Groups, "system:nodes") {
			out = append(out, x.Role)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// longKeys are settings that hold a key of a cloud, and which cloud that is.
var longKeys = map[string]string{"AWS_SECRET_ACCESS_KEY": amazon, "AZURE_CLIENT_SECRET": azure, "AZURE_STORAGE_KEY": azure, "AZURE_STORAGE_CONNECTION_STRING": azure}

// cloudKeys finds the keys that an app holds, by the names of its settings and by where its secrets are mounted. Such a
// key works from anywhere, and until somebody takes it away.
func cloudKeys(w Workload) (out []CloudAccess) {
	add := func(cloud, name string) {
		out = append(out, CloudAccess{Cloud: cloud, Namespace: w.Namespace, Apps: []string{w.Name}, Tool: makerOf(w), Way: "A key: " + name, Key: true,
			Problems: []string{"This key doesn't end by itself, and it works from anywhere. Give the app's account an identity in " + cloud + " instead. Then take the key away."}, May: []string{}, Dangerous: []string{}, Unsure: []string{}})
	}
	names, _ := settingsNamed(w)
	for _, n := range slices.Sorted(maps.Keys(names)) {
		if cloud := longKeys[n]; cloud != "" {
			add(cloud, n)
		}
	}
	secret := map[string]bool{}
	vs, _, _ := unstructured.NestedSlice(w.Pod, "spec", "volumes")
	for _, v := range vs {
		if v, ok := v.(map[string]any); ok && v["secret"] != nil {
			secret[str(v, "name")] = true
		}
	}
	cs, _, _ := unstructured.NestedSlice(w.Pod, "spec", "containers")
	file := names["GOOGLE_APPLICATION_CREDENTIALS"]
	seen := map[string]bool{}
	for _, c := range cs {
		ms, _, _ := unstructured.NestedSlice(c.(map[string]any), "volumeMounts")
		for _, m := range ms {
			m, _ := m.(map[string]any)
			at := path.Clean(str(m, "mountPath"))
			if !secret[str(m, "name")] || seen[at] {
				continue
			}
			seen[at] = true
			if file != "" && (file == at || strings.HasPrefix(file, at+"/")) {
				add(google, file)
			}
			if strings.HasSuffix(at, "/.aws") || strings.HasSuffix(at, "/.aws/credentials") {
				add(amazon, at)
			}
		}
	}
	return out
}

// access lists every way into the cloud that the cluster shows.
func (f *cloudFacts) access() []CloudAccess {
	out := []CloudAccess{}
	for _, k := range slices.Sorted(maps.Keys(f.users)) {
		ws := f.users[k]
		add := func(cloud, way, id string) { out = append(out, f.one(k, cloud, way, id)) }
		note := f.notes[k]
		if id := note[awsNote]; id != "" {
			add(amazon, "A role for its account (IRSA)", id)
		}
		if f.agent[k] {
			add(amazon, "EKS Pod Identity", "")
		}
		if id := note[googleNote]; id != "" {
			add(google, "Workload Identity Federation, as a service account of Google Cloud", id)
		}
		if id := note[azureNote]; id != "" && slices.ContainsFunc(ws, func(w Workload) bool { return w.Labels[azureLabel] == "true" }) {
			add(azure, "Microsoft Entra Workload ID", id)
		}
		for _, w := range ws {
			out = append(out, cloudKeys(w)...)
		}
	}
	// Two accounts with the same identity can each do what the other needs.
	for i := range out {
		var others []string
		for j := range out {
			if i != j && out[i].Identity != "" && out[i].Identity == out[j].Identity {
				others = append(others, out[j].Account+" in "+out[j].Namespace)
			}
		}
		if len(others) > 0 && out[i].Tool == "" {
			out[i].Problems = append(out[i].Problems, "It shares this identity with others, so each can do what the others need: "+strings.Join(others, ", ")+".")
		}
	}
	return out
}

// one describes the access of one account of Kubernetes, given as namespace/name.
func (f *cloudFacts) one(k, cloud, way, id string) CloudAccess {
	ns, name, _ := strings.Cut(k, "/")
	a := CloudAccess{Cloud: cloud, Namespace: ns, Account: name, Apps: []string{}, Way: way, Identity: id, Problems: []string{}, May: []string{}, Dangerous: []string{}, Unsure: []string{}}
	for _, w := range f.users[k] {
		a.Apps, a.Tool = append(a.Apps, w.Name), cmp.Or(a.Tool, makerOf(w))
	}
	if a.Tool == "" && name == "default" {
		a.Problems = append(a.Problems, "It uses the account \"default\", so any new app in "+ns+" gets into your cloud too. Give it an account of its own.")
	}
	return a
}

// commands are what a person runs to write the export. They only read.
func (f *cloudFacts) commands(access []CloudAccess) (out []string) {
	has := func(cloud string) bool {
		return f.name == cloud || slices.ContainsFunc(access, func(a CloudAccess) bool { return a.Cloud == cloud })
	}
	if has(amazon) {
		out = append(out, "aws iam get-account-authorization-details --filter Role LocalManagedPolicy AWSManagedPolicy --output json > aws-roles.json")
		if len(f.agent) > 0 {
			out = append(out, `for id in $(aws eks list-pod-identity-associations --cluster-name YOUR-CLUSTER --query 'associations[].associationId' --output text); do aws eks describe-pod-identity-association --cluster-name YOUR-CLUSTER --association-id "$id" --output json; done > aws-pod-identity.json`)
		}
	}
	if has(google) {
		project := f.project
		if f.name != google {
			project = ""
		}
		out = append(out, "gcloud projects get-iam-policy "+cmp.Or(project, "YOUR-PROJECT")+" --format=json > google-roles.json")
	}
	if has(azure) {
		out = append(out, "az role assignment list --all --include-inherited --output json > azure-roles.json", "az identity list --output json > azure-identities.json")
	}
	return out
}

// Cloud shows the ways from your apps into your cloud account. export is what the cloud's own tool wrote about who may
// do what, or nil. Several files can follow one another.
func (c *Cluster) Cloud(ctx context.Context, export io.Reader) (*Cloud, error) {
	var x *cloudExport
	if export != nil {
		var err error
		if x, err = readCloud(export); err != nil {
			return nil, err
		}
	}
	reach, err := c.Reaches(ctx)
	if err != nil {
		return nil, err
	}
	f, err := c.cloudFacts(ctx, reach)
	if err != nil {
		return nil, err
	}
	return f.judge(x), nil
}

// judge puts together what the cluster shows and what the export says.
func (f *cloudFacts) judge(x *cloudExport) *Cloud {
	out := &Cloud{Name: f.name, Access: f.access(), Node: []string{}, NodeRoles: []CloudAccess{}, Open: []string{}, Read: x != nil}
	out.Commands = f.commands(out.Access)
	if f.name != "" {
		for _, k := range slices.Sorted(maps.Keys(f.users)) {
			for _, w := range f.users[k] {
				host, _, _ := unstructured.NestedBool(w.Pod, "spec", "hostNetwork")
				if f.reach[w.id()] && (host || !f.inner) {
					out.Node = append(out.Node, w.Name+" in "+w.Namespace)
				}
			}
		}
		slices.Sort(out.Node)
	}
	for _, r := range f.roles {
		out.NodeRoles = append(out.NodeRoles, CloudAccess{Cloud: amazon, Apps: []string{}, Way: "The role of your nodes", Identity: r, Problems: []string{}, May: []string{}, Dangerous: []string{}, Unsure: []string{}})
	}
	if x == nil {
		return out
	}
	x.amazon(f, out)
	x.google(f, out)
	x.azure(out)
	for _, l := range [][]CloudAccess{out.Access, out.NodeRoles} {
		for i := range l {
			if a := &l[i]; !a.Known && !a.Key {
				a.Unsure = append(a.Unsure, "This identity isn't in your files. It may belong to another cloud account.")
			}
		}
	}
	return out
}

// ErrNoCloud means that a file isn't one of the exports that we know.
var ErrNoCloud = errors.New("this isn't an export that we know. Use the files that the commands on this page write")

// cloudExport is what the files say, by cloud.
type cloudExport struct {
	aws    awsAccount
	pods   []awsAssociation
	grants []googleGrant
	roles  []azureGrant
	ids    []azureIdentity
}

// readCloud reads one or more exports, one after the other. It goes by what's in them, not by their names.
func readCloud(in io.Reader) (*cloudExport, error) {
	x, d, n := &cloudExport{}, json.NewDecoder(in), 0
	for ; ; n++ {
		var raw json.RawMessage
		if err := d.Decode(&raw); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			if _, bad := errors.AsType[*json.SyntaxError](err); bad || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, ErrNoCloud
			}
			return nil, fmt.Errorf("read the export: %w", err)
		}
		if err := x.add(raw); err != nil {
			return nil, err
		}
	}
	if n == 0 {
		return nil, ErrNoCloud
	}
	return x, nil
}

// add takes in one export.
func (x *cloudExport) add(raw json.RawMessage) error {
	if raw[0] == '[' {
		var l []struct {
			azureGrant
			Client string `json:"clientId"`
		}
		if json.Unmarshal(raw, &l) != nil {
			return ErrNoCloud
		}
		for _, e := range l {
			switch {
			case e.Role != "":
				x.roles = append(x.roles, e.azureGrant)
			case e.Client != "":
				x.ids = append(x.ids, azureIdentity{e.Client, e.Principal})
			default:
				return ErrNoCloud
			}
		}
		return nil
	}
	var o struct {
		awsAccount
		Association *awsAssociation `json:"association"`
		Bindings    []googleGrant   `json:"bindings"`
	}
	if json.Unmarshal(raw, &o) != nil || o.Roles == nil && o.Association == nil && o.Bindings == nil {
		return ErrNoCloud
	}
	x.aws.Roles, x.aws.Policies = append(x.aws.Roles, o.Roles...), append(x.aws.Policies, o.Policies...)
	if o.Association != nil {
		x.pods = append(x.pods, *o.Association)
	}
	x.grants = append(x.grants, o.Bindings...)
	return nil
}

// amazon fills in what the roles of AWS may do.
func (x *cloudExport) amazon(f *cloudFacts, out *Cloud) {
	fill := func(a *CloudAccess, r *awsRole, limits ...awsPolicy) {
		may, dangerous, unsure := x.aws.allows(r, limits...)
		a.Known, a.May, a.Dangerous, a.Unsure = true, append(a.May, may...), append(a.Dangerous, dangerous...), append(a.Unsure, unsure...)
	}
	for i := range out.Access {
		a := &out.Access[i]
		if a.Cloud != amazon || a.Key {
			continue
		}
		if a.Identity == "" { // EKS Pod Identity: only the export knows the role
			for _, p := range x.pods {
				if p.Namespace != a.Namespace || p.Account != a.Account {
					continue
				}
				a.Identity = cmp.Or(p.Target, p.Role)
				var limits []awsPolicy
				if p.Policy != "" {
					var doc awsPolicy
					if json.Unmarshal([]byte(p.Policy), &doc) == nil {
						limits = append(limits, doc)
					}
				}
				if r := x.aws.role(a.Identity); r != nil {
					fill(a, r, limits...)
				}
			}
			continue
		}
		r := x.aws.role(a.Identity)
		if r == nil {
			continue
		}
		fill(a, r)
		sub, in := "system:serviceaccount:"+a.Namespace+":"+a.Account, false
		for _, s := range r.trusts(f.issuer) {
			in = in || s.takes(sub)
			switch {
			case s.everyone():
				a.Problems = append(a.Problems, "Any account in this cluster can take this role, because its trust doesn't say which one. Name this account there, with StringEquals: "+sub+".")
			case !s.exact && s.takes("system:serviceaccount:"+a.Namespace+":"+awsProbe):
				a.Problems = append(a.Problems, "Every account in "+a.Namespace+" can take this role. Name this account in its trust, with StringEquals: "+sub+".")
			}
		}
		if !in {
			a.Shut, a.Unsure = true, append(a.Unsure, "The role's trust doesn't let this account in, so today it gets nothing from it.")
		}
	}
	for i := range out.NodeRoles {
		if r := x.aws.role(out.NodeRoles[i].Identity); r != nil {
			fill(&out.NodeRoles[i], r)
		}
	}
	for i := range x.aws.Roles {
		r := &x.aws.Roles[i]
		if f.issuer != "" && slices.ContainsFunc(r.trusts(f.issuer), subject.everyone) && !slices.ContainsFunc(out.Access, func(a CloudAccess) bool { return a.Identity == r.Arn }) {
			_, dangerous, _ := x.aws.allows(r)
			out.Open = append(out.Open, r.Arn+map[bool]string{true: ": " + strings.Join(dangerous, "; ")}[len(dangerous) > 0])
		}
	}
}
