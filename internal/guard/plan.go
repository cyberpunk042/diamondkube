package guard

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"
)

// Profiles and strictness levels.
const (
	Dev        = "Dev"
	Staging    = "Staging"
	Production = "Production"

	AuditOnly   = "Audit Only"
	Progressive = "Progressive"
	Enforce     = "Enforce"
)

const (
	managedByLabel = "app.kubernetes.io/managed-by"
	managedBy      = "diamondkube" // our mark on what we made. It never changes, so a renamed setup still owns what it made.
	policyPrefix   = "diamondkube-"
	brandDefault   = "diamondkube"
)

// brandOf is the name a person gave for what we make, or the default. It names policies and files,
// never our mark or our metrics: those stay, so that a renamed setup keeps owning what it made,
// and dashboards keep working.
func brandOf(c Choices) string { return cmp.Or(c.Name, brandDefault) }

// prefixOf names the policies of a brand. Each one ends with its rule's id.
func prefixOf(brand string) string { return brand + "-" }

// gvrs lists every kind of policy the wizard writes.
var gvrs = map[string]schema.GroupVersionResource{"ValidatingPolicy": policyGVR, "KubeArmorPolicy": guardGVR, "TracingPolicyNamespaced": tracingGVR, "NetworkPolicy": networkGVR,
	"ImageValidatingPolicy": imagePolicyGVR, "MutatingPolicy": mutatingGVR, "GeneratingPolicy": generatingGVR, lockKind: lockGVR, lockBindKind: lockBindGVR,
	"GlobalNetworkPolicy": calicoGVR, "StagedGlobalNetworkPolicy": calicoStagedGVR, "StagedKubernetesNetworkPolicy": stagedGVR,
	"CiliumNetworkPolicy": ciliumGVR, "CiliumClusterwideNetworkPolicy": ciliumWideGVR,
	"HTTPRoute": routeGVR, "Ingress": ingressGVR,
	"Namespace": spaceGVR, "Gateway": doorGVR, "ServiceEntry": siteGVR, // only for the egress gateway
	"AuthorizationPolicy": accessGVR, "PeerAuthentication": encryptGVR,
	"Server": serverGVR, "MeshTLSAuthentication": identityGVR, "NetworkAuthentication": addressGVR}

// gvrOf finds the API of a policy. Istio and Linkerd both call something an AuthorizationPolicy.
func gvrOf(o *unstructured.Unstructured) (schema.GroupVersionResource, bool) {
	if o.GetKind() == "AuthorizationPolicy" && byLinkerd(o) {
		return admitGVR, true
	}
	gvr, ok := gvrs[o.GetKind()]
	return gvr, ok
}

// byIstio tells whether a policy is one of Istio's own.
func byIstio(o *unstructured.Unstructured) bool {
	return strings.HasPrefix(o.GetAPIVersion(), accessGVR.Group+"/")
}

// meshOf names the mesh that a policy is for.
func meshOf(o *unstructured.Unstructured) string {
	if byLinkerd(o) {
		return "Linkerd"
	}
	return "Istio"
}

// byLinkerd tells whether a policy is one of Linkerd's.
func byLinkerd(o *unstructured.Unstructured) bool {
	return strings.HasPrefix(o.GetAPIVersion(), serverGVR.Group+"/")
}

// systemNamespaces are never checked or covered by a policy.
var systemNamespaces = []string{egressSpace, "kube-node-lease", "kube-public", "kube-system", "kubearmor", "kyverno", "local-path-storage"}

// Choices are the answers given in the wizard.
type Choices struct {
	Profile    string   `json:"profile"`
	Strictness string   `json:"strictness"`
	Runtime    string   `json:"runtime"`           // KubeArmor or Tetragon: Off, Watch or Block. Empty means Off.
	Network    string   `json:"network"`           // Off, Cloud, Separate or Deny. Empty means Off.
	Outside    []string `json:"outside,omitempty"` // namespaces that may connect to anything outside the cluster
	// Sites are the websites and addresses that a namespace, or one app as namespace/kind/name, may
	// connect to. Names need Cilium, or Istio in ambient mode.
	Sites map[string][]string `json:"sites,omitempty"`
	// System are the cluster's own namespaces that deny connections by default too, such as kube-system.
	System []string `json:"system,omitempty"`
	// KubernetesRanges are addresses where Kubernetes itself may answer one day, such as "10.0.4.0/24".
	KubernetesRanges []string `json:"kubernetesRanges,omitempty"`
	// Links are connections between apps that a person opened. Their settings don't show them.
	Links []Link `json:"links,omitempty"`
	// Ways are ways in for visitors, through a gateway or an Ingress controller.
	Ways            []Way    `json:"ways,omitempty"`
	Trial           bool     `json:"trial,omitempty"` // Calico only reports what the network rules would refuse
	Mesh            string   `json:"mesh,omitempty"`  // Istio or Linkerd: Off, Encrypt, Limit or App. Empty means Off.
	AuditNamespaces []string `json:"auditNamespaces"` // only report, never block, here
	Images          string   `json:"images"`          // Off, Signed or Known. Empty means Off.
	SignedPlaces    []string `json:"signedPlaces"`    // whose images must be signed, such as ghcr.io/acme/
	SignKey         string   `json:"signKey"`         // the signer's public key, or
	SignGitHub      string   `json:"signGitHub"`      // the GitHub account or repository that builds them, or
	// SignCert holds the certificates that a Notary signature has to lead back to.
	SignCert string `json:"signCert,omitempty"`
	// SignFrom is the only branch that GitHub may build them from, as refs/heads/main, or refs/tags/ for any
	// version tag. Empty means any.
	SignFrom string `json:"signFrom,omitempty"`
	// Proofs says what else the signer has to state about each image: Build, Contents or both.
	Proofs []string `json:"proofs,omitempty"`
	// Exploited says what happens to images that attackers know how to break into: Off, Later or
	// Now. Empty means Off.
	Exploited string `json:"exploited,omitempty"`
	// ScanFirst says whether a new image waits until it was scanned: Off or On. Empty means Off.
	ScanFirst string `json:"scanFirst,omitempty"`
	// Lock says whether Kubernetes itself follows the rules too, so that they hold when Kyverno is
	// switched off: Off or On. Empty means Off.
	Lock string `json:"lock,omitempty"`
	// Sandboxes are the RuntimeClasses that code from agents may run in. Empty means that it may run anywhere.
	Sandboxes []string `json:"sandboxes,omitempty"`
	// Exceptions are the ones a person asked for. Tools that need one get it by themselves, except
	// for those in Refused, as namespace/tool.
	Exceptions []Exception `json:"exceptions,omitempty"`
	Refused    []string    `json:"refused,omitempty"`
	// Name is what to call what we make: the policies, the files, the watcher. Empty means the
	// default, diamondkube. It names things, it doesn't change who owns them.
	Name string `json:"name,omitempty"`
}

// Validate rejects unknown answers.
func (c Choices) Validate() error {
	if !slices.Contains([]string{Dev, Staging, Production}, c.Profile) {
		return fmt.Errorf("unknown profile %q", c.Profile)
	}
	if c.Name != "" {
		if errs := validation.IsDNS1123Label(c.Name); len(errs) > 0 {
			return fmt.Errorf("%q can't name what we make: it must be a short name, with lower-case letters, numbers and dashes, and begin and end with a letter or number", c.Name)
		}
		if c.Name == brandDefault {
			c.Name = "" // the default needs no answer
		}
	}
	if !slices.Contains([]string{AuditOnly, Progressive, Enforce}, c.Strictness) {
		return fmt.Errorf("unknown strictness %q", c.Strictness)
	}
	if !slices.Contains([]string{"", RuntimeOff, RuntimeWatch, RuntimeBlock}, c.Runtime) {
		return fmt.Errorf("unknown runtime protection %q", c.Runtime)
	}
	if !slices.Contains([]string{"", NetworkOff, NetworkCloud, NetworkSeparate, NetworkDeny, NetworkApp}, c.Network) {
		return fmt.Errorf("unknown network protection %q", c.Network)
	}
	if !slices.Contains([]string{"", ScanFirstOff, ScanFirstOn}, c.ScanFirst) {
		return fmt.Errorf("unknown answer for new images %q", c.ScanFirst)
	}
	if !slices.Contains([]string{"", MeshOff, MeshEncrypt, MeshLimit, MeshApp}, c.Mesh) {
		return fmt.Errorf("unknown service identity %q", c.Mesh)
	}
	if !slices.Contains([]string{"", ExploitedOff, ExploitedLater, ExploitedNow}, c.Exploited) {
		return fmt.Errorf("unknown answer for exploited images %q", c.Exploited)
	}
	for _, n := range c.Sandboxes {
		if len(validation.IsDNS1123Subdomain(n)) > 0 {
			return fmt.Errorf("%q can't be the name of a RuntimeClass", n)
		}
	}
	if !slices.Contains([]string{"", LockOff, LockOn}, c.Lock) {
		return fmt.Errorf("unknown answer for when Kyverno is off %q", c.Lock)
	}
	for _, l := range c.Sites {
		for _, s := range l {
			if err := validSite(s); err != nil {
				return err
			}
		}
	}
	for _, ns := range c.System {
		if !clusterSpace(ns) {
			return fmt.Errorf("%q isn't one of the cluster's own namespaces", ns)
		}
	}
	for _, s := range c.KubernetesRanges {
		if err := validRange(s); err != nil {
			return err
		}
	}
	for _, l := range c.Links {
		if err := l.validate(); err != nil {
			return err
		}
	}
	for _, w := range c.Ways {
		if err := w.validate(); err != nil {
			return err
		}
	}
	for _, x := range c.Exceptions {
		if err := x.validate(); err != nil {
			return err
		}
	}
	return nil
}

// tidySites puts the websites in a fixed order, so that the same choices always give the same plan.
func tidySites(in map[string][]string) map[string][]string {
	var out map[string][]string
	for ns, l := range in {
		if len(l) > 0 {
			if out == nil {
				out = map[string][]string{}
			}
			out[ns] = slices.Compact(slices.Sorted(slices.Values(l)))
		}
	}
	return out
}

// Finding is one workload breaking one rule.
type Finding struct {
	Rule    string `json:"rule"`
	Blocked bool   `json:"blocked"`
	Detail  string `json:"detail,omitempty"`
	// From is the first day that it blocks, if that's not today.
	From string `json:"from,omitempty"`
}

// WorkloadResult is the preview for one workload.
type WorkloadResult struct {
	Namespace string    `json:"namespace"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	Findings  []Finding `json:"findings"`
	Blocked   bool      `json:"blocked"`
	// Runtime is what KubeArmor or Tetragon would do for this app once it runs.
	Runtime []GuardResult `json:"runtime,omitempty"`
	// Allowed lists the rules it breaks with an exception.
	Allowed []Allowed `json:"allowed,omitempty"`
	// Account and Images are what an exception for it would name.
	Account string   `json:"account"`
	Images  []string `json:"images"`
	// Ports are what its settings say it listens on.
	Ports []int32 `json:"ports,omitempty"`
}

// Plan is what would be applied, and its effect on current workloads.
type Plan struct {
	Choices Choices            `json:"choices"`
	Rules   []Rule             `json:"rules"`
	Guards  []Guard            `json:"guards"`
	Results []WorkloadResult   `json:"results"`
	Network []NamespaceNetwork `json:"network"`
	Mesh    []NamespaceMesh    `json:"mesh"`
	System  []SystemSpace      `json:"system"`
	Pieces  []Piece            `json:"pieces"` // of infrastructure, and who uses them
	Links   []LinkState        `json:"links"`  // the connections you opened, and how they work out
	Ways    []WayState         `json:"ways"`   // the ways in for visitors, and how they work out
	Doors   []Door             `json:"doors"`  // what can let visitors in
	// Kubernetes lists the addresses that our network rules allow for it. It's empty if they follow it by themselves.
	Kubernetes []string `json:"kubernetes,omitempty"`
	// Exceptions are those that are valid now. Expired ones no longer count.
	Exceptions []Exception `json:"exceptions"`
	Expired    []Exception `json:"expired,omitempty"`
	// Future means that namespaces created later deny connections by default too.
	Future    bool   `json:"future"`
	FutureWhy string `json:"futureWhy,omitempty"`
	// ByName means that single websites can be allowed by name.
	ByName    bool   `json:"byName,omitempty"`
	ByNameWhy string `json:"byNameWhy,omitempty"`
	// Global names the network plugin that also holds one rule for the whole cluster.
	Global    string `json:"global,omitempty"`
	GlobalWhy string `json:"globalWhy,omitempty"`
	Whisker   string `json:"whisker,omitempty"` // shows what a trial would refuse
	WhiskerAt string `json:"whiskerAt,omitempty"`
	CanTry    bool   `json:"canTry,omitempty"` // Calico can try the network rules out first
	Blocked   int    `json:"blocked"`          // apps that couldn't start again
	Reported  int    `json:"reported"`         // apps that break a rule, but may start
	Clean     int    `json:"clean"`            // apps that break none
	YAML      string `json:"yaml"`             // every policy, as it would be applied
	// Digest identifies this exact plan and effect. Apply refuses any other.
	Digest string `json:"digest"`
	// Unlocked are rules that Kubernetes doesn't follow by itself, because an exception of Kyverno's is about them.
	Unlocked []string `json:"unlocked,omitempty"`
	// Proofs is what the images that must be signed say about themselves.
	Proofs []ImageProof `json:"proofs,omitempty"`

	policies []*unstructured.Unstructured
	places   []string // known places for images
	refused  []refusedImage
	scanned  []scannedImage
	// audit[rule] lists namespaces where the rule only reports
	audit map[string][]string
}

// BuildPlan works out the policies and their effect. It changes nothing.
// f comes from Cluster.Facts.
func BuildPlan(ws []Workload, c Choices, f Facts) (_ *Plan, err error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.Name == brandDefault {
		c.Name = "" // the default needs no answer
	}
	if c.AuditNamespaces == nil {
		c.AuditNamespaces = []string{}
	}
	if c.Runtime == "" {
		c.Runtime = RuntimeOff
	}
	if c.Network == "" {
		c.Network = NetworkOff
	}
	if c.Mesh == "" {
		c.Mesh = MeshOff
	}
	if err := c.validateImages(); err != nil {
		return nil, err
	}
	sort.Strings(c.AuditNamespaces)
	if slices.Sort(c.Outside); !c.denies() {
		c.Outside, c.Sites, c.System = nil, nil, nil
	}
	if c.Links = tidyLinks(c.Links); ((c.Network == NetworkOff || c.Network == NetworkCloud) && c.Mesh == MeshOff) || len(c.Links) == 0 {
		c.Links = nil
	}
	if c.Ways = tidyWays(c.Ways); (c.Network == NetworkOff || c.Network == NetworkCloud) && c.Mesh == MeshOff {
		c.Ways = nil
	}
	c.Trial = c.Trial && c.Network != NetworkOff
	if c.Exploited == ExploitedOff {
		c.Exploited = ""
	}
	if c.ScanFirst == ScanFirstOff {
		c.ScanFirst = ""
	}
	p := &Plan{Choices: c, Rules: append(RulesFor(c.Profile), imageRules(c, f.Images)...), Guards: Guards, Results: []WorkloadResult{}, refused: f.Refused, places: f.Images.Places, Proofs: f.Images.Proofs, audit: map[string][]string{}}

	if c.refusesExploited() {
		p.Rules = append(p.Rules, exploitedImages(c, f.Refused))
	}

	if c.scansFirst() {
		p.scanned = f.Scanned
		p.Rules = append(p.Rules, scannedImages(f.Scanned, scanSpaces(ws)))
	}

	if len(c.Sandboxes) > 0 {
		c.Sandboxes = slices.Compact(slices.Sorted(slices.Values(c.Sandboxes)))
		p.Choices.Sandboxes, p.Rules = c.Sandboxes, append(p.Rules, sandboxedAgents(c.Sandboxes))
	}

	broken := make([][]string, len(ws))
	details := map[string]string{}
	for _, r := range p.Rules {
		for i, w := range ws {
			var ok bool
			if slices.Contains(r.skip, w.Namespace) {
				continue
			}
			if r.check != nil {
				pod := w.Full()
				if r.own {
					pod = w.Pod
				}
				why := r.check(pod)
				ok, details[fmt.Sprint(i, r.ID)] = why == "", why
			} else if ok, err = r.Passes(w.Full()); err != nil {
				return nil, fmt.Errorf("%s/%s: %w", w.Namespace, w.Name, err)
			}
			if !ok {
				broken[i] = append(broken[i], r.ID)
				if len(w.Added) > 0 {
					if own, err := r.follows(w.Pod); err == nil && own {
						details[fmt.Sprint(i, r.ID)] = sidecarBreaks(w)
					}
				}
			}
		}
	}
	if p.Exceptions = toolExceptions(ws, broken, c); f.Held != nil {
		p.Exceptions = append([]Exception{}, *f.Held...)
	}
	for _, x := range c.Exceptions {
		if x.over(time.Now()) {
			p.Expired = append(p.Expired, x)
		} else if f.Held == nil {
			p.Exceptions = append(p.Exceptions, x)
		}
	}
	allowed := make([][]Allowed, len(ws))
	for i, w := range ws {
		broken[i] = slices.DeleteFunc(broken[i], func(rule string) bool {
			for _, x := range p.Exceptions {
				if slices.Contains(x.Rules, rule) && x.match(w) {
					allowed[i] = append(allowed[i], Allowed{Rule: rule, Why: x.Why, Until: x.Until, Tool: x.Tool})
					return true
				}
			}
			return false
		})
	}
	for _, r := range p.Rules {
		audit := map[string]bool{}
		for _, ns := range c.AuditNamespaces {
			audit[ns] = true
		}
		for i, w := range ws {
			if c.Strictness == Progressive && slices.Contains(broken[i], r.ID) {
				audit[w.Namespace] = true
			}
		}
		for ns := range audit {
			p.audit[r.ID] = append(p.audit[r.ID], ns)
		}
		sort.Strings(p.audit[r.ID])
		for _, o := range policiesFor(r, c, p.audit[r.ID]) {
			if (r.check == nil || r.ID == exploitedRule || r.ID == scannedRule) && !strings.HasSuffix(o.GetName(), "-debug") {
				if err := exempt(o, r.ID, p.Exceptions); err != nil {
					return nil, err
				}
			}
			p.policies = append(p.policies, o)
			if r.ID == scannedRule && blocks(o) {
				p.policies = append(p.policies, gatePolicies(o, p.Exceptions)...)
			}
		}
	}
	if c.Lock == LockOn {
		for _, o := range secondLock(p.policies) {
			if name := strings.TrimSuffix(o.GetName(), "-debug"); !slices.Contains(f.Exempt, name) {
				p.policies = append(p.policies, o)
			} else if id := strings.TrimPrefix(name, policyPrefix); !slices.Contains(p.Unlocked, id) {
				p.Unlocked = append(p.Unlocked, id)
			}
		}
	}

	for i, w := range ws {
		res := WorkloadResult{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, Findings: []Finding{}, Account: account(w), Images: repositories(w)}
		for _, id := range broken[i] {
			b := p.Denies(id, w.Namespace)
			res.Blocked = res.Blocked || b
			res.Findings = append(res.Findings, Finding{Rule: id, Blocked: b})
		}
		switch {
		case res.Blocked:
			p.Blocked++
		case len(res.Findings) > 0:
			p.Reported++
		default:
			p.Clean++
		}
		p.Results = append(p.Results, res)
	}

	effect, err := json.Marshal(p.Results)
	if err != nil {
		return nil, err
	}
	// The policies already hold each guard's mode. The reasons may change without changing the effect.
	guards := make([][]GuardResult, len(ws))
	for i, w := range ws {
		guards[i] = guardsFor(w, c, f.Seen)
	}
	p.policies = append(p.policies, cmp.Or(f.Keeper, kubeArmor).write(ws, guards)...)
	for i, w := range ws {
		p.Results[i].Runtime, p.Results[i].Allowed, p.Results[i].Ports = guards[i], allowed[i], listens(w)
		for j, x := range p.Results[i].Findings {
			p.Results[i].Findings[j].Detail = details[fmt.Sprint(i, x.Rule)]
			if at := slices.IndexFunc(p.Rules, func(r Rule) bool { return r.ID == x.Rule }); p.Rules[at].from != nil {
				if t := p.Rules[at].from(w.Full()); time.Now().Before(t) {
					p.Results[i].Findings[j].From = t.UTC().Format(dateOnly)
				}
			}
		}
	}
	c.Sites = tidySites(c.Sites)
	p.Choices.Sites = c.Sites
	network, ps := networkFor(ws, c, f.Network)
	p.Network, p.policies = network, append(p.policies, ps...)
	if f.Network != nil {
		c.System = slices.Compact(slices.Sorted(slices.Values(c.System)))
		p.Choices.System = c.System
	}
	p.System, ps = f.Network.systemFor(c)
	p.policies = append(p.policies, ps...)
	if c.denies() && f.Network != nil && slices.ContainsFunc(network, func(n NamespaceNetwork) bool { return n.Deny }) {
		p.FutureWhy = "This version of Kyverno can't add rules to new namespaces."
		if f.Network.future {
			o, err := f.Network.forNewNamespaces(c.Network == NetworkApp)
			if err != nil {
				return nil, err
			}
			p.Future, p.FutureWhy, p.policies = true, "", append(p.policies, o)
		}
		if f.Network.calico {
			o, why := refuseRest(network)
			if p.GlobalWhy = why; why == "" {
				p.Global, p.policies = "Calico", append(p.policies, o...)
			}
		} else if f.Network.cilium != nil {
			o, why := f.Network.refuseRestOnCilium(network, p.Future, c.Network == NetworkApp)
			if p.GlobalWhy = why; why == "" {
				p.Global, p.policies = "Cilium", append(p.policies, o...)
			}
		} else if f.Network.calicoOld {
			p.GlobalWhy = "Calico could also hold one rule for the whole cluster, but its projectcalico.org/v3 API is off here."
		}
		p.ByNameWhy = f.Network.noNames("")
		p.ByName = p.ByNameWhy == ""
	}
	if f.Network != nil && c.Network != NetworkOff {
		err := f.Network.mayTryOut()
		if p.CanTry = err == nil; c.Trial {
			if err != nil {
				return nil, err
			}
			p.policies = tryOut(slices.DeleteFunc(p.policies, func(o *unstructured.Unstructured) bool { return o.GetKind() == "GeneratingPolicy" }))
			p.Whisker, p.WhiskerAt = f.Network.whisker()
		}
	}

	// Without a mesh, the check says so itself.
	if f.Held == nil || f.Network.meshName() != "" {
		if p.Mesh, ps, err = meshFor(ws, c, f.Network); err != nil {
			return nil, err
		}
		p.policies = append(p.policies, ps...)
	} else {
		p.Mesh = []NamespaceMesh{}
	}
	p.Links, p.Pieces = p.linkStates(ws, f.Network), []Piece{}
	if f.Network != nil {
		p.Pieces = append(p.Pieces, f.Network.pieces...)
	}
	p.Ways, p.Doors = []WayState{}, []Door{}
	if f.Network != nil { // last, so that nobody can come in before the rules are there
		ps, p.Ways = f.Network.waysFor(c.Ways, ws)
		p.policies, p.Doors = append(p.policies, ps...), append(p.Doors, f.Network.doors...)
	}

	if c.denies() {
		p.Kubernetes = f.Network.addresses()
	}
	if brand := prefixOf(brandOf(c)); brand != policyPrefix {
		renamePolicies(p.policies, policyPrefix, brand)
	}
	var text strings.Builder
	for i, o := range p.policies {
		b, err := yaml.Marshal(o.Object)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			text.WriteString("---\n")
		}
		text.Write(b)
	}
	p.YAML = text.String()
	sum := sha256.Sum256(append([]byte(p.YAML), effect...))
	p.Digest = hex.EncodeToString(sum[:])
	return p, nil
}

// renamePolicies gives every policy the default brand's name a new name, and follows the names
// between them: a binding's policyName, a targetRef, a ServiceEntry. Only the names change; the
// mark of ours never does.
func renamePolicies(ps []*unstructured.Unstructured, from, to string) {
	renames := map[string]string{}
	for _, o := range ps {
		if n := o.GetName(); strings.HasPrefix(n, from) {
			renames[n] = to + strings.TrimPrefix(n, from)
		}
	}
	for _, o := range ps {
		renameRefs(o.Object, renames)
	}
}

// renameRefs replaces, inside one object, every string that is exactly the name of a renamed policy.
func renameRefs(x any, renames map[string]string) {
	switch v := x.(type) {
	case map[string]any:
		for k, val := range v {
			if s, ok := val.(string); ok {
				if n, ok := renames[s]; ok {
					v[k] = n
					continue
				}
			}
			renameRefs(val, renames)
		}
	case []any:
		for i, val := range v {
			if s, ok := val.(string); ok {
				if n, ok := renames[s]; ok {
					v[i] = n
					continue
				}
			}
			renameRefs(val, renames)
		}
	}
}

// Denies reports whether the rule blocks, rather than only reports, in a namespace.
func (p *Plan) Denies(rule, ns string) bool {
	return p.Choices.Strictness != AuditOnly &&
		!slices.Contains(systemNamespaces, ns) && !slices.Contains(p.audit[rule], ns)
}

// policiesFor makes Kyverno's policies for one rule: one that refuses, and one that only reports in the
// namespaces in audit.
func policiesFor(r Rule, c Choices, audit []string) []*unstructured.Unstructured {
	if c.Strictness == AuditOnly {
		return []*unstructured.Unstructured{policy(r, c, "", "Audit", "NotIn", withSkipped(r))}
	}
	skip := append(withSkipped(r), audit...)
	sort.Strings(skip)
	out := []*unstructured.Unstructured{policy(r, c, "", "Deny", "NotIn", slices.Compact(skip))}
	if r.debug {
		out = append(out, forDebug(out[0], r))
	}
	if len(audit) > 0 {
		out = append(out, policy(r, c, "-report", "Audit", "In", audit))
	}
	return out
}

// withSkipped are the namespaces where a rule never holds.
func withSkipped(r Rule) []string {
	out := slices.Concat(systemNamespaces, r.skip)
	slices.Sort(out)
	return slices.Compact(out)
}

// policy writes one Kyverno policy for a rule, for the namespaces that it holds in.
func policy(r Rule, c Choices, suffix, action, op string, namespaces []string) *unstructured.Unstructured {
	values := make([]any, len(namespaces))
	for i, n := range namespaces {
		values[i] = n
	}
	failure := "Fail"
	if c.Profile == Dev || action == "Audit" {
		failure = "Ignore"
	}
	o := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "policies.kyverno.io/v1",
		"kind":       "ValidatingPolicy",
		"metadata": map[string]any{
			"name":        prefixOf(brandOf(c)) + r.ID + suffix,
			"labels":      map[string]any{managedByLabel: managedBy},
			"annotations": map[string]any{"policies.kyverno.io/title": r.Title, "policies.kyverno.io/description": r.Why},
		},
		"spec": map[string]any{
			"validationActions": []any{action},
			"failurePolicy":     failure,
			"evaluation": map[string]any{
				"admission":  map[string]any{"enabled": true},
				"background": map[string]any{"enabled": true},
			},
			"matchConstraints": map[string]any{
				"namespaceSelector": map[string]any{"matchExpressions": []any{map[string]any{
					"key": "kubernetes.io/metadata.name", "operator": op, "values": values}}},
				"resourceRules": []any{map[string]any{
					"apiGroups": []any{""}, "apiVersions": []any{"v1"},
					"operations": []any{"CREATE", "UPDATE"}, "resources": []any{"pods"}}},
			},
			"validations": []any{map[string]any{"expression": unchanged + " || (" + r.CEL + ")", "message": r.Title + ". " + r.Fix}},
		},
	}}
	if r.adjust != nil {
		r.adjust(o, action)
	}
	return o
}

// unchanged is true for updates that leave the pod's definition alone. Kubernetes makes many
// of those itself. Refusing them would, for example, keep a job that already runs from ever finishing.
// Kyverno passes {} for the old object of a new pod, and the API server passes null.
const unchanged = `(oldObject != null && oldObject != {} && object.spec == oldObject.spec)`
