package play

import (
	"cmp"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/cel-go/cel"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
)

// object is anything that the cluster holds, as it is in JSON. So nothing gets lost that we don't know.
type object = map[string]any

// kind is one sort of object that the cluster knows.
type kind struct {
	schema.GroupVersionResource
	Kind string
	flat bool // it belongs to no namespace
}

func (k kind) apiVersion() string { return k.GroupVersion().String() }

// builtIn is what Kubernetes has by itself. The others come from custom resource definitions, as in a real cluster.
var builtIn = func() (out []kind) {
	for _, l := range []string{
		"v1 *namespaces/Namespace *nodes/Node pods/Pod services/Service configmaps/ConfigMap secrets/Secret serviceaccounts/ServiceAccount events/Event endpoints/Endpoints persistentvolumeclaims/PersistentVolumeClaim",
		"apps/v1 deployments/Deployment statefulsets/StatefulSet daemonsets/DaemonSet replicasets/ReplicaSet",
		"batch/v1 jobs/Job cronjobs/CronJob",
		"networking.k8s.io/v1 networkpolicies/NetworkPolicy ingresses/Ingress *ingressclasses/IngressClass",
		"coordination.k8s.io/v1 leases/Lease",
		"rbac.authorization.k8s.io/v1 roles/Role rolebindings/RoleBinding *clusterroles/ClusterRole *clusterrolebindings/ClusterRoleBinding",
		"policy/v1 poddisruptionbudgets/PodDisruptionBudget",
		"discovery.k8s.io/v1 endpointslices/EndpointSlice",
		"admissionregistration.k8s.io/v1 *validatingwebhookconfigurations/ValidatingWebhookConfiguration *mutatingwebhookconfigurations/MutatingWebhookConfiguration *validatingadmissionpolicies/ValidatingAdmissionPolicy *validatingadmissionpolicybindings/ValidatingAdmissionPolicyBinding",
		"apiextensions.k8s.io/v1 *customresourcedefinitions/CustomResourceDefinition",
		"apiregistration.k8s.io/v1 *apiservices/APIService",
		"authorization.k8s.io/v1 *selfsubjectaccessreviews/SelfSubjectAccessReview",
	} {
		words := strings.Fields(l)
		gv, _ := schema.ParseGroupVersion(words[0])
		for _, w := range words[1:] {
			name, flat := strings.CutPrefix(w, "*")
			plural, one, _ := strings.Cut(name, "/")
			out = append(out, kind{gv.WithResource(plural), one, flat})
		}
	}
	return out
}()

// Cluster is a pretend cluster. Everything in it is guarded by one lock, so its answers always fit together.
type Cluster struct {
	mu      sync.Mutex
	objects map[string]map[string]object // by group and resource, then by namespace/name
	count   int                          // of changes. It's also the version of the newest object
	now     func() time.Time

	alerts  []alert                 // what KubeArmor saw
	files   map[string]bool         // what programs saved in containers: pod, container and path
	refused map[string]refusal      // why an app got no new pod, by the object that wanted one
	failing map[string]time.Time    // since when a pod's health check fails
	triedAt map[string]int          // which change came last when it was tried
	Started func(deployment string) // tells that an app's first pod is ready, if anyone wants to know
	told    map[string]bool
	chart   chart // Kyverno's standard policies, as they were last installed

	language *cel.Env
	programs map[string]cel.Program // by their text
}

//go:embed cluster.yaml
var tools []byte // the nodes, and what protects them

//go:embed shop.yaml
var shop []byte

// New makes the cluster of the demo.
func New() (*Cluster, error) { return With(shop) }

// With makes a cluster that runs these apps instead.
func With(apps []byte) (*Cluster, error) { return from(slices.Concat(tools, []byte("\n---\n"), apps)) }

// from makes a cluster with these objects in it. @NOW@ in them stands for the current time.
func from(manifests []byte) (*Cluster, error) {
	c := &Cluster{objects: map[string]map[string]object{}, now: time.Now, files: map[string]bool{}, told: map[string]bool{},
		refused: map[string]refusal{}, failing: map[string]time.Time{}, triedAt: map[string]int{}, programs: map[string]cel.Program{}}
	at := time.Now().Add(-26 * time.Hour)
	c.now = func() time.Time { return at }
	d := yamlutil.NewYAMLOrJSONDecoder(strings.NewReader(strings.ReplaceAll(string(manifests), "@NOW@", stamp(time.Now()))), 4096)
	for {
		o := object{}
		if err := d.Decode(&o); err != nil {
			if err.Error() == "EOF" {
				break
			}
			return nil, err
		}
		if len(o) == 0 {
			continue
		}
		k, ok := c.kindOf(o)
		if !ok {
			return nil, fmt.Errorf("%v %v: the cluster doesn't know this kind", o["apiVersion"], o["kind"])
		}
		o = clone(o)
		fill(o, k)
		switch k.Kind {
		case "Pod":
			c.newPod(o)
		case "Namespace":
			c.account(o)
			fallthrough
		default:
			c.keep(k, o)
		}
	}
	// Its apps have been running for a while.
	for range 3 {
		c.settle(c.now())
		at = at.Add(startsIn)
	}
	c.now = time.Now
	return c, nil
}

func (k kind) id() string { return k.Group + "/" + k.Resource }

// kinds lists everything that this cluster knows now.
func (c *Cluster) kinds() []kind {
	out := slices.Clone(builtIn)
	for _, o := range c.all("apiextensions.k8s.io/customresourcedefinitions") {
		for _, v := range list(at(o, "spec", "versions")) {
			out = append(out, kind{schema.GroupVersionResource{Group: text(o, "spec", "group"), Version: text(v, "name"), Resource: text(o, "spec", "names", "plural")},
				text(o, "spec", "names", "kind"), text(o, "spec", "scope") == "Cluster"})
		}
	}
	return out
}

// kindOf finds the kind that an object says it is. It isn't there for one that nobody installed.
func (c *Cluster) kindOf(o object) (kind, bool) {
	l := c.kinds()
	i := slices.IndexFunc(l, func(k kind) bool { return k.Kind == o["kind"] && k.apiVersion() == o["apiVersion"] })
	if i < 0 {
		return kind{}, false
	}
	return l[i], true
}

func place(o object) string {
	return text(o, "metadata", "namespace") + "/" + text(o, "metadata", "name")
}

// all lists the objects of a kind, by name.
func (c *Cluster) all(id string) (out []object) {
	m := c.objects[id]
	for _, k := range sorted(m) {
		out = append(out, m[k])
	}
	return out
}

// sorted lists the keys of a map, always in the same order.
func sorted[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// keep writes an object, with what Kubernetes adds to every one.
func (c *Cluster) keep(k kind, o object) {
	c.count++
	m := meta(o)
	if m["uid"] == nil {
		m["uid"] = fmt.Sprintf("00000000-0000-4000-8000-%012d", c.count)
	}
	if m["creationTimestamp"] == nil {
		m["creationTimestamp"] = stamp(c.now())
	}
	m["resourceVersion"] = strconv.Itoa(c.count)
	if o["spec"] != nil { // the generation counts the changes of what someone wants
		old := c.objects[k.id()][place(o)]
		n := number(at(old, "metadata", "generation"))
		if old == nil || !reflect.DeepEqual(old["spec"], o["spec"]) {
			n++
		}
		m["generation"] = n
	}
	if c.objects[k.id()] == nil {
		c.objects[k.id()] = map[string]object{}
	}
	c.objects[k.id()][place(o)] = o
}

// drop removes an object, and everything that belongs to it.
func (c *Cluster) drop(k kind, key string) {
	o := c.objects[k.id()][key]
	delete(c.objects[k.id()], key)
	c.count++
	uid := text(o, "metadata", "uid")
	for _, x := range c.kinds() {
		for _, y := range c.all(x.id()) {
			owned := slices.ContainsFunc(list(at(y, "metadata", "ownerReferences")), func(r any) bool { return uid != "" && text(r, "uid") == uid })
			if owned || k.Kind == "Namespace" && text(y, "metadata", "namespace") == text(o, "metadata", "name") {
				c.drop(x, place(y))
			}
		}
	}
}

// fill adds what the real API server fills in, as far as anyone here reads it.
func fill(o object, k kind) {
	m := meta(o)
	if !k.flat && text(m, "namespace") == "" {
		m["namespace"] = "default"
	}
	switch k.Kind {
	case "Namespace":
		set(o, text(m, "name"), "metadata", "labels", "kubernetes.io/metadata.name")
		set(o, "Active", "status", "phase")
	case "Secret":
		o["type"] = cmp.Or(text(o, "type"), "Opaque")
		for k, v := range words(o["stringData"]) {
			set(o, base64.StdEncoding.EncodeToString([]byte(v)), "data", k)
		}
		delete(o, "stringData")
	case "Service":
		s := o["spec"].(object)
		s["type"] = cmp.Or(text(s, "type"), "ClusterIP")
		for _, p := range list(s["ports"]) {
			p := p.(object)
			p["protocol"] = cmp.Or(text(p, "protocol"), "TCP")
			if p["targetPort"] == nil {
				p["targetPort"] = p["port"]
			}
		}
		if text(s, "clusterIP") == "" && text(s, "type") != "ExternalName" {
			s["clusterIP"] = address("10.96", place(o))
		}
		if ip := text(s, "clusterIP"); ip != "" {
			s["clusterIPs"] = []any{ip}
		}
	case "Pod":
		podSpec(o["spec"])
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
		if k.Kind != "DaemonSet" && k.Kind != "Job" && at(o, "spec", "replicas") == nil {
			set(o, int64(1), "spec", "replicas")
		}
		podSpec(at(o, "spec", "template", "spec"))
		if how := map[string]string{"Deployment": "strategy", "StatefulSet": "updateStrategy", "DaemonSet": "updateStrategy"}[k.Kind]; how != "" && at(o, "spec", how) == nil {
			set(o, "RollingUpdate", "spec", how, "type")
		}
	case "CronJob":
		podSpec(at(o, "spec", "jobTemplate", "spec", "template", "spec"))
	case "NetworkPolicy":
		s, _ := o["spec"].(object)
		if s != nil && s["policyTypes"] == nil {
			s["policyTypes"] = []any{"Ingress"}
			if s["egress"] != nil {
				s["policyTypes"] = []any{"Ingress", "Egress"}
			}
		}
	}
}

// podSpec fills in what Kubernetes sets by itself in a pod's settings.
func podSpec(v any) {
	s, _ := v.(object)
	if s == nil {
		return
	}
	for _, f := range [][2]string{{"restartPolicy", "Always"}, {"dnsPolicy", "ClusterFirst"}, {"schedulerName", "default-scheduler"}} {
		if s[f[0]] == nil {
			s[f[0]] = f[1]
		}
	}
	if s["securityContext"] == nil {
		s["securityContext"] = object{}
	}
	for _, l := range []string{"containers", "initContainers"} {
		for _, ct := range list(s[l]) {
			for _, p := range list(ct.(object)["ports"]) {
				p := p.(object)
				p["protocol"] = cmp.Or(text(p, "protocol"), "TCP")
			}
		}
	}
}

// address makes up an address that stays the same for the same name.
func address(net, name string) string {
	h := fnv.New32a()
	h.Write([]byte(name))
	n := h.Sum32() % (250 * 250)
	return fmt.Sprintf("%s.%d.%d", net, 1+n/250, 2+n%250)
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

// The rest reads and writes nested maps without a word when something isn't there.

// meta is an object's metadata, which is added if it isn't there.
func meta(o object) object {
	m, _ := o["metadata"].(object)
	if m == nil {
		m = object{}
		o["metadata"] = m
	}
	return m
}

// at follows a path into nested maps.
func at(v any, path ...string) any {
	for _, p := range path {
		m, _ := v.(object)
		v = m[p]
	}
	return v
}

func text(v any, path ...string) string { s, _ := at(v, path...).(string); return s }

func list(v any) []any { l, _ := v.([]any); return l }

// number reads a whole number, in any of the forms that JSON and YAML leave behind.
func number(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case float64:
		return int64(n)
	case int:
		return int64(n)
	}
	return 0
}

// set writes into nested maps, and adds those that aren't there.
func set(o object, v any, path ...string) {
	for _, p := range path[:len(path)-1] {
		m, _ := o[p].(object)
		if m == nil {
			m = object{}
			o[p] = m
		}
		o = m
	}
	o[path[len(path)-1]] = v
}

// words reads labels, or another map of texts.
func words(v any) labels.Set {
	out := labels.Set{}
	m, _ := v.(object)
	for k, x := range m {
		out[k], _ = x.(string)
	}
	return out
}

// clone copies an object the way a round over the network would. So numbers also become what they'd be there.
func clone(o object) object {
	b, err := json.Marshal(o)
	if err != nil {
		panic(err) // only things that came from JSON are in here
	}
	out := object{}
	if err := utiljson.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

// picks tells whether a selector in an object picks these labels. An empty one picks everything.
func picks(sel any, l labels.Set) bool {
	for k, v := range words(at(sel, "matchLabels")) {
		if x, ok := l[k]; !ok || x != v {
			return false
		}
	}
	for _, e := range list(at(sel, "matchExpressions")) {
		v, there := l[text(e, "key")]
		in := slices.Contains(list(at(e, "values")), any(v))
		switch text(e, "operator") {
		case "In":
			if !there || !in {
				return false
			}
		case "NotIn":
			if there && in {
				return false
			}
		case "Exists":
			if !there {
				return false
			}
		case "DoesNotExist":
			if there {
				return false
			}
		}
	}
	return true
}
