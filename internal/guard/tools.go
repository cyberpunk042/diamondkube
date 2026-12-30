package guard

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Tools such as cert-manager and Vault hold the most valuable secrets, so they get limits too. But
// they work for the whole cluster, and some of what they need isn't in their own settings. A tool
// that's closed too far often fails weeks later, when a certificate runs out. So each one that we
// know has its own entry here.

// tool is an app that many clusters have, and what it needs that its own settings don't show.
type tool struct {
	name     string
	kind     string   // of infrastructure. "" for our own watcher
	images   []string // how the repository of its image ends
	outside  string   // why it always needs addresses outside the cluster
	everyApp string   // why it connects to every app
	nodes    bool     // it also connects to the nodes, which some networks tell apart from everything outside
	ask      string   // what only a person can know
}

const (
	certManager   = "cert-manager"
	vault         = "Vault"
	vaultOperator = "Vault Secrets Operator"
	externalStore = "External Secrets"
	prometheus    = "Prometheus"
)

var tools = []tool{
	{name: certManager, kind: secrets, images: []string{"cert-manager-controller", "cert-manager-webhook", "cert-manager-cainjector", "cert-manager-startupapicheck"}},
	{name: vault, kind: secrets, images: []string{"hashicorp/vault", "hashicorp/vault-enterprise", "hashicorp/vault-k8s", "hashicorp/vault-csi-provider", "openbao/openbao"},
		ask: "Vault keeps its own settings inside itself, where we can't look. If it creates passwords for a database, or checks logins somewhere else, it would be cut off from that."},
	{name: vaultOperator, kind: secrets, images: []string{"hashicorp/vault-secrets-operator"}},
	{name: externalStore, kind: secrets, images: []string{"external-secrets/external-secrets"}},
	{name: "ExternalDNS", kind: gateways, images: []string{"external-dns/external-dns", "bitnami/external-dns"}, outside: "ExternalDNS updates your DNS provider."},
	{name: argoCD, kind: delivery, images: []string{"argoproj/argocd"}, outside: "Argo CD reads your Git repositories."},
	{name: "Flux", kind: delivery, images: []string{"fluxcd/source-controller", "fluxcd/kustomize-controller", "fluxcd/helm-controller", "fluxcd/notification-controller"}, outside: "Flux reads your Git repositories."},
	{name: "Trivy Operator", kind: security, images: []string{"trivy-operator"}, outside: "Trivy downloads its list of known vulnerabilities, and the images it scans."},
	{name: "Velero", kind: storage, images: []string{"velero/velero"}, outside: "Velero keeps its backups outside the cluster."},
	{name: "DiamondKube", images: []string{"diamondkube"}, outside: "Its watcher sends you messages."},
	{name: "Sealed Secrets", kind: secrets, images: []string{"sealed-secrets-controller"}},
	{name: prometheus, kind: observing, images: []string{"prometheus/prometheus", "prometheus/alertmanager", "prometheus-operator/prometheus-operator", "kube-state-metrics/kube-state-metrics"},
		everyApp: "Prometheus collects metrics from your apps.", outside: "Prometheus also collects them from your nodes, and Alertmanager sends you messages.", nodes: true},
	{name: "Grafana", kind: observing, images: []string{"grafana/grafana"}},
	{name: "ingress-nginx", kind: gateways, images: []string{"ingress-nginx/controller"}, everyApp: "It sends visitors to your apps, also to those you add later."},
	{name: "Contour", kind: gateways, images: []string{"projectcontour/contour"}, everyApp: "It sends visitors to your apps, also to those you add later."},
	{name: "Kong", kind: gateways, images: []string{"kong", "kong/kong-gateway", "kong/kubernetes-ingress-controller"}, everyApp: "It sends visitors to your apps, also to those you add later."},
	{name: "HAProxy", kind: gateways, images: []string{"haproxytech/kubernetes-ingress"}, everyApp: "It sends visitors to your apps, also to those you add later."},
	{name: "NGINX", kind: gateways, images: []string{"nginx/nginx-ingress", "nginx/nginx-ingress-controller"}, everyApp: "It sends visitors to your apps, also to those you add later."},
	{name: "Envoy Gateway", kind: gateways, images: []string{"envoyproxy/gateway"}, everyApp: "It sends visitors to your apps, also to those you add later."},
	{name: "Traefik", kind: gateways, images: []string{"traefik", "mirrored-library-traefik"}, everyApp: "It sends visitors to your apps, also to those you add later."},
}

// Programs that collect metrics from other apps.
var collectorImages = []string{"prometheus/prometheus", "bitnami/prometheus", "victoriametrics/vmagent", "grafana/alloy", "grafana/agent",
	"opentelemetry-collector", "opentelemetry-collector-contrib", "opentelemetry-collector-k8s", "datadog/agent", "library/telegraf", "telegraf"}

// fromImage tells whether an image is one of these, whatever its version, and also from a mirror:
// registry.example.com/mirror/envoyproxy/envoy:v1.40 ends in envoyproxy/envoy.
func fromImage(image string, endings []string) bool {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	return slices.ContainsFunc(endings, func(e string) bool { return image == e || strings.HasSuffix(image, "/"+e) })
}

// images lists the images of an app's own containers.
func images(w Workload) (out []string) {
	l, _, _ := unstructured.NestedSlice(w.Pod, "spec", "containers")
	for _, c := range l {
		out = append(out, str(c.(map[string]any), "image"))
	}
	return out
}

// toolOf recognises a tool by its main image, wherever it was installed.
func toolOf(w Workload) *tool {
	l := images(w)
	if len(l) == 0 {
		return nil
	}
	for i := range tools {
		if fromImage(l[0], tools[i].images) {
			return &tools[i]
		}
	}
	return nil
}

// need is something outside the cluster that a tool can't work without.
type need struct {
	to, why string
	ports   []any // none means all
}

// needs notes that the tools in a namespace connect to something. The first reason stays.
func (n *Network) needs(ns string, x need) {
	if !slices.ContainsFunc(n.tools[ns].needs, func(y need) bool { return y.to == x.to }) {
		t := n.tools[ns]
		t.needs = append(t.needs, x)
		n.tools[ns] = t
	}
}

// toolFacts is what we know about the tools in one namespace.
type toolFacts struct {
	names    []string
	needs    []need
	everyApp string
	ask      string
	nodes    bool
}

const (
	outsideCluster = "Everything outside the cluster"
	solverLabel    = "acme.cert-manager.io/http01-solver" // on the pod that answers Let's Encrypt
	solverPolicy   = policyPrefix + "allow-certificate-checks"
	metricsPolicy  = policyPrefix + "allow-metrics"
)

var (
	// Settings that name a cloud, and settings that give a tool its own key for it.
	cloudSetting = regexp.MustCompile(`(?i)awskms|gcpckms|azurekeyvault|ocikms|route53|clouddns|azuredns|"(aws|gcpsm|azurekv)"|--provider=(aws|google|azure)|velero-plugin-for-(aws|gcp|microsoft)`)
	ownKey       = regexp.MustCompile(`(?i)accessKeyID|secretRef|serviceAccountSecretRef|clientSecretSecretRef|AWS_ACCESS_KEY_ID|AWS_SHARED_CREDENTIALS_FILE|GOOGLE_APPLICATION_CREDENTIALS|AZURE_CREDENTIALS_FILE`)
	seal         = regexp.MustCompile(`(?i)awskms|gcpckms|azurekeyvault|ocikms`)
)

// cloudKeys leaves the cloud's credentials open for a tool that uses the cloud with no key of its own.
func (n *Network) cloudKeys(ns, text, why string) {
	if cloudSetting.MatchString(text) && !ownKey.MatchString(text) && !n.ownIdentity[ns] && n.cloud[ns] == "" {
		n.cloud[ns] = why + " It has no key of its own that we can see, so it gets one from there."
	}
}

// findTools reads which tools run where.
func (n *Network) findTools(ws []Workload) {
	for _, w := range ws {
		if slices.ContainsFunc(images(w), func(i string) bool { return fromImage(i, collectorImages) }) {
			from := w.Namespace
			if host, _, _ := unstructured.NestedBool(w.Pod, "spec", "hostNetwork"); host {
				from = "" // it connects as its node
			}
			if !slices.Contains(n.collectors, from) {
				n.collectors = append(n.collectors, from)
			}
		}
		t := toolOf(w)
		if t == nil {
			continue
		}
		x := n.tools[w.Namespace]
		if !slices.Contains(x.names, t.name) {
			x.names = append(x.names, t.name)
		}
		if t.everyApp != "" {
			x.everyApp = t.everyApp
		}
		x.nodes = x.nodes || t.nodes
		if t.ask != "" {
			x.ask = t.ask
		}
		n.tools[w.Namespace] = x
		b, _ := json.Marshal(w.Pod)
		if t.outside != "" {
			n.needs(w.Namespace, need{to: outsideCluster, why: t.outside})
			n.cloudKeys(w.Namespace, string(b), t.name+" works with your cloud.")
		}
		if t.name == vault {
			n.unseals(w.Namespace, string(b))
		}
	}
	slices.Sort(n.collectors)
}

// unseals notices a Vault that needs a key in the cloud to open itself. Without it, Vault stays
// closed after its next restart.
func (n *Network) unseals(ns, text string) {
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") || !seal.MatchString(line) {
			continue
		}
		n.needs(ns, need{to: outsideCluster, why: "Vault opens itself with a key in your cloud after each restart."})
		n.cloudKeys(ns, text, "Vault opens itself with a key in your cloud.")
		return
	}
}

// homes lists the namespaces where a tool runs.
func (n *Network) homes(name string) (out []string) {
	for _, ns := range slices.Sorted(maps.Keys(n.tools)) {
		if slices.Contains(n.tools[ns].names, name) {
			out = append(out, ns)
		}
	}
	return out
}

// toolSettings are the custom objects that tell a tool where to connect to.
var toolSettings = []struct {
	gvr  schema.GroupVersionResource
	tool string
	at   []string // where its spec names the kind of service
}{
	{schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "issuers"}, certManager, []string{"spec"}},
	{schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "clusterissuers"}, certManager, []string{"spec"}},
	{schema.GroupVersionResource{Group: "external-secrets.io", Version: "v1", Resource: "secretstores"}, externalStore, []string{"spec", "provider"}},
	{schema.GroupVersionResource{Group: "external-secrets.io", Version: "v1", Resource: "clustersecretstores"}, externalStore, []string{"spec", "provider"}},
	{schema.GroupVersionResource{Group: "external-secrets.io", Version: "v1beta1", Resource: "secretstores"}, externalStore, []string{"spec", "provider"}},
	{schema.GroupVersionResource{Group: "external-secrets.io", Version: "v1beta1", Resource: "clustersecretstores"}, externalStore, []string{"spec", "provider"}},
	{schema.GroupVersionResource{Group: "secrets.hashicorp.com", Version: "v1beta1", Resource: "vaultconnections"}, vaultOperator, []string{"spec"}},
	{schema.GroupVersionResource{Group: "secrets-store.csi.x-k8s.io", Version: "v1", Resource: "secretproviderclasses"}, vault, nil},
}

// configured reads one of those objects.
func (n *Network) configured(name string, at []string, o unstructured.Unstructured) {
	b, _ := json.Marshal(o.Object["spec"])
	text, what := string(b), o.GetKind()+" "+o.GetName()
	if at == nil && str(o.Object, "spec", "provider") != "vault" {
		return // other providers of this kind run as part of their node
	}
	kind, _, _ := unstructured.NestedMap(o.Object, at...)
	if len(at) == 0 {
		kind = nil
	}
	_, acme := kind["acme"]
	inside := false
	for _, k := range []string{"ca", "selfSigned", "kubernetes", "fake"} { // these need no other service
		_, ok := kind[k]
		inside = inside || ok
	}
	if acme && strings.Contains(text, `"http01"`) {
		n.solver = true
	}
	for _, ns := range n.homes(name) {
		found := n.connects(text, ns, name+" uses it for the "+what+".")
		switch {
		case acme:
			where := "a certificate service"
			if m := website.FindStringSubmatch(text); m != nil {
				where = m[1]
			}
			n.needs(ns, need{to: "Websites and name servers outside the cluster", why: "cert-manager gets certificates from " + where + ", and first checks your site and its name itself.",
				ports: []any{port(int64(443), "TCP"), port(int64(80), "TCP"), port(int64(53), "UDP"), port(int64(53), "TCP")}})
			n.cloudKeys(ns, text, "cert-manager changes names at your cloud.")
			for _, k := range slices.Sorted(maps.Keys(n.services)) { // the check of your site arrives at your own front door
				s := n.services[k]
				if s.Spec.Type != corev1.ServiceTypeClusterIP && slices.ContainsFunc(s.Spec.Ports, func(p corev1.ServicePort) bool { return p.Port == 80 }) {
					n.use(s.Namespace, s.Name, ns, "cert-manager checks your site through it.")
				}
			}
		case !found && !inside:
			n.needs(ns, need{to: outsideCluster, why: fmt.Sprintf("The %s uses a service there.", what)})
			n.cloudKeys(ns, text, name+" works with your cloud.")
		}
	}
}

// injected finds apps whose pods get a helper that fetches secrets from Vault. Their settings only
// say that they want one, not where Vault is.
func (n *Network) injected(ws []Workload) {
	const annotation = "vault.hashicorp.com/"
	address := ""
	for _, w := range ws {
		l, _, _ := unstructured.NestedSlice(w.Pod, "spec", "containers")
		for _, c := range l {
			env, _, _ := unstructured.NestedSlice(c.(map[string]any), "env")
			for _, e := range env {
				if e := e.(map[string]any); str(e, "name") == "AGENT_INJECT_VAULT_ADDR" {
					address = str(e, "value")
				}
			}
		}
	}
	for _, w := range ws {
		if v := w.Annotations[annotation+"agent-inject"]; v != "true" && v != "1" && v != "t" && v != "T" && v != "TRUE" && v != "True" {
			continue
		}
		at := address
		if own := w.Annotations[annotation+"service"]; own != "" {
			at = own
		}
		if !n.connects(at, w.Namespace, w.Name+" gets its secrets from Vault.") {
			n.sites(at, w.Namespace)
		}
	}
}

// collected settles who may collect metrics. An address or a port can't be known for sure, so the
// collector's whole namespace may connect.
func (n *Network) collected() {
	for ns, m := range n.metrics {
		switch {
		case slices.Contains(n.collectors, ""):
			n.shared[ns] = m.why + " The program that collects them uses its node's network, so we can't tell it apart from others."
			delete(n.metrics, ns)
		case len(n.collectors) == 0 && m.sure:
			n.shared[ns] = m.why + " We couldn't find what collects them."
			delete(n.metrics, ns)
		case len(n.collectors) == 0: // the mark comes with many tools, and nothing here reads it
			delete(n.metrics, ns)
		}
	}
}

// metrics is why an app's numbers are collected.
type metrics struct {
	why  string
	sure bool // someone set up the collecting, and it isn't just a mark
}

// quietOperator recognises what the Prometheus Operator runs. That operator never connects to it: its
// source has no network client, and only works through Kubernetes (read in v0.96.0).
func quietOperator(w Workload) bool {
	t := toolOf(w)
	return t != nil && t.name == prometheus && slices.Contains([]string{"Prometheus", "PrometheusAgent", "Alertmanager"}, w.Operator)
}

// metricsFrom notes why Prometheus reads something in a namespace. A sure reason stays.
func (n *Network) metricsFrom(ns, why string, sure bool) {
	if !n.metrics[ns].sure {
		n.metrics[ns] = metrics{why, sure}
	}
}

// allowMetrics opens a namespace to the programs that collect metrics.
func (n *Network) allowMetrics(ns string) (*Opening, *unstructured.Unstructured) {
	m, ok := n.metrics[ns]
	if !ok {
		m, ok = n.metrics[""]
	}
	from := slices.DeleteFunc(slices.Clone(n.collectors), func(c string) bool { return c == ns })
	if !ok || len(from) == 0 {
		return nil, nil
	}
	return &Opening{Service: "Metrics", From: from, Why: m.why}, networkPolicy(ns, metricsPolicy, map[string]any{
		"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"}, "ingress": []any{map[string]any{"from": []any{fromSpaces(from)}}}})
}

// fromSpaces is the part of a network rule that names whole namespaces.
func fromSpaces(from []string) map[string]any {
	var values []any
	for _, f := range from {
		values = append(values, f)
	}
	return map[string]any{"namespaceSelector": map[string]any{"matchExpressions": []any{
		map[string]any{"key": "kubernetes.io/metadata.name", "operator": "In", "values": values}}}}
}

// allowSolver lets a certificate service check your site. cert-manager starts a pod for that next to
// the app, for a minute, every few weeks. If the check can't get in, the certificate runs out.
func allowSolver(ns string) *unstructured.Unstructured {
	return networkPolicy(ns, solverPolicy, map[string]any{
		"podSelector": map[string]any{"matchLabels": map[string]any{solverLabel: "true"}}, "policyTypes": []any{"Ingress"},
		"ingress": []any{map[string]any{"ports": []any{port(int64(8089), "TCP")}}}})
}
