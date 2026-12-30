package guard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func image(name string, reads ...string) map[string]any {
	var env []any
	for _, s := range reads {
		env = append(env, map[string]any{"name": "X", "valueFrom": map[string]any{"secretKeyRef": map[string]any{"name": s, "key": "k"}}})
	}
	return map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": name, "env": env}}}}
}

// dataShop has a database of CloudNativePG with two copies, its operator, and an ordinary Redis.
func dataShop() ([]Workload, *Network) {
	yes := true
	app := func(ns, name, img string, reads ...string) Workload {
		l := map[string]string{"app": name}
		return Workload{Namespace: ns, Kind: "Deployment", Name: name, Selector: l, Labels: l, Pod: image(img, reads...)}
	}
	copyOf := func(name, role string) Workload {
		l := map[string]string{"cnpg.io/cluster": "orders", "cnpg.io/podRole": "instance", "cnpg.io/instanceName": name, "cnpg.io/instanceRole": role}
		return Workload{Namespace: "shop", Kind: "Pod", Name: name, Selector: l, Labels: l, Operator: "Cluster", group: "postgresql.cnpg.io", Pod: image("ghcr.io/cloudnative-pg/postgresql:18.1")}
	}
	ws := gather([]Workload{
		copyOf("orders-1", "replica"), copyOf("orders-2", "primary"),
		app("cnpg-system", "operator", "ghcr.io/cloudnative-pg/cloudnative-pg:1.28.0"),
		app("shop", "web", "acme/web", "orders-app"), app("shop", "mail", "acme/mail", "mail-key"), app("shop", "quiet", "acme/quiet"),
		app("shop", "cache", "docker.io/library/redis:8", "cache-password"), app("shop", "cart", "acme/cart", "cache-password"),
		app("far", "copycat", "acme/x", "orders-app"),
	})
	n := newNetwork()
	n.dns = []string{"kube-system/dns"}
	n.services["kube-system/dns"] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "dns"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"k": "dns"}, Ports: []corev1.ServicePort{{Port: 53, Protocol: "UDP"}}}}
	n.services["shop/orders-rw"] = allCopies(corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "orders-rw", OwnerReferences: []metav1.OwnerReference{{APIVersion: "postgresql.cnpg.io/v1", Kind: "Cluster", Name: "orders", Controller: &yes}}},
		Spec: corev1.ServiceSpec{Selector: map[string]string{"cnpg.io/cluster": "orders", "cnpg.io/instanceRole": "primary"}, Ports: []corev1.ServicePort{{Port: 5432, TargetPort: intstr.FromInt32(5432), Protocol: "TCP"}}}})
	n.findCallers(ws, nil)
	n.findPieces(ws, nil)
	return ws, n
}

func TestStoresAreFound(t *testing.T) {
	t.Parallel()
	ws, n := dataShop()
	if len(ws) != 8 {
		t.Fatalf("the two copies are one database: %v", len(ws))
	}
	if ws[0].id() != "shop/Cluster/orders" || len(ws[0].Selector) != 2 {
		t.Errorf("%s %v", ws[0].id(), ws[0].Selector)
	}
	got := map[string]Piece{}
	for _, s := range n.pieces {
		got[s.Product] = s
	}
	pg, redis := got["PostgreSQL"], got["Redis"]
	if len(got) != 2 || pg.Runner != "CloudNativePG" || !slices.Equal(pg.Ports, []int32{5432}) || !slices.Equal(redis.Ports, []int32{6379}) {
		t.Fatalf("%+v", n.pieces)
	}
	who := func(s Piece) (out []string) {
		for _, u := range s.Users {
			out = append(out, u.App)
		}
		return out
	}
	// Someone in another namespace can have another Secret with the same name.
	if !slices.Equal(who(pg), []string{"shop/Deployment/web"}) || !slices.Equal(who(redis), []string{"shop/Deployment/cart"}) {
		t.Errorf("%v %v", who(pg), who(redis))
	}
	if !slices.Equal(pg.Maybe, []string{"shop/Deployment/mail"}) {
		t.Errorf("%v", pg.Maybe)
	}
	if n.shared["shop"] != "" || n.run["shop"] == "" {
		t.Error("a known operator doesn't leave the namespace open, except for the mesh")
	}
}

func TestDatabaseRules(t *testing.T) {
	t.Parallel()
	ws, n := dataShop()
	n.appTalks["shop/Cluster/orders"] = "It uses Kubernetes."
	_, ps := networkFor(ws, Choices{Network: NetworkApp}, n)
	rules := map[string]networkingv1.NetworkPolicy{}
	for _, o := range ps {
		var p networkingv1.NetworkPolicy
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &p); err != nil {
			t.Fatal(err)
		}
		if how := broad(p, func(ns string) bool { return true }); how != "" {
			t.Errorf("%s is too broad: %s", p.Name, how)
		}
		rules[p.Namespace+"/"+p.Name] = p
	}
	in := map[string]string{} // who may connect to the database, and where
	for _, r := range rules["shop/"+appPrefix+"cluster-orders"].Spec.Ingress {
		for _, f := range r.From {
			if a := f.PodSelector.MatchLabels["app"]; a != "" {
				for _, p := range r.Ports {
					in[a] += p.Port.String() + " "
				}
			}
		}
	}
	if in["web"] != "5432 " || len(strings.Fields(in["operator"])) != 2 || len(in) != 2 {
		t.Errorf("%v", in)
	}
	// A job that copies the data to a new pod has only the name of the cluster in its labels.
	for _, side := range []string{"-in", "-out"} {
		p, ok := rules["shop/"+familyPrefix+"orders"+side]
		if !ok || fmt.Sprint(p.Spec.PodSelector.MatchLabels) != "map[cnpg.io/cluster:orders]" {
			t.Errorf("%s: %+v", side, p.Spec)
		}
	}
	if out := rules["cnpg-system/"+appPrefix+"deployment-operator"].Spec.Egress; !slices.ContainsFunc(out, func(r networkingv1.NetworkPolicyEgressRule) bool {
		return len(r.To) == 1 && r.To[0].PodSelector != nil && r.To[0].PodSelector.MatchLabels["cnpg.io/cluster"] == "orders"
	}) {
		t.Errorf("the operator can't get to its database: %+v", out)
	}
	// Without the operator, its namespace stays open as before.
	ws = slices.DeleteFunc(ws, func(w Workload) bool { return w.Name == "operator" })
	n.findPieces(ws, nil)
	if !strings.Contains(n.shared["shop"], "couldn't find the operator") {
		t.Error(n.shared["shop"])
	}
}

func TestStoreImages(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]string{
		"postgres:18": "PostgreSQL", "docker.io/bitnami/postgresql:17": "PostgreSQL", "ghcr.io/zalando/spilo-17:4.0-p3": "PostgreSQL", "mcr.microsoft.com/mssql/server:2025-latest": "SQL Server", "acme/server": "",
		"quay.io/strimzi/kafka:1.0.0-kafka-4.2.0": "Kafka", "quay.io/prometheuscommunity/postgres-exporter": "", "oliver006/redis_exporter": "", "registry.example.com:5000/mirror/mongo@sha256:" + strings.Repeat("a", 64): "MongoDB",
	} {
		got := ""
		if s := storeOf(Workload{Pod: image(name)}); s != nil {
			got = s.name
		}
		if got != want {
			t.Errorf("%s: %q, not %q", name, got, want)
		}
	}
	waits := Workload{Pod: map[string]any{"spec": map[string]any{"initContainers": []any{map[string]any{"image": "postgres"}}, "containers": []any{map[string]any{"image": "acme/web"}}}}}
	if storeOf(waits) != nil {
		t.Error("an app that waits for its database isn't one")
	}
}

func TestRunners(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		group  string
		labels map[string]string
		want   string
	}{
		{"", map[string]string{"cnpg.io/cluster": "x"}, ""}, // only the owner of a pod is sure
		{"core.strimzi.io", map[string]string{"strimzi.io/cluster": "k"}, strimzi},
		{"rabbitmq.com", map[string]string{partName: "bus"}, "the RabbitMQ operator"},
		{"databases.example.com", map[string]string{partName: "db"}, ""},
	} {
		got := ""
		if r := runnerOf(x.group, x.labels); r != nil {
			got = r.name
		}
		if got != x.want {
			t.Errorf("%+v: %q", x, got)
		}
	}
	if s := allCopies(corev1.Service{Spec: corev1.ServiceSpec{Selector: map[string]string{"cnpg.io/cluster": "x", "cnpg.io/instanceRole": "primary"}}}); len(s.Spec.Selector) != 2 {
		t.Error("someone else's service changed")
	}
}

func TestStrimziKeepsItsOwnRules(t *testing.T) {
	t.Parallel()
	rule := func(change func(o map[string]any)) string {
		o := map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": map[string]any{"name": "k-network-policy-kafka", "namespace": "shop",
			"ownerReferences": []any{map[string]any{"apiVersion": "kafka.strimzi.io/v1", "kind": "Kafka", "name": "k", "uid": "1"}}},
			"spec": map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{strimziName: "k-kafka"}}, "policyTypes": []any{"Ingress"}, "ingress": []any{map[string]any{}}}}
		change(o)
		return strimziPart(unstructured.Unstructured{Object: o})
	}
	if got := rule(func(map[string]any) {}); got != "k-kafka" {
		t.Error(got)
	}
	if got := rule(func(o map[string]any) { o["spec"].(map[string]any)["egress"] = []any{map[string]any{}} }); got != "" {
		t.Error("one about what it connects to isn't Strimzi's")
	}
	if got := rule(func(o map[string]any) { delete(o["metadata"].(map[string]any), "ownerReferences") }); got != "" {
		t.Error("anyone can write one with this name")
	}
	l := map[string]string{"strimzi.io/cluster": "k", strimziName: "k-kafka"}
	ws := gather([]Workload{{Namespace: "shop", Kind: "Pod", Name: "k-0", Operator: "StrimziPodSet", group: "core.strimzi.io", Selector: l, Labels: l, Pod: image("quay.io/strimzi/kafka:1.0.0")},
		{Namespace: "ops", Kind: "Deployment", Name: "strimzi", Selector: map[string]string{"a": "b"}, Labels: map[string]string{"a": "b"}, Pod: image("quay.io/strimzi/operator:1.0.0")}})
	n := newNetwork()
	n.guard("shop", strimziName, "k-kafka")
	n.dns = []string{"kube-system/dns"}
	n.findPieces(ws, nil)
	for mode, name := range map[string]string{NetworkSeparate: separatePolicy, NetworkApp: familyPrefix + "k-in"} {
		_, ps := networkFor(ws, Choices{Network: mode}, n)
		if got := fmt.Sprint(specOf(ps, "NetworkPolicy", "shop", name)); !strings.Contains(got, "NotIn values:[k-kafka]") {
			t.Errorf("%s loosens Strimzi's rule: %s", name, got)
		}
	}
	if len(n.pieces) != 1 || len(n.pieces[0].Notes) != 1 {
		t.Errorf("%+v", n.pieces)
	}
}

func TestInfrastructureOutside(t *testing.T) {
	t.Parallel()
	n := newNetwork()
	n.services["shop/db"] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "db", Namespace: "shop"}, Spec: corev1.ServiceSpec{ClusterIP: "10.96.0.9", ClusterIPs: []string{"10.96.0.9"}}}
	n.sites(`{"value":"postgres://shop:p%40ss@pg.example.org/shop"} jdbc:mysql://my.example.org:3307/x mongodb+srv://u:secret@one.abc.mongodb.net/x amqps://q.example.org redis://db.shop:6379 kafka://a.example.org,b.example.org:9095
		host=shop.x1.eu-west-1.rds.amazonaws.com port=5432 DB=orders.x1.eu-west-1.rds.amazonaws.com:5432 CACHE=c.abc.euw1.cache.amazonaws.com x.s3.amazonaws.com
		postgres://u:p@10.0.4.7/x redis://10.96.0.9 mysql://127.0.0.1 postgres://db.corp.internal/x postgres://host.docker.internal/x https://10.0.0.1/x`, "shop")
	got := fmt.Sprint(n.outside["shop"])
	want := "[pg.example.org:5432 my.example.org:3307 q.example.org:5671 a.example.org:9092 b.example.org:9095 10.0.4.7:5432 db.corp.internal:5432 orders.x1.eu-west-1.rds.amazonaws.com:5432 c.abc.euw1.cache.amazonaws.com:6379]"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if strings.Contains(got, "secret") || strings.Contains(got, "ss@") {
		t.Error("a password is in there")
	}
}

func TestPieces(t *testing.T) {
	t.Parallel()
	app := func(name, img string) Workload {
		l := map[string]string{"app": name}
		return Workload{Namespace: "shop", Kind: "Deployment", Name: name, Selector: l, Labels: l, Pod: image(img)}
	}
	env := func(w Workload, v string) Workload {
		w.Pod["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["env"] = []any{map[string]any{"name": "DB", "value": v}}
		return w
	}
	ws := []Workload{env(app("web", "acme/web"), "postgres://u:p@orders.x1.eu-west-1.rds.amazonaws.com/orders"), env(app("mail", "acme/mail"), "warehouse:5439"), app("vault", "hashicorp/vault:2"), app("longhorn", "longhornio/longhorn-manager:v1")}
	n := newNetwork()
	n.services["shop/warehouse"] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "warehouse", Namespace: "shop"}, Spec: corev1.ServiceSpec{Type: corev1.ServiceTypeExternalName, ExternalName: "w.x1.eu-west-1.redshift.amazonaws.com"}}
	n.findPieces(ws, []corev1.ConfigMap{{ObjectMeta: metav1.ObjectMeta{Name: "lost", Namespace: "shop"}, Data: map[string]string{"a": "amqps://q.example.org"}}})
	var got []string
	for _, p := range n.pieces {
		who := ""
		for _, u := range p.Users {
			who += " " + u.App
		}
		got = append(got, fmt.Sprintf("%s|%s|%s|%s|%s", p.ID, p.Product, p.Kind, p.Where, who))
	}
	want := []string{
		"shop/Deployment/vault|Vault|Secrets|app|", "shop/Deployment/longhorn|Longhorn|Storage|app|",
		"orders.x1.eu-west-1.rds.amazonaws.com:5432|Amazon RDS|Database|outside| shop/Deployment/web",
		"q.example.org:5671|RabbitMQ|Queue|outside|", // nobody that we know reads those settings
		"w.x1.eu-west-1.redshift.amazonaws.com:5439|Amazon Redshift|Database|outside| shop/Deployment/mail",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// Only the operator's own settings say that a database makes backups. Cut off from their place, they'd fail unnoticed.
func TestDatabaseWithBackups(t *testing.T) {
	t.Parallel()
	for spec, want := range map[string]bool{"instances": false, "backup": true, "plugins": true, "externalClusters": true} {
		o := unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"name": "orders"}, "spec": map[string]any{spec: []any{"x"}}}}
		if got := copiesOutside(o); (got != "") != want {
			t.Errorf("%s: %q", spec, got)
		}
	}
	ws, n := dataShop()
	n.copies["shop/Cluster/orders"] = "orders makes backups."
	of := func(c Choices) NamespaceNetwork {
		c.Network = NetworkApp
		out, _ := networkFor(ws, c, n)
		return out[slices.IndexFunc(out, func(x NamespaceNetwork) bool { return x.Namespace == "shop" })]
	}
	if r := of(Choices{}); r.Deny || r.DenyWhy != "orders makes backups." {
		t.Errorf("%+v", r)
	}
	if r := of(Choices{Sites: map[string][]string{"shop/Cluster/orders": {"203.0.113.7:443"}}}); !r.Deny || len(r.Apps) == 0 {
		t.Errorf("%+v", r)
	}
	if n.wide["shop"] != "" {
		t.Error("one plan must not change the next")
	}
}

// Settings that no app seems to read count for all of them, so a word in a sentence must not look like a service.
func TestSentencesAreNoAddresses(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]bool{
		`description: "Blocks found already in the buffer cache, so that a read was not necessary"`: false,
		`(hits in the buffer cache, not the operating system's file system cache)`:                  false,
		"cache": true, "redis://cache:6379": true, "sentinel monitor main cache 6379 2": true, "connect to cache;": true, "the host is always called cache:6379 here in this file": true,
	} {
		ws, n := dataShop()
		n.services["shop/cache"] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "cache"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "cache"}, Ports: []corev1.ServicePort{{Port: 6379}}}}
		n.callers = map[string]map[string]string{}
		n.findCallers(ws, []corev1.ConfigMap{{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "x"}, Data: map[string]string{"a": text}}})
		if got := len(n.callers["shop/cache"]) > 0; got != want {
			t.Errorf("%s: %v", text, got)
		}
	}
}
