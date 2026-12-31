package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Infrastructure is what the apps stand on: databases, queues, storage, secrets, monitoring and more. It differs
// from an app in two ways. Many apps depend on it, so a mistake there stops all of them. And it isn't always in
// the cluster: the same database can be an ordinary app, or run by an operator, or by a cloud.
//
// So there is one list. Each piece answers three questions: what is it, where does it run, and who uses it?
// The rules follow from those answers, not from the product:
//
//   - In the cluster, only the apps that use it get in, at the port where it serves them. Its copies can talk.
//   - Outside, only the app that uses it may connect out, to that address and port.
//   - Where we can't tell who uses it, we say so and let you pick. The address and password are usually in a
//     Secret, and we never read those. We only see which app reads which Secret.

// What a piece is.
const (
	database   = "Database"
	cache      = "Cache"
	queue      = "Queue"
	storage    = "Storage"
	secrets    = "Secrets"
	observing  = "Monitoring"
	delivery   = "Delivery"
	gateways   = "Gateway"
	security   = "Security"
	networking = "Network"
	models     = "AI model"
	aiService  = "AI service"
)

// Where a piece runs.
const (
	atApp      = "app"      // as an ordinary app
	atOperator = "operator" // an operator makes its pods, connects to them, and replaces them by itself
	atOutside  = "outside"  // someone else runs it
)

// store is something that keeps data for the apps.
type store struct {
	name   string
	kind   string
	ports  []int32  // where its clients connect
	images []string // the last part of its image's name
}

const (
	kafka = "Kafka"
	ray   = "Ray"
)

var stores = []store{
	{"PostgreSQL", database, []int32{5432}, []string{"postgres", "postgresql", "postgresql-repmgr", "postgis", "timescaledb", "timescaledb-ha", "spilo", "pgvector", "crunchy-postgres", "percona-distribution-postgresql"}},
	{"PgBouncer", database, []int32{5432, 6432}, []string{"pgbouncer", "crunchy-pgbouncer", "percona-pgbouncer"}},
	{"MySQL", database, []int32{3306, 6446, 6447, 33060}, []string{"mysql", "mysql-server", "community-server", "community-router", "mysql-router", "percona", "percona-server", "percona-xtradb-cluster", "proxysql", "proxysql2"}},
	{"MariaDB", database, []int32{3306}, []string{"mariadb", "mariadb-galera", "maxscale"}},
	{"MongoDB", database, []int32{27017}, []string{"mongo", "mongodb", "mongodb-community-server", "mongodb-enterprise-server", "mongodb-sharded", "percona-server-mongodb"}},
	{"Redis", cache, []int32{6379, 26379}, []string{"redis", "redis-cluster", "redis-stack", "redis-stack-server", "redis-sentinel"}},
	{"Valkey", cache, []int32{6379, 26379}, []string{"valkey", "valkey-cluster", "valkey-sentinel"}},
	{"KeyDB", cache, []int32{6379}, []string{"keydb"}},
	{"Dragonfly", cache, []int32{6379}, []string{"dragonfly"}},
	{"Memcached", cache, []int32{11211}, []string{"memcached"}},
	{kafka, queue, []int32{9092, 9093, 9094}, []string{"kafka", "cp-kafka", "cp-server", "kafka-native"}},
	{"Redpanda", queue, []int32{9092, 9093}, []string{"redpanda"}},
	{"RabbitMQ", queue, []int32{5672, 5671}, []string{"rabbitmq"}},
	{"NATS", queue, []int32{4222}, []string{"nats"}},
	{"Elasticsearch", database, []int32{9200}, []string{"elasticsearch"}},
	{"OpenSearch", database, []int32{9200}, []string{"opensearch"}},
	{"Cassandra", database, []int32{9042}, []string{"cassandra"}},
	{"ScyllaDB", database, []int32{9042}, []string{"scylla"}},
	{"ClickHouse", database, []int32{8123, 9000}, []string{"clickhouse", "clickhouse-server"}},
	{"CockroachDB", database, []int32{26257}, []string{"cockroach"}},
	{"SQL Server", database, []int32{1433}, []string{"mssql", "server"}},
	{"InfluxDB", database, []int32{8086}, []string{"influxdb"}},
	{"Neo4j", database, []int32{7687, 7474}, []string{"neo4j"}},
	{"CouchDB", database, []int32{5984}, []string{"couchdb"}},
	{"ZooKeeper", database, []int32{2181}, []string{"zookeeper"}},
	{"etcd", database, []int32{2379}, []string{"etcd"}},
	{"MinIO", storage, []int32{9000}, []string{"minio"}},
	{"Qdrant", database, []int32{6333, 6334}, []string{"qdrant"}},
	{"Weaviate", database, []int32{8080, 50051}, []string{"weaviate"}},
	{"Milvus", database, []int32{19530}, []string{"milvus"}},
	{"Chroma", database, []int32{8000}, []string{"chroma"}},
	{"Ollama", models, []int32{11434}, []string{"ollama"}},
	{"vLLM", models, []int32{8000}, []string{"vllm-openai", "vllm"}},
	{"llama.cpp", models, []int32{8080}, []string{"llama.cpp"}},
	{"SGLang", models, []int32{30000}, []string{"sglang"}},
	{"LocalAI", models, []int32{8080}, []string{"localai", "local-ai"}},
	{"Text Generation Inference", models, []int32{80, 8080, 3000}, []string{"text-generation-inference"}},
	{"Text Embeddings Inference", models, []int32{80, 8080, 3000}, []string{"text-embeddings-inference"}},
	{"KServe", models, []int32{8080}, []string{"huggingfaceserver"}},
	{ray, models, []int32{8000, 8265, 10001}, []string{"ray", "ray-ml", "ray-llm"}},
}

// runner is an operator that runs databases, and what its source code says it needs. Only those that our CI runs
// for real are here. With any other, the namespace stays open, and we say so.
type runner struct {
	name  string
	group string  // of its custom objects
	image string  // how the repository of its own image ends
	names string  // the label that all pods of one database share, with its name
	part  string  // the label that tells apart its pods that do different work
	ports []int32 // where the operator connects to them
	role  string  // the label that moves to another pod when a copy takes over
	// secret is the one with a password for the apps. %s is the database.
	secret string
}

var runners = []runner{
	{name: "CloudNativePG", group: "postgresql.cnpg.io", image: "cloudnative-pg/cloudnative-pg", names: "cnpg.io/cluster", part: "cnpg.io/podRole", ports: []int32{8000, 5432}, role: "cnpg.io/instanceRole", secret: "%s-app"},
	{name: "the RabbitMQ operator", group: "rabbitmq.com", image: "rabbitmq/cluster-operator", names: partName, ports: []int32{15672, 15671}, secret: "%s-default-user"},
	{name: strimzi, group: "strimzi.io", image: "strimzi/operator", names: "strimzi.io/cluster", part: strimziName, ports: []int32{8083, 8443, 9090, 9091}, secret: "%s-cluster-ca-cert"},
}

const (
	strimzi     = "Strimzi"
	strimziName = "strimzi.io/name"
)

// runnerOf finds the operator that runs an app, by the owner of its pods.
func runnerOf(group string, l map[string]string) *runner {
	for i, r := range runners {
		if (group == r.group || strings.HasSuffix(group, "."+r.group)) && l[r.names] != "" {
			return &runners[i]
		}
	}
	return nil
}

// family is the label that all pods of one database share.
func (w Workload) family() map[string]string {
	return map[string]string{w.runner.names: w.Labels[w.runner.names]}
}

// storeOf recognises a database by the images of its containers. An image that only runs at the start doesn't
// count: many apps use the database's own to wait for it.
func storeOf(w Workload) *store {
	if k := w.Labels["strimzi.io/kind"]; k != "" && k != kafka {
		return nil // Kafka Connect and others use Kafka's image, but are clients
	}
	cs, _, _ := unstructured.NestedSlice(w.Pod, "spec", "containers")
	for _, c := range cs {
		image := repository(str(c.(map[string]any), "image"))
		at := strings.Split(image, "/")
		name := itsVersion.ReplaceAllString(at[len(at)-1], "") // spilo-17
		for i, s := range stores {
			if slices.Contains(s.images, name) && (name != "server" || strings.HasSuffix(image, "mssql/server")) {
				return &stores[i]
			}
		}
	}
	return nil
}

var itsVersion = regexp.MustCompile(`-[0-9.]+$`)

// clientPorts are where the clients of a database connect: those of the usual ones that it says it listens on,
// or all of them if it says nothing.
func (s *store) clientPorts(w Workload) []int32 {
	said := listens(w)
	if out := slices.DeleteFunc(slices.Clone(s.ports), func(p int32) bool { return !slices.Contains(said, p) }); len(out) > 0 {
		return out
	}
	if s.name == kafka { // its operator lets you pick any number above 9091
		if out := slices.DeleteFunc(slices.Clone(said), func(p int32) bool { return p < 9092 || p == 9404 || p > 9999 }); len(out) > 0 {
			return out
		}
	}
	return s.ports[:1]
}

// gather puts the pods that a known operator makes for one database together. Each has a name of its own that
// changes when it's replaced, so a rule for one pod wouldn't last.
func gather(ws []Workload) (out []Workload) {
	known := map[string]bool{}
	for _, w := range ws {
		r := runnerOf(w.group, w.Labels)
		if r == nil {
			out = append(out, w)
			continue
		}
		w.runner = r
		if w.Kind != "Pod" || w.Operator == "" {
			out = append(out, w)
			continue
		}
		w.Kind, w.Name, w.Selector = w.Operator, w.Labels[r.names], w.family()
		if v := w.Labels[r.part]; v != "" {
			w.Selector[r.part] = v
			if r.name == strimzi { // it already starts with the name of the cluster
				w.Name = v
			}
		}
		if !known[w.id()] {
			known[w.id()] = true
			out = append(out, w)
		}
	}
	return out
}

// allCopies makes a service of such a database point to all its copies. Its operator moves the label of the one
// that writes to another pod when that takes over.
func allCopies(s corev1.Service) corev1.Service {
	o := metav1.GetControllerOf(&s)
	if o == nil {
		return s
	}
	group, _, _ := strings.Cut(o.APIVersion, "/")
	if r := runnerOf(group, s.Spec.Selector); r != nil && s.Spec.Selector[r.role] != "" {
		s.Spec.Selector = maps.Clone(s.Spec.Selector)
		delete(s.Spec.Selector, r.role)
	}
	return s
}

// secretNames names the Secrets that an app reads. We only see their names, never what's in them.
func secretNames(v any) (out []string) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if m, ok := x.(map[string]any); ok && (k == "secret" || k == "secretRef" || k == "secretKeyRef") {
				for _, n := range []string{str(m, "name"), str(m, "secretName")} {
					if n != "" {
						out = append(out, n)
					}
				}
			}
			out = append(out, secretNames(x)...)
		}
	case []any:
		for _, x := range v {
			out = append(out, secretNames(x)...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// outward names the service that opens an app outside the cluster, or returns "".
func (c *Cluster) outward(ctx context.Context, w Workload) (string, error) {
	l, err := c.kube.CoreV1().Services(w.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return "", fmt.Errorf("list services: %w", err)
	}
	for _, s := range l.Items {
		if s = allCopies(s); opensOutside(s) && len(s.Spec.Selector) > 0 && labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(w.Labels)) {
			return s.Name, nil
		}
	}
	return "", nil
}

func opensOutside(s corev1.Service) bool {
	return s.Spec.Type == corev1.ServiceTypeLoadBalancer || s.Spec.Type == corev1.ServiceTypeNodePort || len(s.Spec.ExternalIPs) > 0
}

// Piece is one piece of infrastructure: what it is, where it runs, and who uses it.
type Piece struct {
	ID      string   `json:"id"` // namespace/kind/name, or the address of one outside
	Name    string   `json:"name"`
	Product string   `json:"product"`
	Kind    string   `json:"kind"`
	Where   string   `json:"where"` // app, operator or outside
	Runner  string   `json:"runner,omitempty"`
	Ports   []int32  `json:"ports"`
	Users   []User   `json:"users"`
	Public  string   `json:"public,omitempty"` // the service that opens it outside the cluster
	Notes   []string `json:"notes"`
	// Maybe are apps that read a Secret. One of them could have this piece's address in it.
	Maybe []string `json:"maybe"`
}

// User is an app that uses a piece, and how we know.
type User struct {
	App string `json:"app"`
	Why string `json:"why"`
}

func (p *Piece) usedBy(id string) bool {
	return slices.ContainsFunc(p.Users, func(u User) bool { return u.App == id })
}

func (p *Piece) uses(id, why string) {
	if !p.usedBy(id) {
		p.Users = append(p.Users, User{id, why})
	}
}

// keepsData recognises a store that runs. A job with the same image is somebody's backup or migration: a client.
func keepsData(w Workload) *store {
	if w.Kind == "Job" || w.Kind == "CronJob" {
		return nil
	}
	return storeOf(w)
}

// pieceOf says what an app is, if it's infrastructure.
func pieceOf(w Workload) (p Piece, ok bool) {
	p = Piece{ID: w.id(), Name: w.Name, Where: atApp, Ports: []int32{}, Users: []User{}, Notes: []string{}, Maybe: []string{}}
	if s := keepsData(w); s != nil {
		p.Product, p.Kind, p.Ports = s.name, s.kind, s.clientPorts(w)
	} else if t := toolOf(w); t != nil && t.kind != "" {
		p.Product, p.Kind = t.name, t.kind
	} else if t := nodeToolOf(w); t != nil && t.kind != "" {
		p.Product, p.Kind = t.name, t.kind
	} else {
		return p, false
	}
	if w.Operator != "" {
		p.Where = atOperator
	}
	if w.runner != nil {
		p.Runner = w.runner.name
	}
	return p, true
}

// findPieces works out who uses each piece, and opens what a database's operator needs. It runs after findCallers,
// because an address in someone's settings says more than the name of a Secret.
func (n *Network) findPieces(ws []Workload, cms []corev1.ConfigMap) {
	n.pieces, n.given = []Piece{}, nil
	reads := map[string][]string{}
	for _, w := range ws {
		reads[w.id()] = secretNames(w.Pod)
		n.runs(w, ws)
	}
	for _, w := range ws {
		x, ok := pieceOf(w)
		if !ok {
			continue
		}
		data := keepsData(w) != nil
		if why := n.unknown[w.Namespace]; w.runner != nil && why != "" {
			x.Notes = append(x.Notes, why)
		} else if why := n.copies[w.id()]; why != "" {
			x.Notes = append(x.Notes, why)
		} else if data && w.Operator != "" && w.runner == nil {
			x.Notes = append(x.Notes, "An operator runs it that we don't know well enough, so its namespace stays open.")
		}
		for _, k := range slices.Sorted(maps.Keys(n.services)) {
			v := n.services[k]
			if v.Namespace != w.Namespace || len(v.Spec.Selector) == 0 || !labels.SelectorFromSet(v.Spec.Selector).Matches(labels.Set(w.Labels)) {
				continue
			}
			if x.Public == "" && opensOutside(v) {
				x.Public = v.Name
			}
			for _, id := range slices.Sorted(maps.Keys(n.callers[k])) {
				x.uses(id, n.callers[k][id])
			}
		}
		for _, a := range ws {
			if !data || a.id() == w.id() || a.runner != nil || len(a.Selector) == 0 || x.usedBy(a.id()) || keepsData(a) != nil || toolOf(a) != nil {
				continue
			}
			if why := sharesSecret(a, w, reads); why != "" {
				x.uses(a.id(), why)
				if len(w.Selector) > 0 {
					for _, p := range x.Ports {
						n.given = append(n.given, Link{From: a.id(), To: w.id(), Port: p, why: why})
					}
				}
			} else if a.Namespace == w.Namespace && len(reads[a.id()]) > 0 {
				x.Maybe = append(x.Maybe, a.id())
			}
		}
		if data && slices.Contains(n.guarded[w.Namespace][strimziName], w.Labels[strimziName]) {
			x.Notes = append(x.Notes, "Strimzi brings a network rule of its own, which lets everyone in the cluster connect to the ports for clients. Rules only add up, so ours can't close them. Name who may connect in the listener's networkPolicyPeers.")
		}
		n.pieces = append(n.pieces, x)
	}
	n.pieces = append(n.pieces, n.piecesOutside(ws, cms)...)
	// An app that already has a database is less likely to have another one that we don't see.
	known := func(id string) bool {
		return slices.ContainsFunc(n.pieces, func(p Piece) bool { return len(p.Ports) > 0 && p.usedBy(id) })
	}
	for i := range n.pieces {
		n.pieces[i].Maybe = slices.DeleteFunc(n.pieces[i].Maybe, known)
	}
	n.given = tidyLinks(n.given)
}

// piecesOutside finds the infrastructure that someone else runs, by the addresses in the apps' settings.
func (n *Network) piecesOutside(ws []Workload, cms []corev1.ConfigMap) (out []Piece) {
	note := func(text, ns string, who []Workload, why string) {
		for _, a := range n.awayIn(text) {
			i := slices.IndexFunc(out, func(p Piece) bool { return p.ID == a.site })
			if i < 0 {
				i, out = len(out), append(out, Piece{ID: a.site, Name: a.site, Product: a.product, Kind: a.kind, Where: atOutside, Ports: []int32{a.port}, Users: []User{}, Notes: []string{}, Maybe: []string{}})
			}
			for _, w := range who {
				out[i].uses(w.id(), why)
			}
		}
	}
	readBy := map[string][]Workload{}
	for _, w := range ws {
		b, _ := json.Marshal(w.Pod)
		note(string(b), w.Namespace, []Workload{w}, "Its own definition mentions it.")
		keys := aiServices(w)
		for _, k := range slices.Sorted(maps.Keys(keys)) {
			note(keys[k], w.Namespace, []Workload{w}, "It gets a key for it: "+k+".")
		}
		for _, m := range settingsOf(w.Pod) {
			readBy[w.Namespace+"/"+m] = append(readBy[w.Namespace+"/"+m], w)
		}
	}
	for _, m := range cms {
		for _, k := range slices.Sorted(maps.Keys(m.Data)) {
			note(m.Data[k], m.Namespace, readBy[m.Namespace+"/"+m.Name], "Its settings "+m.Name+" mention it.")
		}
	}
	for _, k := range slices.Sorted(maps.Keys(n.services)) {
		s := n.services[k]
		if s.Spec.ExternalName == "" {
			continue
		}
		text := s.Spec.ExternalName
		if len(s.Spec.Ports) > 0 {
			text += fmt.Sprintf(":%d", s.Spec.Ports[0].Port)
		}
		var who []Workload
		for _, w := range ws {
			if t := written(w.Pod); w.Namespace == s.Namespace && slices.Contains(word.FindAllString(t, -1), s.Name) || strings.Contains(t, s.Name+"."+s.Namespace) {
				who = append(who, w)
			}
		}
		note(text, s.Namespace, who, "It uses the service "+s.Name+", which points there.")
	}
	slices.SortFunc(out, func(a, b Piece) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// sharesSecret says why the Secrets that an app reads show that it uses a database, or returns "".
func sharesSecret(a, db Workload, reads map[string][]string) string {
	if a.Namespace != db.Namespace { // a Secret with the same name elsewhere can be another one
		return ""
	}
	for _, s := range reads[a.id()] {
		switch {
		case db.runner != nil && s == fmt.Sprintf(db.runner.secret, db.Labels[db.runner.names]):
			return "It reads " + s + ", the Secret with this one's password."
		case db.runner == nil && slices.Contains(reads[db.id()], s):
			return "It reads the same Secret: " + s + "."
		}
	}
	return ""
}

// runs opens the way from an operator to what it runs. Where we don't find the operator, the namespace stays open.
func (n *Network) runs(w Workload, ws []Workload) {
	if w.runner == nil {
		return
	}
	// The mesh needs to know whether the operator is in it too, and we don't work that out.
	n.run[w.Namespace] = w.Name + " is run by " + w.runner.name + ", which connects to it."
	found := false
	for _, o := range ws {
		if len(o.Selector) == 0 || o.runner != nil || runnerItself(o) != w.runner {
			continue
		}
		found = true
		for _, p := range w.runner.ports {
			n.given = append(n.given, Link{From: o.id(), To: w.id(), Port: p, why: "It's the operator that runs " + w.Name + "."})
		}
	}
	if !found {
		n.unknown[w.Namespace] = "We couldn't find the operator that runs " + w.Name + " (" + w.runner.name + "), so its namespace stays open."
		n.shared[w.Namespace] = n.unknown[w.Namespace]
	}
}

// runnerItself tells whether an app is an operator that we know, and which one.
func runnerItself(w Workload) *runner {
	for i, r := range runners {
		if slices.ContainsFunc(repositories(w), func(x string) bool { return strings.HasSuffix(x, r.image) }) {
			return &runners[i]
		}
	}
	return nil
}

var postgresGVR = schema.GroupVersionResource{Group: "postgresql.cnpg.io", Version: "v1", Resource: "clusters"}

// findCopies finds the databases that send copies of their data outside, or fetch some from there. Only their
// operator's own settings say so, and closing the way would go unnoticed until someone needs the backup.
func (c *Cluster) findCopies(ctx context.Context, n *Network) error {
	_, err := c.each(ctx, postgresGVR, func(o unstructured.Unstructured) {
		if why := copiesOutside(o); why != "" {
			n.copies[o.GetNamespace()+"/Cluster/"+o.GetName()] = why
		}
	})
	return err
}

// copiesOutside says what a database exchanges with places that its pods don't mention.
func copiesOutside(o unstructured.Unstructured) string {
	what := ""
	for _, x := range [][2]string{{"backup", "makes backups"}, {"plugins", "uses plugins, for example for backups"}, {"externalClusters", "copies data from another place"}} {
		if v, _, _ := unstructured.NestedFieldNoCopy(o.Object, "spec", x[0]); v != nil && what == "" {
			what = x[1]
		}
	}
	if what == "" {
		return ""
	}
	return o.GetName() + " " + what + ", and we can't tell where. Allow the address for " + o.GetName() + " first. Until then, its namespace stays open."
}

// openForCopies adds the namespaces that have to stay open, because nobody allowed the place for a backup yet.
func (n *Network) openForCopies(c Choices) map[string]string {
	if len(n.copies) == 0 {
		return n.wide
	}
	out := maps.Clone(n.wide)
	for _, id := range slices.Sorted(maps.Keys(n.copies)) {
		ns, _, _ := strings.Cut(id, "/")
		if len(c.Sites[id]) == 0 && len(c.Sites[ns]) == 0 && !slices.Contains(c.Outside, ns) && out[ns] == "" {
			out[ns] = n.copies[id]
		}
	}
	return out
}

// opened are the connections that a person opened, and those that a database needs.
func (n *Network) opened(links []Link) []Link {
	if n == nil {
		return links
	}
	return tidyLinks(slices.Concat(links, n.given))
}

// familyRules let the pods of one database talk to each other, also those that its operator adds for a moment,
// such as a job that copies the data to a new one. Only for namespaces where each app has a rule of its own.
func (n *Network) familyRules(ns string, ws []Workload) (ps []map[string]any, names []string) {
	seen := map[string]bool{}
	for _, w := range ws {
		if w.Namespace != ns || w.runner == nil {
			continue
		}
		name := familyPrefix + w.Labels[w.runner.names]
		if seen[name] {
			continue
		}
		seen[name] = true
		all := map[string]any{"podSelector": map[string]any{"matchLabels": anyMap(w.family())}}
		out := []any{map[string]any{"to": []any{all}}}
		if slices.ContainsFunc(ws, func(x Workload) bool {
			return x.Namespace == ns && x.runner == w.runner && maps.Equal(x.family(), w.family()) && n.appTalks[x.id()] != ""
		}) {
			for _, x := range n.api {
				out = append(out, map[string]any{"to": []any{block(x.cidr())}, "ports": []any{port(int64(x.port), "TCP")}})
			}
		}
		pods := map[string]any{"matchLabels": anyMap(w.family())}
		in := map[string]any{"podSelector": pods, "policyTypes": []any{"Ingress"}, "ingress": []any{map[string]any{"from": []any{all}}}}
		if own := n.guarded[ns][strimziName]; len(own) > 0 { // those have stricter rules already
			in["podSelector"] = map[string]any{"matchLabels": anyMap(w.family()), "matchExpressions": []any{except(strimziName, own)}}
		}
		ps = append(ps, in, map[string]any{"podSelector": pods, "policyTypes": []any{"Egress"}, "egress": out})
		names = append(names, name+"-in", name+"-out")
	}
	return ps, names
}

const familyPrefix = "diamondkube-database-"

// strimziPart returns the part of a Kafka cluster that a rule is for, if it's one that Strimzi brings along.
func strimziPart(o unstructured.Unstructured) string {
	l, _, _ := unstructured.NestedStringMap(o.Object, "spec", "podSelector", "matchLabels")
	out, _, _ := unstructured.NestedSlice(o.Object, "spec", "egress")
	owner := o.GetOwnerReferences()
	if o.GetAPIVersion() != networkGVR.GroupVersion().String() || l[strimziName] == "" || len(out) > 0 || len(owner) != 1 || !strings.Contains(owner[0].APIVersion, "strimzi.io/") {
		return ""
	}
	return l[strimziName]
}

// piecesIn lists the infrastructure for the first page, before anyone looked at connections.
func piecesIn(ws []Workload) []Piece {
	out := []Piece{}
	for _, w := range ws {
		if p, ok := pieceOf(w); ok {
			out = append(out, p)
		}
	}
	return out
}

// away is a piece of infrastructure outside the cluster.
type away struct {
	product, kind string
	site          string // host:port
	port          int32
}

// How settings write the address of a database: as a link, whose name and password are skipped and never kept,
// or as the name that a cloud gave it.
var (
	dataLink = regexp.MustCompile(`\b(?:jdbc:)?(postgres(?:ql)?|mysql|mariadb|sqlserver|rediss?|valkeys?|amqps?|mongodb|kafka|nats|clickhouse)://(?:[^\s/@"'\\]*@)?([a-zA-Z0-9][a-zA-Z0-9.:,-]*)`)
	schemes  = map[string]struct {
		product, kind string
		port          string // if the link has none
	}{
		"postgres": {"PostgreSQL", database, "5432"}, "postgresql": {"PostgreSQL", database, "5432"}, "mysql": {"MySQL", database, "3306"}, "mariadb": {"MariaDB", database, "3306"},
		"sqlserver": {"SQL Server", database, "1433"}, "mongodb": {"MongoDB", database, "27017"}, "clickhouse": {"ClickHouse", database, "9000"},
		"redis": {"Redis", cache, "6379"}, "rediss": {"Redis", cache, "6379"}, "valkey": {"Valkey", cache, "6379"}, "valkeys": {"Valkey", cache, "6379"},
		"amqp": {"RabbitMQ", queue, "5672"}, "amqps": {"RabbitMQ", queue, "5671"}, "kafka": {kafka, queue, "9092"}, "nats": {"NATS", queue, "4222"},
	}
	fullName = regexp.MustCompile(`\b([a-zA-Z0-9][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9-]+){2,})(?::([0-9]{1,5}))?\b`)
)

// bedrock is where Amazon runs AI models, in each region.
var bedrock = regexp.MustCompile(`(?i)^bedrock[a-z-]*\.[a-z0-9-]+\.(amazonaws\.com|api\.aws)$`)

// clouds are the services that run a piece for you. Where the port isn't always the same, we only know the
// place if the settings say the port too.
var clouds = []struct{ ending, product, kind, port string }{
	{".rds.amazonaws.com", "Amazon RDS", database, ""}, {".docdb.amazonaws.com", "Amazon DocumentDB", database, "27017"}, {".redshift.amazonaws.com", "Amazon Redshift", database, "5439"},
	{".cache.amazonaws.com", "Amazon ElastiCache", cache, "6379"}, {".kafka.amazonaws.com", "Amazon MSK", queue, ""}, {".mq.amazonaws.com", "Amazon MQ", queue, ""},
	{".postgres.database.azure.com", "Azure Database for PostgreSQL", database, "5432"}, {".mysql.database.azure.com", "Azure Database for MySQL", database, "3306"}, {".database.windows.net", "Azure SQL", database, "1433"},
	{".redis.cache.windows.net", "Azure Cache for Redis", cache, "6380"}, {".servicebus.windows.net", "Azure Service Bus or Event Hubs", queue, ""},
	{".mongodb.net", "MongoDB Atlas", database, ""}, {".cloud.redislabs.com", "Redis Cloud", cache, ""}, {".aivencloud.com", "Aiven", database, ""}, {".neon.tech", "Neon", database, "5432"},
	{".supabase.com", "Supabase", database, ""}, {".psdb.cloud", "PlanetScale", database, "3306"}, {".confluent.cloud", "Confluent Cloud", queue, "9092"},
	{"api.openai.com", "OpenAI", aiService, "443"}, {".openai.azure.com", "Azure OpenAI", aiService, "443"}, {".services.ai.azure.com", "Azure AI Foundry", aiService, "443"}, {"api.anthropic.com", "Anthropic", aiService, "443"},
	{"generativelanguage.googleapis.com", "Google Gemini", aiService, "443"}, {"aiplatform.googleapis.com", "Google Vertex AI", aiService, "443"},
	{"api.mistral.ai", "Mistral", aiService, "443"}, {"api.groq.com", "Groq", aiService, "443"}, {"api.deepseek.com", "DeepSeek", aiService, "443"}, {"api.x.ai", "xAI", aiService, "443"}, {"api.cohere.com", "Cohere", aiService, "443"}, {"api.together.xyz", "Together AI", aiService, "443"},
}

// awayIn finds the infrastructure outside the cluster that some text names.
func (n *Network) awayIn(text string) (out []away) {
	add := func(host, at, product, kind string) {
		host = strings.ToLower(strings.TrimRight(host, ".-"))
		port, err := strconv.ParseInt(at, 10, 32)
		if i := slices.IndexFunc(clouds, func(x struct{ ending, product, kind, port string }) bool { return strings.HasSuffix(host, x.ending) }); i >= 0 {
			product, kind = clouds[i].product, clouds[i].kind
		}
		a := away{product, kind, host + ":" + at, int32(port)}
		if err == nil && n.isOutside(host, true) && validSite(a.site) == nil && !slices.ContainsFunc(out, func(x away) bool { return x.site == a.site }) {
			out = append(out, a)
		}
	}
	for _, m := range dataLink.FindAllStringSubmatch(text, -1) {
		x := schemes[m[1]]
		for _, one := range strings.Split(m[2], ",") { // it can name several copies: kafka://a:9092,b:9092
			host, at, _ := strings.Cut(one, ":")
			add(host, cmp.Or(at, x.port), x.product, x.kind)
		}
	}
	for _, m := range fullName.FindAllStringSubmatch(text, -1) {
		if bedrock.MatchString(m[1]) {
			add(m[1], cmp.Or(m[2], "443"), "Amazon Bedrock", aiService)
		}
		for _, x := range clouds {
			if at := cmp.Or(m[2], x.port); strings.HasSuffix(strings.ToLower(m[1]), x.ending) && at != "" {
				add(m[1], at, x.product, x.kind)
			}
		}
	}
	return out
}
