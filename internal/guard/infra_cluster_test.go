//go:build cluster

package guard

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Real databases, each run by its operator, in a cluster made by demo/databases.sh. Every app gets a rule of its
// own. Then each database loses a copy, and its operator has to make a new one behind the rules.
func TestDatabasesOnTheCluster(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_DATABASES") == "" {
		t.Skip("needs demo/databases.sh")
	}
	c, ctx := testCluster(t)
	withDNS(t, c)
	p, _, _ := apply(t, c, ctx, Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkApp})
	for _, n := range p.Network {
		t.Logf("%s: deny %v %s, apps %d %s", n.Namespace, n.Deny, n.DenyWhy, len(n.Apps), n.AppsWhy)
		if slices.Contains([]string{"data", "events", "cnpg-system", "rabbitmq-system"}, n.Namespace) && (!n.Deny || !n.Separate || len(n.Apps) == 0) {
			t.Errorf("%s isn't closed: %s %s", n.Namespace, n.SeparateWhy, n.AppsWhy)
		}
	}
	found := map[string]Piece{}
	for _, x := range p.Pieces {
		t.Logf("%+v", x)
		found[x.Product+" "+x.Where] = x
	}
	for what, user := range map[string]string{"PostgreSQL operator": "web", "RabbitMQ operator": "mail", "Kafka operator": "feeder", "Redis app": "cart", "PostgreSQL outside": "feeder"} {
		if x := found[what]; !x.usedBy("data/Deployment/" + user) {
			t.Errorf("%s: %+v", what, x)
		}
	}

	pod := func(ns, selector string) *corev1.Pod {
		l, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: selector})
		if err != nil {
			t.Fatal(err)
		}
		for i := range l.Items {
			if ready(&l.Items[i]) && l.Items[i].DeletionTimestamp == nil {
				return &l.Items[i]
			}
		}
		t.Fatal("no pod with", selector, "in", ns)
		return nil
	}
	check := func() {
		t.Helper()
		stranger := pod("data", "app=stranger")
		for _, x := range []struct {
			user, ns, store string
			port            int
		}{{"web", "data", "cnpg.io/cluster=orders,cnpg.io/instanceRole=primary", 5432}, {"mail", "data", "app.kubernetes.io/name=bus", 5672}, {"cart", "data", "app=cache", 6379}, {"feeder", "events", "strimzi.io/name=stream-kafka", 9092}} {
			ip := pod(x.ns, x.store).Status.PodIP
			if !dials(ctx, c, pod("data", "app="+x.user), ip, x.port, true) {
				t.Errorf("%s can't connect to %s", x.user, x.store)
			}
			if dials(ctx, c, stranger, ip, x.port, false) {
				t.Errorf("a stranger can connect to %s", x.store)
			}
		}
		if ip := pod("data", "app.kubernetes.io/name=bus").Status.PodIP; dials(ctx, c, pod("data", "app=mail"), ip, 15672, false) {
			t.Error("a user of the queue can connect to where only its operator should")
		}
	}
	check()

	// The operators have to see their databases, replace a copy, and let it copy the data from the others.
	status := func(group, version, resource, ns, name string) string {
		o, err := c.dyn.Resource(schema.GroupVersionResource{Group: group, Version: version, Resource: resource}).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return err.Error()
		}
		b, _ := json.Marshal(o.Object["status"])
		return string(b)
	}
	postgres := func() string { return status("postgresql.cnpg.io", "v1", "clusters", "data", "orders") }
	wait := func(what string, f func() (bool, string)) {
		t.Helper()
		var why string
		for at := time.Now(); time.Since(at) < 6*time.Minute; time.Sleep(4 * time.Second) {
			ok, now := f()
			if ok {
				t.Logf("%s, after %s", what, time.Since(at).Round(time.Second))
				return
			}
			why = now
		}
		t.Errorf("%s: not after 6 minutes: %.900s", what, why)
	}
	// One copy goes with its disk, and a new one is made from nothing: a job fetches the data from the other.
	kubectl(t, "", "patch", "-n", "data", "cluster.postgresql.cnpg.io/orders", "--type=merge", "-p", `{"spec":{"instances":1}}`)
	wait("PostgreSQL is alone", func() (bool, string) {
		l, err := c.kube.CoreV1().PersistentVolumeClaims("data").List(ctx, metav1.ListOptions{LabelSelector: "cnpg.io/cluster=orders"})
		return err == nil && len(l.Items) == 1 && strings.Contains(postgres(), `"readyInstances":1`), postgres()
	})
	kubectl(t, "", "patch", "-n", "data", "cluster.postgresql.cnpg.io/orders", "--type=merge", "-p", `{"spec":{"instances":2}}`)
	kubectl(t, "", "delete", "-n", "events", "--wait=false", "pod/"+pod("events", "strimzi.io/name=stream-kafka").Name)
	node := pod("data", "app.kubernetes.io/name=bus")
	kubectl(t, "", "delete", "-n", "data", "--wait=false", "pod/"+node.Name) // it only leaves while the other two can do without it
	kubectl(t, `
apiVersion: kafka.strimzi.io/v1
kind: KafkaTopic
metadata: {name: made-behind-the-rules, namespace: events, labels: {strimzi.io/cluster: stream}}
spec: {partitions: 1, replicas: 1}`, "apply", "-f", "-")
	defer kubectl(t, "", "delete", "-n", "events", "kafkatopic/made-behind-the-rules", "--wait=false")

	healthy := func(s string) bool {
		return strings.Contains(s, `"readyInstances":2`) && strings.Contains(s, "Cluster in healthy state")
	}
	wait("PostgreSQL has a new copy", func() (bool, string) { return healthy(postgres()), postgres() })
	// Now the one that writes stops, so the new copy takes over.
	first := pod("data", "cnpg.io/cluster=orders,cnpg.io/instanceRole=primary").Name
	kubectl(t, "", "delete", "-n", "data", "--wait=false", "pod/"+first)
	wait("the new copy takes over", func() (bool, string) {
		s := postgres()
		return healthy(s) && !strings.Contains(s, `"currentPrimary":"`+first+`"`), s
	})
	wait("RabbitMQ has all three nodes", func() (bool, string) {
		x, err := c.kube.CoreV1().Pods("data").Get(ctx, node.Name, metav1.GetOptions{})
		if err != nil || !ready(x) || x.UID == node.UID {
			return false, fmt.Sprint(err)
		}
		r := c.execIn(ctx, x, "rabbitmq", 40*time.Second, "rabbitmqctl", "cluster_status", "--formatter", "json")
		var s struct {
			Running []string `json:"running_nodes"`
		}
		_ = json.Unmarshal([]byte(r.out), &s)
		return len(s.Running) == 3, r.out + fmt.Sprint(r.err)
	})
	wait("Kafka runs again, and makes a topic", func() (bool, string) {
		s := status("kafka.strimzi.io", "v1", "kafkatopics", "events", "made-behind-the-rules")
		return strings.Contains(s, `"type":"Ready"`) && strings.Contains(s, `"status":"True"`), s
	})
	check()
	for _, x := range [][2]string{{"cnpg-system", "deployment/cnpg-controller-manager"}, {"rabbitmq-system", "deployment/rabbitmq-cluster-operator"}, {"events", "deployment/strimzi-cluster-operator"}} {
		kubectl(t, "", "rollout", "status", "-n", x[0], x[1], "--timeout=60s")
	}
}
