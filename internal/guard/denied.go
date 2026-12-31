package guard

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mail "github.com/cyberpunk042/diamondkube/internal/alert"
	"github.com/cyberpunk042/diamondkube/internal/traffic"
)

// A refused connection is either an app that you forgot, or someone who tries doors. Cilium and Calico report
// what network rules refused, and the proxies of Istio and Linkerd write down what their rules refused. The
// watcher collects all of it, finds the apps behind the addresses, and tells you once for each new pair.

const (
	maxCallers = 200         // that are remembered
	manyDoors  = 10          // places that refused one app, before that's a search. More aren't kept by name
	callPause  = time.Hour   // between two messages about connections
	callSettle = time.Minute // the others of the same kind often follow at once
)

// door is a place that refused an app.
type door struct {
	By    string    `json:"by"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Count int       `json:"count"` // since the last summary
	Told  bool      `json:"told,omitempty"`
}

// caller is an app that was refused somewhere.
type caller struct {
	Doors map[string]*door `json:"doors"`
	More  int              `json:"more,omitempty"`  // refusals at further doors, since the last summary
	Swept bool             `json:"swept,omitempty"` // it tried so many that each single one says nothing more
	Quiet bool             `json:"quiet,omitempty"` // a visitor or a node. Only the summary mentions it
	Last  time.Time        `json:"last"`
}

// knocked is a refused connection between two sides that have names.
type knocked struct {
	at       time.Time
	from, to string
	by       string
	quiet    bool
}

// knocked adds refused connections to the notes. It says nothing yet, because more of them often follow.
func (n *Notes) knocked(now time.Time, l []knocked) {
	for _, k := range l {
		c := n.Callers[k.from]
		if c == nil {
			if len(n.Callers) >= maxCallers {
				continue
			}
			c = &caller{Doors: map[string]*door{}, Quiet: k.quiet}
			n.Callers[k.from] = c
		}
		c.Last = now
		d := c.Doors[k.to]
		if d == nil {
			if len(c.Doors) >= manyDoors {
				c.More++
				continue
			}
			d = &door{First: now}
			c.Doors[k.to] = d
		}
		d.By, d.Last = k.by, now
		d.Count++
	}
}

// callers writes the message about refused connections that is due, if there is one.
func (n *Notes) callers(now time.Time, cluster string) {
	if now.Sub(n.Called) < callPause {
		return
	}
	var items []mail.Item
	waited := false
	for _, from := range slices.Sorted(maps.Keys(n.Callers)) {
		c := n.Callers[from]
		if c.Quiet || c.Swept {
			continue
		}
		var fresh []string
		by := []string{}
		for _, to := range slices.Sorted(maps.Keys(c.Doors)) {
			if d := c.Doors[to]; !d.Told {
				fresh = append(fresh, to)
				waited = waited || now.Sub(d.First) >= callSettle
				if !slices.Contains(by, d.By) {
					by = append(by, d.By)
				}
			}
		}
		switch {
		case len(fresh) == 0:
		case len(c.Doors) >= manyDoors:
			items = append(items, mail.Item{Title: from + " looks around", Detail: fmt.Sprintf("It was refused at %d different places or more: %s. An ordinary app knows where it wants to go.", manyDoors, few3(fresh))})
		case len(fresh) == 1:
			items = append(items, mail.Item{Title: from + " may not reach " + fresh[0], Detail: words(by) + " refused it."})
		default:
			items = append(items, mail.Item{Title: from + " may not reach " + strconv.Itoa(len(fresh)) + " places", Detail: words(by) + " refused it: " + words(fresh) + "."})
		}
	}
	if !waited {
		return
	}
	for _, c := range n.Callers {
		if c.Quiet {
			continue
		}
		c.Swept = c.Swept || len(c.Doors) >= manyDoors
		for _, d := range c.Doors {
			d.Told = true
		}
	}
	n.Called = now
	n.say(now, "Refused on "+cluster+": connections of "+plural(len(items), "app", "apps"), items,
		"If an app needs this, allow it in step 4 of the wizard. If nothing should ask for it, look at the app that did: someone inside it may be looking for a way on. More of the same only shows up in the daily summary.")
}

// refusedCalls lists them for the daily summary, and forgets those that stopped.
func (n *Notes) refusedCalls(now time.Time) (items []mail.Item) {
	for _, from := range slices.Sorted(maps.Keys(n.Callers)) {
		c := n.Callers[from]
		count, where := c.More, []string{}
		for _, to := range slices.Sorted(maps.Keys(c.Doors)) {
			d := c.Doors[to]
			if d.Count > 0 {
				where = append(where, to)
			}
			count += d.Count
			if d.Count = 0; now.Sub(d.Last) > day {
				delete(c.Doors, to)
			}
		}
		if count > 0 {
			detail := "Refused " + plural(count, "time", "times")
			if len(where) > 0 {
				detail += ": " + few3(where)
			}
			items = append(items, mail.Item{Title: "Connections of " + from, Detail: detail + "."})
		}
		if c.More = 0; now.Sub(c.Last) > day {
			delete(n.Callers, from)
		}
	}
	return items
}

// phonebook finds the apps behind the two ends of a connection.
type phonebook struct {
	ws       []Workload
	pods     map[string]*corev1.Pod // by address
	services map[string]string
	nodes    map[string]bool
}

// phonebook reads what is needed to name them.
func (c *Cluster) phonebook(ctx context.Context) (*phonebook, error) {
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	svcs, err := c.kube.CoreV1().Services("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	n := &phonebook{ws: ws, pods: map[string]*corev1.Pod{}, services: map[string]string{}, nodes: map[string]bool{}}
	for i := range pods.Items {
		p := &pods.Items[i]
		if p.Spec.HostNetwork {
			continue // its address is the node's
		}
		for _, ip := range p.Status.PodIPs {
			// The address of a pod that has finished may belong to another one now.
			if old := n.pods[ip.IP]; old == nil || p.Status.Phase == corev1.PodRunning {
				n.pods[ip.IP] = p
			}
		}
	}
	for _, s := range svcs.Items {
		for _, ip := range s.Spec.ClusterIPs {
			n.services[ip] = s.Name + " in " + s.Namespace
		}
	}
	for _, x := range nodes.Items {
		for _, a := range x.Status.Addresses {
			n.nodes[a.Address] = true
		}
	}
	return n, nil
}

// of names both sides of each connection. It leaves out what stays within one app.
func (n *phonebook) of(l []knock) (out []knocked) {
	for _, k := range l {
		from, a := n.name(k.from, false)
		to, _ := n.name(k.to, true)
		if from == to {
			continue
		}
		if k.port != 0 && k.port != tunnelPort && k.port != linkerdPort { // a mesh hides the real one
			to += ", port " + strconv.Itoa(int(k.port))
		}
		if k.udp {
			to += " of UDP"
		}
		out = append(out, knocked{at: k.at, from: from, to: to, by: k.by, quiet: a != ""})
	}
	return out
}

// name says who one side is, in words. odd isn't empty if it's no app of the cluster.
func (n *phonebook) name(s traffic.Side, target bool) (name, odd string) {
	if p := n.pods[s.Address]; p != nil && (s.Namespace == "" || s.Namespace == p.Namespace) {
		s.Namespace, s.Pod, s.Labels, s.Place = p.Namespace, p.Name, p.Labels, traffic.App
	}
	if s.Namespace != "" && s.Place == traffic.App {
		// Our own test pods. If one is gone already, two of its labels still give it away. The summary mentions
		// them, because someone else could use the same names.
		if strings.HasPrefix(s.Namespace, testPrefix) || strings.HasPrefix(s.Pod, testPrefix) || s.Labels["istio.io/dataplane-mode"] == "none" && s.Labels["sidecar.istio.io/inject"] == "false" {
			return "DiamondKube's own tests", "test"
		}
		if id := appAt(s, n.ws); id != "" {
			return appInWords(id), ""
		}
		return cmp.Or(s.Name, s.Pod, s.Labels["app.kubernetes.io/name"], s.Labels["app"], "a pod") + " in " + s.Namespace, ""
	}
	if x := n.services[s.Address]; x != "" {
		return x, "service"
	}
	if s.Place == traffic.Node || n.nodes[s.Address] {
		return "a node", "node"
	}
	if !target { // visitors are many, and their addresses are nobody's business
		if s.Place == traffic.Outside {
			return "visitors from outside", "outside"
		}
		return "someone we can't name", "unknown"
	}
	if len(s.Names) > 0 {
		return strings.TrimSuffix(s.Names[0], "."), "outside"
	}
	return cmp.Or(s.Address, "a place outside"), "outside"
}
