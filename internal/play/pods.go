package play

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"slices"
	"strconv"
	"time"

	"k8s.io/apimachinery/pkg/util/rand"
)

// startsIn is how long a pod needs to start here.
const startsIn = time.Second

// retry is how long Kubernetes waits after a refusal before it tries again.
const retry = 20 * time.Second

// changed does what follows from a change at once, before anyone can ask.
func (c *Cluster) changed(k kind, o object) {
	if k.Kind == "Namespace" {
		c.account(o)
		c.generate(asked{kind: k}, o)
	}
	c.settle(c.now())
}

// account gives a new namespace the account that its pods use.
func (c *Cluster) account(space object) {
	c.keep(kindNamed("ServiceAccount"), object{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": object{"name": "default", "namespace": text(space, "metadata", "name")}})
}

func kindNamed(name string) kind {
	return builtIn[slices.IndexFunc(builtIn, func(k kind) bool { return k.Kind == name })]
}

// settle does the work of Kubernetes' controllers up to a moment: it starts and stops pods, and writes down how
// many there are. It runs before every answer, so nobody can see that nothing happens in between.
func (c *Cluster) settle(now time.Time) {
	c.inForce()
	for _, n := range c.all("/namespaces") {
		if t, err := time.Parse(time.RFC3339, text(n, "metadata", "deletionTimestamp")); err == nil && now.Sub(t) > startsIn {
			c.drop(kindNamed("Namespace"), place(n))
		}
	}
	for _, p := range c.all("/pods") {
		at0, err := time.Parse(time.RFC3339, text(p, "metadata", "creationTimestamp"))
		if text(p, "status", "phase") == "Pending" && len(list(at(p, "spec", "schedulingGates"))) == 0 && (err != nil || now.Sub(at0) >= startsIn) {
			c.toNode(p)
			c.start(p, now)
		}
		c.probe(p, now)
	}
	for _, d := range c.all("apps/deployments") {
		c.deployment(d, now)
	}
	for _, s := range c.all("apps/statefulsets") {
		n := int(number(at(s, "spec", "replicas")))
		name := text(s, "metadata", "name")
		var names []string
		for i := range n {
			names = append(names, name+"-"+strconv.Itoa(i))
		}
		ready, all, fresh := c.exactly(s, names, nil, now)
		set(s, object{"replicas": all, "readyReplicas": ready, "availableReplicas": ready, "updatedReplicas": fresh, "currentReplicas": all,
			"currentRevision": name + "-" + revision(s), "updateRevision": name + "-" + revision(s), "observedGeneration": number(at(s, "metadata", "generation"))}, "status")
	}
	for _, d := range c.all("apps/daemonsets") {
		var names, on []string
		for _, n := range c.all("/nodes") {
			node := text(n, "metadata", "name")
			names, on = append(names, text(d, "metadata", "name")+"-"+short(node)), append(on, node)
		}
		ready, all, fresh := c.exactly(d, names, on, now)
		want := int64(len(names))
		set(d, object{"desiredNumberScheduled": want, "currentNumberScheduled": all, "numberReady": ready, "numberAvailable": ready, "updatedNumberScheduled": fresh, "observedGeneration": number(at(d, "metadata", "generation"))}, "status")
	}
}

func short(s string) string {
	h := fnv.New32a()
	h.Write([]byte(s))
	return rand.SafeEncodeString(fmt.Sprintf("%05d", h.Sum32()%100000))
}

// revision changes when an app's pods would.
func revision(o object) string {
	b, _ := json.Marshal(at(o, "spec", "template"))
	h := fnv.New32a()
	h.Write(b)
	return rand.SafeEncodeString(fmt.Sprintf("%010d", h.Sum32()))
}

func isReady(p object) bool {
	return slices.ContainsFunc(list(at(p, "status", "conditions")), func(x any) bool { return text(x, "type") == "Ready" && text(x, "status") == "True" })
}

// patience is how long a health check may fail before the pod counts as broken.
const patience = 4 * time.Second

// probe runs the health check of a pod, if it's a command.
func (c *Cluster) probe(p object, now time.Time) {
	if text(p, "status", "phase") != "Running" {
		return
	}
	for _, ct := range list(at(p, "spec", "containers")) {
		cmd := list(at(ct, "readinessProbe", "exec", "command"))
		if len(cmd) == 0 {
			continue
		}
		well := c.command(p, ct, cmd[len(cmd)-1].(string)) == 0
		k := place(p)
		if since, bad := c.failing[k]; well {
			delete(c.failing, k)
		} else if !bad {
			c.failing[k] = now
			return
		} else if now.Sub(since) < patience {
			return
		}
		if well != isReady(p) {
			set(p, []any{object{"type": "Ready", "status": map[bool]string{false: "False", true: "True"}[well], "lastTransitionTime": stamp(now)}, object{"type": "PodScheduled", "status": "True"}}, "status", "conditions")
		}
	}
}

// podsOf lists the pods that belong to an object.
func (c *Cluster) podsOf(o object) (out []object) {
	for _, p := range c.all("/pods") {
		for _, r := range list(at(p, "metadata", "ownerReferences")) {
			if text(r, "uid") == text(o, "metadata", "uid") {
				out = append(out, p)
			}
		}
	}
	return out
}

func ownedBy(o object) []any {
	return []any{object{"apiVersion": o["apiVersion"], "kind": o["kind"], "name": text(o, "metadata", "name"), "uid": text(o, "metadata", "uid"), "controller": true, "blockOwnerDeletion": true}}
}

// deployment keeps a replica set for the newest version, and lets the older ones go once it works.
func (c *Cluster) deployment(d object, now time.Time) {
	ns, name, rev := text(d, "metadata", "namespace"), text(d, "metadata", "name"), revision(d)
	sets := kindNamed("ReplicaSet")
	var newest object
	var older []object
	for _, r := range c.all(sets.id()) {
		if text(r, "metadata", "namespace") != ns || text(first(list(at(r, "metadata", "ownerReferences"))), "uid") != text(d, "metadata", "uid") {
			continue
		}
		if text(r, "metadata", "name") == name+"-"+rev {
			newest = r
		} else {
			older = append(older, r)
		}
	}
	want := number(at(d, "spec", "replicas"))
	if newest == nil {
		t := clone(object{"t": at(d, "spec", "template")})["t"].(object)
		set(t, rev, "metadata", "labels", "pod-template-hash")
		newest = object{"apiVersion": "apps/v1", "kind": "ReplicaSet",
			"metadata": object{"name": name + "-" + rev, "namespace": ns, "labels": at(t, "metadata", "labels"), "ownerReferences": ownedBy(d)},
			"spec":     object{"template": t, "selector": at(d, "spec", "selector")}}
		c.keep(sets, newest)
	}
	set(newest, want, "spec", "replicas")
	pods := c.podsOf(newest)
	for i := int64(len(pods)); i < want; i++ {
		if !c.launch(newest, text(newest, "metadata", "name")+"-"+rand.String(5), "", now) {
			break
		}
	}
	pods = c.podsOf(newest)
	for i := want; i < int64(len(pods)); i++ {
		c.drop(kindNamed("Pod"), place(pods[i]))
	}
	pods = c.podsOf(newest)
	ready := int64(0)
	for _, p := range pods {
		if isReady(p) {
			ready++
		}
	}
	all, works := int64(len(pods)), ready
	for _, r := range older {
		mine := c.podsOf(r)
		set(r, int64(0), "spec", "replicas")
		for _, p := range mine {
			if ready >= want {
				c.drop(kindNamed("Pod"), place(p))
				continue
			}
			all++
			if isReady(p) {
				works++
			}
		}
	}
	set(newest, object{"replicas": int64(len(pods)), "readyReplicas": ready}, "status")
	st := object{"replicas": all, "readyReplicas": works, "availableReplicas": works, "updatedReplicas": int64(len(pods)), "observedGeneration": number(at(d, "metadata", "generation"))}
	is := func(b bool) string { return map[bool]string{false: "False", true: "True"}[b] }
	st["conditions"] = []any{object{"type": "Available", "status": is(works >= want), "lastUpdateTime": stamp(now), "lastTransitionTime": stamp(now)}}
	if why := c.refused[place(newest)]; why.said != "" {
		st["conditions"] = append(st["conditions"].([]any), object{"type": "ReplicaFailure", "status": "True", "reason": "FailedCreate", "message": why.said, "lastUpdateTime": stamp(why.at), "lastTransitionTime": stamp(why.at)})
	}
	set(d, st, "status")
	if works > 0 && works >= want && !c.told[text(d, "metadata", "uid")] && c.Started != nil {
		c.told[text(d, "metadata", "uid")] = true
		c.Started(place(d))
	}
}

// exactly keeps pods with these names, each with the newest version. It replaces one at a time.
func (c *Cluster) exactly(o object, names, nodes []string, now time.Time) (ready, all, fresh int64) {
	rev := revision(o)
	waiting := false
	for i, n := range names {
		p := c.objects["/pods"][text(o, "metadata", "namespace")+"/"+n]
		if p != nil && text(p, "metadata", "labels", "controller-revision-hash") != rev && !waiting {
			c.drop(kindNamed("Pod"), place(p))
			p = nil
		}
		if p == nil {
			node := ""
			if nodes != nil {
				node = nodes[i]
			}
			if !c.launch(o, n, node, now) {
				waiting = true
				continue
			}
			p = c.objects["/pods"][text(o, "metadata", "namespace")+"/"+n]
		}
		all++
		if text(p, "metadata", "labels", "controller-revision-hash") == rev {
			fresh++
		}
		if isReady(p) {
			ready++
		} else {
			waiting = true
		}
	}
	for _, p := range c.podsOf(o) {
		if !slices.Contains(names, text(p, "metadata", "name")) {
			c.drop(kindNamed("Pod"), place(p))
		}
	}
	return ready, all, fresh
}

// refusal is why an app got no new pod.
type refusal struct {
	said string
	at   time.Time
}

// launch asks for one new pod, like a controller does. If someone refuses it, that's noted, and it waits.
func (c *Cluster) launch(owner object, name, node string, now time.Time) bool {
	if why, ok := c.refused[place(owner)]; ok && now.Sub(why.at) < retry && why.said != "" {
		if c.count == c.triedAt[place(owner)] {
			return false
		}
	}
	t := clone(object{"t": at(owner, "spec", "template")})["t"].(object)
	p := object{"apiVersion": "v1", "kind": "Pod", "metadata": meta(t), "spec": t["spec"]}
	m := meta(p)
	m["name"], m["namespace"], m["ownerReferences"] = name, text(owner, "metadata", "namespace"), ownedBy(owner)
	if owner["kind"] != "ReplicaSet" {
		set(p, revision(owner), "metadata", "labels", "controller-revision-hash")
	}
	if node != "" {
		set(p, node, "spec", "nodeName")
	}
	pods := kindNamed("Pod")
	fill(p, pods)
	a := asked{kind: pods, ns: text(owner, "metadata", "namespace")}
	err := c.mutate(a, p)
	if err == nil {
		err = c.admit(a, p, nil)
	}
	if err != nil {
		if old := c.refused[place(owner)]; old.said != err.Error() || now.Sub(old.at) >= retry {
			c.refused[place(owner)] = refusal{err.Error(), now}
			c.keep(kindNamed("Event"), object{"apiVersion": "v1", "kind": "Event", "type": "Warning", "reason": "FailedCreate", "message": "Error creating: " + err.Error(), "count": int64(1),
				"metadata":       object{"name": name + "." + strconv.Itoa(c.count), "namespace": text(owner, "metadata", "namespace")},
				"involvedObject": object{"apiVersion": owner["apiVersion"], "kind": owner["kind"], "name": text(owner, "metadata", "name"), "namespace": text(owner, "metadata", "namespace")},
				"firstTimestamp": stamp(now), "lastTimestamp": stamp(now), "source": object{"component": "controller-manager"}})
		}
		c.triedAt[place(owner)] = c.count
		return false
	}
	delete(c.refused, place(owner))
	c.newPod(p)
	return true
}

func first(l []any) any {
	if len(l) == 0 {
		return nil
	}
	return l[0]
}

// newPod gives a pod its place. It starts a moment later. With a scheduling gate, both wait until that's gone.
func (c *Cluster) newPod(p object) {
	s, _ := p["spec"].(object) // a pod that arrived without one keeps what it has
	if s == nil {
		s = object{}
		p["spec"] = s
	}
	if s["serviceAccountName"] == nil {
		s["serviceAccountName"] = "default"
	}
	if len(list(s["schedulingGates"])) == 0 {
		c.toNode(p)
	}
	set(p, "Pending", "status", "phase")
	if m, _ := p["metadata"].(object); m != nil && m["resourceVersion"] == nil {
		c.keep(kindNamed("Pod"), p)
	}
}

// toNode finds a node for a pod that has none yet.
func (c *Cluster) toNode(p object) {
	s, _ := p["spec"].(object)
	if s == nil {
		return
	}
	if nodes := c.all("/nodes"); text(s, "nodeName") == "" && len(nodes) > 0 {
		// The one that has the fewest pods of this app, so that losing one hurts least
		has := map[string]int{}
		for _, x := range c.all("/pods") {
			has[text(x, "spec", "nodeName")]++
			for _, r := range list(at(x, "metadata", "ownerReferences")) {
				if text(r, "uid") == text(first(list(at(p, "metadata", "ownerReferences"))), "uid") {
					has[text(x, "spec", "nodeName")] += 1000
				}
			}
		}
		names := make([]string, len(nodes))
		for i, n := range nodes {
			names[i] = text(n, "metadata", "name")
		}
		s["nodeName"] = slices.MinFunc(names, func(a, b string) int { return has[a] - has[b] })
	}
}

// start lets a pod's containers run.
func (c *Cluster) start(p object, now time.Time) {
	node := c.objects["/nodes"]["/"+text(p, "spec", "nodeName")]
	host := ""
	for _, x := range list(at(node, "status", "addresses")) {
		if text(x, "type") == "InternalIP" {
			host = text(x, "address")
		}
	}
	ip := address("10.244", place(p))
	if at(p, "spec", "hostNetwork") == true {
		ip = host
	}
	st := object{"phase": "Running", "podIP": ip, "podIPs": []any{object{"ip": ip}}, "hostIP": host, "startTime": stamp(now),
		"conditions": []any{object{"type": "Ready", "status": "True", "lastTransitionTime": stamp(now)}, object{"type": "PodScheduled", "status": "True"}}}
	var cs []any
	for _, ct := range list(at(p, "spec", "containers")) {
		cs = append(cs, object{"name": text(ct, "name"), "image": text(ct, "image"), "imageID": digestOf(text(ct, "image")), "ready": true, "started": true, "restartCount": int64(0),
			"containerID": "containerd://" + short(place(p)+text(ct, "name")), "state": object{"running": object{"startedAt": stamp(now)}}})
	}
	st["containerStatuses"] = cs
	p["status"] = st
	c.count++
	meta(p)["resourceVersion"] = strconv.Itoa(c.count)
}
