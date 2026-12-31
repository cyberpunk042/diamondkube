package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Some tools can't follow every rule: Longhorn has to mount disks, and Calico has to change its
// node's network. Refusing them would take your volumes or your network down with them. Leaving
// their whole namespace out would let anyone in there do the same. So an exception names who may
// break which rule: one service account, running only the images of that tool.

// Exception lets certain pods break certain rules, for a reason.
type Exception struct {
	Namespace string `json:"namespace"`
	Account   string `json:"account"` // the service account its pods use
	// Images are repositories. One that ends in "/" or "-" covers everything that starts with it.
	Images []string `json:"images"`
	Rules  []string `json:"rules"`
	Why    string   `json:"why"`
	Until  string   `json:"until,omitempty"`  // the last day it's valid, such as 2027-03-31
	Mirror string   `json:"mirror,omitempty"` // an unusual registry, if a tool's images come from one
	Tool   string   `json:"tool,omitempty"`   // set if DiamondKube knows the tool. Otherwise a person asked for it
}

// Allowed is a rule that a workload may break.
type Allowed struct {
	Rule  string `json:"rule"`
	Why   string `json:"why"`
	Until string `json:"until,omitempty"`
	Tool  string `json:"tool,omitempty"`
}

const (
	exceptionNote = "diamondkube.io/exceptions" // on a policy: the exceptions it holds
	dateOnly      = "2006-01-02"
)

// nodeTool is a tool that works on the nodes themselves.
type nodeTool struct {
	name string
	kind string // of infrastructure
	// main recognises it. One that ends in "/" or "-" is the start of all its images.
	main []string
	// may lists the most it can be allowed. It only gets what it breaks today, or needs later.
	may []string
	why string
	// later is for pods that it only starts when it needs them: service account → rules
	later map[string][]string
}

var (
	onDisks   = []string{"no-privileged", "no-host-files", "no-root", "no-privilege-gain", "read-only-files"}
	onNodes   = []string{"no-privileged", "no-host-access", "no-host-files", "no-root", "no-privilege-gain", "read-only-files"}
	onlyReads = []string{"no-host-files", "no-root", "no-privilege-gain", "read-only-files"}
	nodeTools = []nodeTool{
		{name: "Longhorn", kind: storage, main: []string{"longhornio/", "mirrored-longhornio-"}, may: onDisks,
			why:   "Longhorn manages the disks of your nodes and mounts your volumes.",
			later: map[string][]string{"longhorn-service-account": onDisks}},
		{name: "Rook", kind: storage, main: []string{"rook/ceph", "ceph/ceph", "cephcsi/cephcsi"}, may: onNodes, why: "Rook runs Ceph on the disks of your nodes and mounts your volumes."},
		{name: "OpenEBS", kind: storage, main: []string{"openebs/"}, may: onNodes, why: "OpenEBS manages the disks of your nodes and mounts your volumes."},
		{name: "Tigera Operator", kind: networking, main: []string{"tigera/operator", "calico/operator"}, may: []string{"no-host-access", "no-host-files", "no-root", "no-privilege-gain", "read-only-files"}, why: "It installs Calico, so it has to work before there is a network."},
		{name: "Calico", kind: networking, main: []string{"calico/", "mirrored-calico-"}, may: onNodes, why: "Calico is your cluster's network, and sets it up on each node."},
		{name: "Tetragon", kind: security, main: []string{"cilium/tetragon", "cilium/tetragon-", "cilium/hubble-export-stdout"}, may: onNodes, why: "Tetragon watches and limits running apps from inside each node."},
		{name: "Cilium", kind: networking, main: []string{"cilium/"}, may: onNodes, why: "Cilium is your cluster's network, and sets it up on each node."},
		{name: "Antrea", kind: networking, main: []string{"antrea/"}, may: onNodes, why: "Antrea is your cluster's network, and sets it up on each node."},
		{name: "Flannel", kind: networking, main: []string{"flannel-io/flannel"}, may: onNodes, why: "Flannel is your cluster's network, and sets it up on each node."},
		{name: "MetalLB", kind: networking, main: []string{"metallb/speaker"}, may: []string{"no-host-access", "no-root", "no-privilege-gain", "read-only-files"}, why: "MetalLB answers for your public addresses on the node's own network."},
		{name: "Istio", kind: networking, main: []string{"/install-cni", "/ztunnel"}, may: onNodes, why: "This part of Istio directs the traffic of every app on its node."},
		{name: "Linkerd", kind: networking, main: []string{"linkerd/cni-plugin"}, may: onNodes, why: "This part of Linkerd sets up the network on each node."},
		{name: "Falco", kind: security, main: []string{"falcosecurity/"}, may: onNodes, why: "Falco watches everything that happens on a node."},
		{name: "Tracee", kind: security, main: []string{"aquasec/tracee"}, may: onNodes, why: "Tracee watches everything that happens on a node."},
		{name: "NeuVector", kind: security, main: []string{"neuvector/"}, may: onNodes, why: "NeuVector watches and limits running apps on each node."},
		{name: "Node exporter", kind: observing, main: []string{"prometheus/node-exporter"}, may: []string{"no-host-access", "no-host-files", "no-root", "no-privilege-gain", "read-only-files"}, why: "It measures the node itself."},
		{name: "Datadog", kind: observing, main: []string{"datadog/agent", "datadog/system-probe"}, may: onNodes, why: "The Datadog agent measures the node itself."},
		{name: "Velero", kind: storage, main: []string{"velero/velero"}, may: onDisks, why: "Velero copies the files of your volumes from the node."},
		{name: "NVIDIA", main: []string{"nvidia/gpu-operator", "nvidia/k8s-device-plugin", "nvidia/driver", "nvidia/container-toolkit", "nvidia/k8s/container-toolkit", "nvidia/k8s/dcgm-exporter", "nvidia/cloud-native/"}, may: onNodes, why: "It sets up the graphics cards of your nodes."},
		{name: "Kured", main: []string{"kubereboot/kured"}, may: onNodes, why: "Kured restarts nodes after an update."},
		{name: "Log collector", kind: observing, main: []string{"grafana/promtail", "fluent/fluent-bit", "fluent/fluentd", "fluent/fluentd-kubernetes-daemonset", "beats/filebeat", "timberio/vector"},
			may: onlyReads, why: "It reads the logs of all apps from the node's files."},
	}
)

// repository strips the version of an image.
func repository(image string) string {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	return image
}

// open tells whether the name of an image is only the start of several.
func open(image string) bool { return strings.HasSuffix(image, "/") || strings.HasSuffix(image, "-") }

// covers recognises an image, and returns what an exception should name.
func (t nodeTool) covers(image string) string {
	repo := repository(image)
	for _, m := range t.main {
		if strings.HasPrefix(m, "/") {
			if strings.HasSuffix(repo, m) {
				return repo
			}
			continue
		}
		if !open(m) {
			if repo == m || strings.HasSuffix(repo, "/"+m) {
				return repo
			}
			continue
		}
		if i := strings.Index(repo, m); i == 0 || (i > 0 && repo[i-1] == '/') {
			return repo[:i+len(m)]
		}
	}
	return ""
}

// everyImage lists the images of all containers, also of those that a mesh adds. An exception must cover all
// of them, or an attacker would only have to add one.
func everyImage(w Workload) (out []string) {
	for _, k := range []string{"containers", "initContainers"} {
		l, _, _ := unstructured.NestedSlice(w.Full(), "spec", k)
		for _, c := range l {
			out = append(out, str(c.(map[string]any), "image"))
		}
	}
	return out
}

// repositories are an app's images without their versions.
func repositories(w Workload) []string {
	out := []string{}
	for _, i := range everyImage(w) {
		out = append(out, repository(i))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func account(w Workload) string {
	if a := str(w.Pod, "spec", "serviceAccountName"); a != "" {
		return a
	}
	return "default"
}

// nodeToolOf finds the well-known tool that an app is, by its first image. It's nil for all others.
func nodeToolOf(w Workload) *nodeTool {
	if l := images(w); len(l) > 0 {
		for i := range nodeTools {
			if nodeTools[i].covers(l[0]) != "" {
				return &nodeTools[i]
			}
		}
	}
	return nil
}

// spellings returns the ways to write an image on Docker Hub. A tool can use one for itself and
// another for what it starts.
func spellings(image string) []string {
	bare := strings.TrimPrefix(image, "docker.io/")
	if host, _, ok := strings.Cut(bare, "/"); bare == image && ok && strings.ContainsAny(host, ".:") {
		return []string{image} // another registry
	}
	return []string{"docker.io/" + bare, bare}
}

// usual reports whether an image comes from a place where these tools are published.
func usual(image string) bool {
	host, path, ok := strings.Cut(image, "/")
	if !ok || !strings.ContainsAny(host, ".:") {
		path = image
	} else if !slices.Contains([]string{"docker.io", "quay.io", "ghcr.io", "gcr.io", "registry.k8s.io", "registry.istio.io", "cr.fluentbit.io", "cr.l5d.io", "nvcr.io", "public.ecr.aws"}, host) {
		return false
	}
	owner, _, _ := strings.Cut(path, "/")
	return slices.Contains([]string{"longhornio", "rancher", "rook", "ceph", "cephcsi", "openebs", "tigera", "calico", "cilium", "metallb", "istio", "istio-release", "release", "linkerd",
		"falcosecurity", "prometheus", "datadog", "velero", "nvidia", "kubereboot", "grafana", "fluent", "beats", "timberio",
		"antrea", "flannel-io", "aquasec", "neuvector"}, owner)
}

// toolExceptions works out what the tools on the nodes need. broken holds the rules each app breaks.
func toolExceptions(ws []Workload, broken [][]string, c Choices) []Exception {
	type who struct{ ns, tool, account string }
	found := map[who]*Exception{}
	var order []who
	mirrors := map[who]string{}
	add := func(k who, why string, images, rules []string) {
		x := found[k]
		if x == nil {
			x = &Exception{Namespace: k.ns, Account: k.account, Why: why, Tool: k.tool}
			found[k], order = x, append(order, k)
		}
		x.Images, x.Rules = append(x.Images, images...), append(x.Rules, rules...)
	}
	for i, w := range ws {
		t := nodeToolOf(w)
		if t == nil || slices.Contains(c.Refused, w.Namespace+"/"+t.name) {
			continue
		}
		var names []string
		for _, image := range everyImage(w) {
			name := t.covers(image)
			if name == "" {
				name = repository(image) // a helper that it brings along
			}
			names = append(names, spellings(name)...)
		}
		if name := t.covers(images(w)[0]); !usual(name) {
			mirrors[who{w.Namespace, t.name, account(w)}] = strings.TrimSuffix(strings.TrimSuffix(name, "/"), "-")
		}
		var need []string
		for _, r := range broken[i] {
			if slices.Contains(t.may, r) {
				need = append(need, r)
			}
		}
		if len(need) > 0 {
			add(who{w.Namespace, t.name, account(w)}, t.why, names, need)
		}
		if later := t.later[account(w)]; later != nil {
			add(who{w.Namespace, t.name, account(w)}, t.why, names, later)
		}
	}
	out := []Exception{}
	for _, k := range order {
		x := *found[k]
		slices.Sort(x.Images)
		x.Images = slices.Compact(x.Images)
		x.Rules, x.Mirror = inOrder(x.Rules), mirrors[k]
		out = append(out, x)
	}
	return out
}

// inOrder sorts rules the way they're listed, most serious first, and drops doubles.
func inOrder(ids []string) (out []string) {
	for _, r := range Rules {
		if slices.Contains(ids, r.ID) {
			out = append(out, r.ID)
		}
	}
	if slices.Contains(ids, exploitedRule) {
		out = append(out, exploitedRule)
	}
	if slices.Contains(ids, scannedRule) {
		out = append(out, scannedRule)
	}
	return out
}

var (
	imageName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:/-]*$`)
)

// validate refuses exceptions that are wider than they look, or that nobody could explain later.
func (x Exception) validate() error {
	bad := func(what string) error { return fmt.Errorf("an exception has %s", what) }
	switch {
	case len(validation.IsDNS1123Label(x.Namespace)) > 0:
		return bad("no valid namespace")
	case len(validation.IsDNS1123Subdomain(x.Account)) > 0:
		return bad("no valid service account")
	case len(x.Images) == 0 || slices.ContainsFunc(x.Images, func(i string) bool { return !imageName.MatchString(i) || open(i) }):
		return bad("no valid image. Name each one in full, without its version")
	case len(x.Rules) == 0 || len(inOrder(x.Rules)) != len(x.Rules):
		return bad("no valid rule")
	case len(strings.TrimSpace(x.Why)) < 10 || len(x.Why) > 500:
		return errors.New("give each exception a reason, in 10 to 500 characters")
	case x.Tool != "":
		return bad("a tool's name, which only DiamondKube may set")
	}
	if x.Until != "" {
		if _, err := time.Parse(dateOnly, x.Until); err != nil {
			return bad("no valid last day")
		}
	}
	return nil
}

// over reports whether an exception's last day has passed.
func (x Exception) over(now time.Time) bool {
	return x.Until != "" && x.Until < now.UTC().Format(dateOnly)
}

// match tells whether an exception is for this app. Every one of its images has to be covered.
func (x Exception) match(w Workload) bool {
	return x.Namespace == w.Namespace && x.Account == account(w) && !slices.ContainsFunc(everyImage(w), func(i string) bool {
		return !slices.ContainsFunc(x.Images, func(allowed string) bool {
			return (open(allowed) && strings.HasPrefix(i, allowed)) || (!open(allowed) && repository(i) == allowed)
		})
	})
}

// cel says the same to Kyverno.
func (x Exception) cel() string {
	var l []string
	for _, i := range x.Images {
		if open(i) {
			l = append(l, "c.image.startsWith("+celString(i)+")")
		} else {
			l = append(l, "c.image == "+celString(i), "c.image.startsWith("+celString(i+":")+")", "c.image.startsWith("+celString(i+"@")+")")
		}
	}
	return fmt.Sprintf("(object.metadata.namespace == %s && object.spec.?serviceAccountName.orValue('default') == %s && object.spec.?ephemeralContainers.orValue([]).size() == 0 && %s.all(c, %s))",
		celString(x.Namespace), celString(x.Account), containers, strings.Join(l, " || "))
}

// exempt adds the exceptions for a rule to its policy, and notes them there for people to read.
func exempt(o *unstructured.Unstructured, rule string, all []Exception) error {
	var mine []Exception
	var cel []string
	for _, x := range all {
		if slices.Contains(x.Rules, rule) {
			x.Rules = nil
			mine, cel = append(mine, x), append(cel, x.cel())
		}
	}
	if len(mine) == 0 {
		return nil
	}
	l, found, _ := unstructured.NestedSlice(o.Object, "spec", "validations")
	if !found || len(l) == 0 {
		return fmt.Errorf("%s has no validation to add the exception to", o.GetName())
	}
	v, ok := l[0].(map[string]any)
	if !ok {
		return fmt.Errorf("%s's first validation isn't a map", o.GetName())
	}
	expr, ok := v["expression"].(string)
	if !ok {
		return fmt.Errorf("%s's first validation has no expression", o.GetName())
	}
	v["expression"] = expr + " || " + strings.Join(cel, " || ")
	if err := unstructured.SetNestedSlice(o.Object, l, "spec", "validations"); err != nil {
		return err
	}
	b, err := json.Marshal(mine)
	if err != nil {
		return err
	}
	notes := o.GetAnnotations()
	if notes == nil {
		notes = map[string]string{}
	}
	notes[exceptionNote] = string(b)
	o.SetAnnotations(notes)
	return nil
}

// noted reads the exceptions that a policy holds.
func noted(o *unstructured.Unstructured) (out []Exception) {
	if json.Unmarshal([]byte(o.GetAnnotations()[exceptionNote]), &out) != nil {
		return nil
	}
	for i := range out {
		out[i].Rules = []string{strings.TrimSuffix(strings.TrimPrefix(o.GetName(), policyPrefix), "-report")}
	}
	return out
}

// proveExceptions tries to misuse each exception: the right namespace and the right account, but
// another image.
func (c *Cluster) proveExceptions(ctx context.Context, ps []*unstructured.Unstructured, names []string) []Proof {
	var out []Proof
	done := map[string]bool{}
	for _, r := range Rules {
		i := slices.IndexFunc(ps, func(o *unstructured.Unstructured) bool {
			return o.GetKind() == "ValidatingPolicy" && o.GetName() == policyPrefix+r.ID
		})
		if i < 0 || !blocks(ps[i]) {
			continue
		}
		for _, x := range noted(ps[i]) {
			who := x.Namespace + "/" + x.Account
			if done[who] || !slices.Contains(names, x.Namespace) || slices.Contains(excluded(ps[i]), x.Namespace) {
				continue
			}
			done[who] = true
			title := x.Tool
			if title == "" {
				title = x.Account
			}
			p := Proof{Rule: r.ID, Name: "Misuse the exception for " + title, Namespace: x.Namespace}
			as := func(spec map[string]any) map[string]any {
				spec["serviceAccountName"] = x.Account
				return spec
			}
			if err := c.tryPod(ctx, x.Namespace, as(compliantPod())); err != nil {
				p.Outcome, p.Detail = "invalid", "A harmless pod was refused too, so this test proves nothing: "+shorten(err.Error())
			} else if err := c.tryPod(ctx, x.Namespace, as(attackPod(r))); err == nil {
				p.Outcome, p.Detail = "allowed", "The cluster accepted another image with the same rights."
			} else if strings.Contains(err.Error(), policyPrefix+r.ID) || c.alsoBreaks(ctx, x.Namespace, as(attackPod(r)), r.ID, err) {
				p.Outcome, p.Detail = "blocked", "The same service account with another image was refused: "+lower(r.Title)+"."
			} else {
				p.Outcome, p.Detail = "blocked-by-other", shorten(err.Error())
			}
			out = append(out, p)
		}
	}
	return out
}
