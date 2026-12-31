package guard

import (
	"context"
	"fmt"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Briefing is all that a language model gets to know about a cluster: what DiamondKube found, in
// its own sentences. It holds no secrets, settings, environment variables, labels or logs.
type Briefing struct {
	Text  string
	Names []string // the cluster's own names in it, for a person who wants to hide them
	Left  int      // apps that didn't fit
}

// Room for about 15,000 tokens, so that a small model can still read it.
const maxBriefing = 60_000

var levelNames = [4]string{"nothing yet", "baseline", "intermediary", "zero trust"}

// Brief collects the facts. It only reads.
func (c *Cluster) Brief(ctx context.Context, saved bool) (*Briefing, error) {
	d, err := c.Diamond(ctx, saved)
	if err != nil {
		return nil, err
	}
	seen, err := c.survey(ctx, "")
	if err != nil {
		return nil, err
	}
	cloud, err := c.cloudFacts(ctx, seen.all)
	if err != nil {
		return nil, err
	}
	refused, err := c.Refusals(ctx)
	if err != nil {
		return nil, err
	}
	holes, err := c.Vulnerabilities(ctx)
	if err != nil {
		return nil, err
	}
	ai, err := c.AIApps(ctx)
	if err != nil {
		return nil, err
	}
	names, err := c.names(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range refused {
		names = append(names, r.Namespace, r.Name)
	}
	slices.Sort(names)
	b := &Briefing{Names: slices.Compact(names)}
	b.Text, b.Left = brief(d, seen.all, seen.paths("", cloud), refused, holes, ai)
	return b, nil
}

// brief writes down the whole cluster for a model, in plain sentences. The most dangerous apps come first,
// and it returns how many apps no longer fitted.
func brief(d *Diamond, reach []Reach, ways *Paths, refused []Refusal, holes *Vulnerabilities, ai *AI) (string, int) {
	var s strings.Builder
	say := func(format string, a ...any) { fmt.Fprintf(&s, format+"\n", a...) }
	say("# Protection, side by side\nThe cluster has the level of its weakest side: %s. The levels are nothing yet, baseline, intermediary and zero trust.", levelNames[d.Level])
	for _, f := range d.Facets {
		say("\n## %s [[%s]]: %s\n%s", f.Title, f.ID, levelNames[f.Level], f.Why)
		if f.Unknown != "" { // the reason can hold addresses
			say("- Not known: DiamondKube couldn't look here.")
		}
		for _, x := range f.Facts {
			say("- %s: %s", map[string]string{Good: "Good", Gap: "Gap", Info: "Note"}[x.Kind], x.Text)
		}
		if f.Next != nil {
			say("- Next step: %s", f.Next.Text)
			if f.Next.Risk != "" {
				say("- Risk of that step: %s", f.Next.Risk)
			}
		}
		if f.ID == d.First {
			say("- DiamondKube advises to do this first.")
		}
	}

	say("\n# What the cluster refused recently [[refused]]")
	for i, r := range refused {
		if i == 20 {
			say("- And %d more.", len(refused)-i)
			break
		}
		now := "refused, at " + r.At.UTC().Format("15:04") + " UTC"
		if r.Now {
			now = "still refused now"
		}
		say("- %s %s in namespace %s: %s. Refused by: %s.", r.Kind, r.Name, r.Namespace, now, r.By)
		for _, x := range r.Reasons {
			say("  - Reason: %s. Fix: %s", x.Title, x.Fix)
		}
		if len(r.Reasons) == 0 {
			say("  - DiamondKube doesn't know this rule. Its message is on the page, and isn't included here.")
		}
	}
	if len(refused) == 0 {
		say("- Nothing.")
	}

	if len(ai.Apps) > 0 {
		say("\n# Apps with AI in them [[ai]]\nAn agent does what a text tells it to, also a stranger's. Three things are dangerous together: something private, a stranger's text, and a way out.")
	}
	for i, a := range ai.Apps {
		if i == 20 {
			say("- And %d more.", len(ai.Apps)-i)
			break
		}
		say("- %s %s in namespace %s: %s.", a.Kind, a.Name, a.Namespace, strings.ToLower(a.Role[:1])+a.Role[1:])
		for _, p := range a.Problems {
			say("  - Problem: %s Fix: %s", p.Text, p.Fix)
		}
	}

	if l := ways.lines(); len(l) > 0 {
		say("\n# The easiest ways from outside to what an attacker wants [[paths]]\nEach step to another app is a connection that's open. They still need a hole in most of those apps.")
		for _, x := range l {
			say("- From %s.", x)
		}
	}

	risk := map[string]AppRisk{}
	for _, a := range holes.Apps {
		risk[a.Namespace+"/"+a.Kind+"/"+a.Name] = a
	}
	if holes.Scanner == "" {
		say("\nNo scanner looks for known vulnerabilities, so nothing is known about those.")
	}
	say("\n# Apps, and what someone who breaks into one could do next [[reach]]")
	// What is most exposed goes first, in case the rest doesn't fit.
	weight := func(r Reach) (n int) {
		if r.Outside != "" {
			n += 4
		}
		if r.Node != "" {
			n += 3
		}
		if risk[r.Namespace+"/"+r.Kind+"/"+r.Name].Exploited > 0 {
			n += 5
		}
		return n + min(len(r.Kubernetes), 2) + min(len(r.Helps), 2)
	}
	reach = slices.Clone(reach)
	slices.SortStableFunc(reach, func(a, b Reach) int { return weight(b) - weight(a) })
	for i, r := range reach {
		t := r.brief(risk[r.Namespace+"/"+r.Kind+"/"+r.Name])
		if s.Len()+len(t) > maxBriefing {
			say("\n%d more apps didn't fit here. They're less exposed than these.", len(reach)-i)
			return s.String(), len(reach) - i
		}
		s.WriteString(t)
	}
	return s.String(), 0
}

// brief writes down one app: who can reach it, what it can do, and what's known to be wrong with it.
func (r Reach) brief(risk AppRisk) string {
	var s strings.Builder
	say := func(format string, a ...any) { fmt.Fprintf(&s, format+"\n", a...) }
	say("\n## %s %s in namespace %s", r.Kind, r.Name, r.Namespace)
	if r.Outside != "" {
		say("- People outside the cluster can reach it. %s", r.Outside)
	}
	if r.Node != "" {
		say("- %s", r.Node)
	}
	for _, x := range r.Helps {
		say("- Helps an attacker: %s.", x)
	}
	for _, x := range r.Stops {
		say("- Holds an attacker back: %s.", x)
	}
	if r.Secrets > 0 {
		say("- It gets %s, so an attacker in it would have those.", plural(r.Secrets, "secret", "secrets"))
	}
	switch {
	case r.Count == 0:
		say("- It can't connect to any of the %d other apps.", r.Of)
	case r.Count == r.Of && r.AnyPort:
		say("- It can connect to every one of the %d other apps, on any port.", r.Of)
	default:
		var l []string
		for _, t := range r.Apps {
			l = append(l, t.Name+" in "+t.Namespace+" ("+t.Ports+")")
		}
		if n := r.Count - len(r.Apps); n > 0 {
			l = append(l, fmt.Sprintf("%d more", n))
		}
		say("- It can connect to %d of the %d other apps: %s.", r.Count, r.Of, strings.Join(l, ", "))
	}
	say("- Outside the cluster it can connect to: %s.", map[string]string{"all": "anything", "some": "some addresses", "none": "nothing"}[r.Internet])
	if r.Cloud {
		say("- On a cloud, it can ask for the cloud's credentials.")
	}
	switch {
	case !r.Token:
		say("- It has no Kubernetes credentials.")
	case len(r.Kubernetes) == 0:
		say("- It has Kubernetes credentials, but they allow nothing dangerous that DiamondKube knows.")
	default:
		say("- Its Kubernetes credentials let an attacker: %s.", strings.Join(r.Kubernetes, "; "))
	}
	for _, i := range risk.Images {
		for _, h := range i.Holes {
			fix := "no fixed version yet"
			if h.Fixed != "" {
				fix = "fixed in " + h.Fixed
			}
			say("- Known to be exploited by attackers: %s in %s %s, %s.", h.ID, h.Package, h.Installed, fix)
		}
	}
	if risk.Serious > 0 {
		say("- %s that a newer version fixes.", plural(risk.Serious, "serious vulnerability", "serious vulnerabilities"))
	}
	for _, x := range r.Unsure[:max(len(r.Unsure)-1, 0)] { // the last one is about every app
		say("- Not sure: %s", x)
	}
	return s.String()
}

// commonNames say nothing about anyone's cluster, so they're never worth hiding.
var commonNames = []string{"default", "kubernetes", "kube-dns", "coredns", "docker.io/library"}

// names lists what the cluster calls its own things.
func (c *Cluster) names(ctx context.Context) ([]string, error) {
	var out []string
	add := func(s string) {
		if s != "" && !slices.Contains(commonNames, s) && !slices.Contains(systemNamespaces, s) {
			out = append(out, s)
		}
	}
	all := metav1.ListOptions{}
	nss, err := c.kube.CoreV1().Namespaces().List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	for _, x := range nss.Items {
		add(x.Name)
	}
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	for _, x := range nodes.Items {
		add(x.Name)
	}
	svcs, err := c.kube.CoreV1().Services("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	for _, x := range svcs.Items {
		add(x.Name)
	}
	sas, err := c.kube.CoreV1().ServiceAccounts("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list service accounts: %w", err)
	}
	for _, x := range sas.Items {
		add(x.Name)
	}
	crbs, err := c.kube.RbacV1().ClusterRoleBindings().List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list cluster role bindings: %w", err)
	}
	for _, x := range crbs.Items {
		if !strings.HasPrefix(x.Name, "system:") {
			add(x.Name)
		}
	}
	nps, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list network policies: %w", err)
	}
	for _, x := range nps.Items {
		if !ours(&x) {
			add(x.Name)
		}
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	for _, w := range ws {
		add(w.Name)
		for _, l := range [][]any{list(w.Full()["spec"].(map[string]any)["initContainers"]), list(w.Full()["spec"].(map[string]any)["containers"])} {
			for _, x := range l {
				n, _, _ := unstructured.NestedString(x.(map[string]any), "name")
				add(n)
			}
		}
		for _, r := range repositories(w) {
			add(r)
		}
	}
	for _, p := range placesOf(ws) {
		add(strings.TrimSuffix(p.Name, "/"))
	}
	return out, nil
}
