package guard

import (
	"cmp"
	"slices"
	"strings"
)

// Node kinds in DiamondKube's unified security relationship graph.
const (
	NodeWorkload      = "workload"
	NodePolicy        = "policy"
	NodeControl       = "control"
	NodePrize         = "prize"
	NodeExposure      = "exposure"
	NodeIdentity      = "identity"
	NodeCloudRole     = "cloud-role"
	NodeVulnerability = "vulnerability"
)

// Edge relations connecting workloads, exposures, identities, vulnerabilities, policies, controls, and attack targets.
const (
	EdgeExposes      = "exposes"
	EdgeReaches      = "reaches"
	EdgeTargets      = "targets"
	EdgeProtects     = "protects"
	EdgeGovernedBy   = "governed-by"
	EdgeEnforcedVia  = "enforced-via"
	EdgeAssumes      = "assumes"
	EdgeGrants       = "grants"
	EdgeVulnerableTo = "vulnerable-to"
	EdgeAIExposure   = "ai-lethal-trifecta"
)

// GraphNode represents one typed entity inside a SecurityGraph.
type GraphNode struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Label     string `json:"label"`
	Namespace string `json:"namespace,omitempty"`
	Level     string `json:"level,omitempty"`
	Status    string `json:"status,omitempty"`
}

// GraphEdge represents a directed security relationship between two GraphNodes.
type GraphEdge struct {
	From     string `json:"from"`
	To       string `json:"to"`
	Relation string `json:"relation"`
	Detail   string `json:"detail,omitempty"`
}

// GraphSummary reports aggregate counts across a SecurityGraph.
type GraphSummary struct {
	Nodes            int `json:"nodes"`
	Edges            int `json:"edges"`
	Workloads        int `json:"workloads"`
	Policies         int `json:"policies"`
	Identities       int `json:"identities"`
	CloudRoles       int `json:"cloudRoles"`
	Vulnerabilities  int `json:"vulnerabilities"`
	AIApps           int `json:"aiApps"`
	AILethalTrifecta int `json:"aiLethalTrifecta"`
	Exposed          int `json:"exposed"`
	AttackPaths      int `json:"attackPaths"`
}

// SecurityGraph unifies exposure, attack paths, RBAC/cloud identities, exploited
// vulnerabilities, AI risk, policies, and effective control assurance into one
// deterministic, queryable graph for prioritization and blast-radius analysis.
type SecurityGraph struct {
	Nodes   []GraphNode  `json:"nodes"`
	Edges   []GraphEdge  `json:"edges"`
	Summary GraphSummary `json:"summary"`
}

// GraphInput supplies existing read-only observations to assemble a SecurityGraph.
// All fields are optional so partial cluster permissions degrade cleanly.
type GraphInput struct {
	Paths   *Paths
	Report  *ThreeWayReport
	Posture *EffectivePosture
	Rights  []Rights
	Cloud   *Cloud
	Vulns   *Vulnerabilities
	AI      *AI
}

// BuildSecurityGraph deterministically constructs a deduplicated, sorted SecurityGraph
// from attack-path analysis, three-way policy state, and effective assurance evidence.
func BuildSecurityGraph(in GraphInput) *SecurityGraph {
	nodeMap := map[string]GraphNode{}
	edgeMap := map[string]GraphEdge{}
	addNode := func(n GraphNode) {
		if n.ID == "" {
			return
		}
		if prev, ok := nodeMap[n.ID]; ok {
			n.Namespace = cmp.Or(n.Namespace, prev.Namespace)
			n.Level = cmp.Or(n.Level, prev.Level)
			n.Status = cmp.Or(n.Status, prev.Status)
		}
		nodeMap[n.ID] = n
	}
	addEdge := func(e GraphEdge) {
		if e.From == "" || e.To == "" || e.Relation == "" {
			return
		}
		edgeMap[e.From+"\x00"+e.Relation+"\x00"+e.To] = e
	}

	attackPaths := 0
	exposedCount := 0
	if in.Paths != nil {
		addNode(GraphNode{ID: "exposure:internet", Kind: NodeExposure, Label: "Internet"})
		for _, app := range in.Paths.Outside {
			id := "workload:" + app
			addNode(GraphNode{ID: id, Kind: NodeWorkload, Label: app, Namespace: appNamespace(app), Status: "exposed"})
			addEdge(GraphEdge{From: "exposure:internet", To: id, Relation: EdgeExposes})
			exposedCount++
		}
		attackPaths = len(in.Paths.Found)
		for _, p := range in.Paths.Found {
			prizeID := "prize:" + p.Prize + ":" + p.Text
			addNode(GraphNode{ID: prizeID, Kind: NodePrize, Label: cmp.Or(p.Text, p.Prize), Level: p.Prize})
			var prevID string
			for _, st := range p.Steps {
				id := "workload:" + st.App
				addNode(GraphNode{ID: id, Kind: NodeWorkload, Label: st.App, Namespace: appNamespace(st.App)})
				if prevID != "" {
					addEdge(GraphEdge{From: prevID, To: id, Relation: EdgeReaches, Detail: st.How})
				}
				prevID = id
			}
			if prevID != "" {
				addEdge(GraphEdge{From: prevID, To: prizeID, Relation: EdgeTargets, Detail: p.Prize})
			}
		}
	}

	// Add vulnerability and AI workloads before RBAC/cloud so bare app names resolve
	// onto the exact workload:<ns>/<kind>/<name> node whenever possible.
	vulnCount := 0
	if in.Vulns != nil {
		for _, app := range in.Vulns.Apps {
			label := app.Namespace + "/" + app.Kind + "/" + app.Name
			wid := "workload:" + label
			status := ""
			if app.Outside != "" {
				status = "exposed"
			}
			addNode(GraphNode{ID: wid, Kind: NodeWorkload, Label: label, Namespace: app.Namespace, Status: status})
			for _, img := range app.Images {
				for _, hole := range img.Holes {
					vid := "vuln:" + hole.ID
					level := "exploited"
					if hole.Ransom {
						level = "ransomware"
					}
					addNode(GraphNode{ID: vid, Kind: NodeVulnerability, Label: cmp.Or(hole.Name, hole.ID), Level: level, Status: hole.Package})
					addEdge(GraphEdge{From: wid, To: vid, Relation: EdgeVulnerableTo, Detail: img.Image})
					vulnCount++
				}
			}
		}
	}
	_ = vulnCount

	aiApps := 0
	aiTrifecta := 0
	if in.AI != nil {
		for _, app := range in.AI.Apps {
			aiApps++
			label := app.Namespace + "/" + app.Kind + "/" + app.Name
			wid := "workload:" + label
			addNode(GraphNode{ID: wid, Kind: NodeWorkload, Label: label, Namespace: app.Namespace, Level: app.Role})
			if app.Three {
				aiTrifecta++
				pid := "prize:ai:" + label
				addNode(GraphNode{ID: pid, Kind: NodePrize, Label: "AI lethal trifecta: " + label, Level: "critical"})
				addEdge(GraphEdge{From: wid, To: pid, Relation: EdgeAIExposure, Detail: app.Role})
			}
		}
	}

	// resolveWorkload matches a bare app name in ns against an existing workload node
	// before creating a fallback workload:<ns>/<app> node.
	resolveWorkload := func(ns, app string) string {
		if strings.Contains(app, "/") {
			id := "workload:" + app
			addNode(GraphNode{ID: id, Kind: NodeWorkload, Label: app, Namespace: appNamespace(app)})
			return id
		}
		suffix := "/" + app
		var matched string
		for id, n := range nodeMap {
			if n.Kind == NodeWorkload && n.Namespace == ns && strings.HasSuffix(n.Label, suffix) {
				if matched == "" || id < matched {
					matched = id
				}
			}
		}
		if matched != "" {
			return matched
		}
		label := ns + "/" + app
		id := "workload:" + label
		addNode(GraphNode{ID: id, Kind: NodeWorkload, Label: label, Namespace: ns})
		return id
	}

	for _, r := range in.Rights {
		if r.Account == "" {
			continue
		}
		iid := "identity:" + r.Namespace + "/" + r.Account
		level := "standard"
		if len(r.Dangerous) > 0 {
			level = "dangerous"
		}
		addNode(GraphNode{ID: iid, Kind: NodeIdentity, Label: r.Namespace + "/" + r.Account, Namespace: r.Namespace, Level: level})
		for _, app := range r.Apps {
			wid := resolveWorkload(r.Namespace, app)
			addEdge(GraphEdge{From: wid, To: iid, Relation: EdgeAssumes})
		}
		for _, perm := range r.Dangerous {
			pid := "prize:rbac:" + perm
			addNode(GraphNode{ID: pid, Kind: NodePrize, Label: perm, Level: "dangerous"})
			addEdge(GraphEdge{From: iid, To: pid, Relation: EdgeGrants, Detail: "rbac"})
		}
	}

	if in.Cloud != nil {
		for _, ca := range in.Cloud.Access {
			roleLabel := cmp.Or(ca.Identity, ca.Cloud+":"+ca.Way)
			cid := "cloud:" + ca.Cloud + ":" + roleLabel
			level := "standard"
			if len(ca.Dangerous) > 0 || ca.Key {
				level = "dangerous"
			}
			addNode(GraphNode{ID: cid, Kind: NodeCloudRole, Label: roleLabel, Namespace: ca.Namespace, Level: level, Status: ca.Cloud})
			var iid string
			if ca.Account != "" {
				iid = "identity:" + ca.Namespace + "/" + ca.Account
				addNode(GraphNode{ID: iid, Kind: NodeIdentity, Label: ca.Namespace + "/" + ca.Account, Namespace: ca.Namespace})
				addEdge(GraphEdge{From: iid, To: cid, Relation: EdgeAssumes, Detail: ca.Way})
			}
			for _, app := range ca.Apps {
				wid := resolveWorkload(ca.Namespace, app)
				if iid != "" {
					addEdge(GraphEdge{From: wid, To: iid, Relation: EdgeAssumes})
				} else {
					addEdge(GraphEdge{From: wid, To: cid, Relation: EdgeAssumes, Detail: ca.Way})
				}
			}
			for _, perm := range ca.Dangerous {
				pid := "prize:cloud:" + ca.Cloud + ":" + perm
				addNode(GraphNode{ID: pid, Kind: NodePrize, Label: perm, Level: "dangerous"})
				addEdge(GraphEdge{From: cid, To: pid, Relation: EdgeGrants, Detail: ca.Cloud})
			}
		}
		for _, nodeApp := range in.Cloud.Node {
			wid := resolveWorkload("", nodeApp)
			cid := "cloud:" + cmp.Or(in.Cloud.Name, "node") + ":node-credentials"
			addNode(GraphNode{ID: cid, Kind: NodeCloudRole, Label: "Node credentials", Level: "dangerous", Status: in.Cloud.Name})
			addEdge(GraphEdge{From: wid, To: cid, Relation: EdgeAssumes, Detail: "node-metadata"})
		}
	}

	if in.Posture != nil {
		for _, ctrl := range in.Posture.Controls {
			addNode(GraphNode{
				ID:     "control:" + ctrl.Control,
				Kind:   NodeControl,
				Label:  ctrl.Control,
				Level:  ctrl.Level,
				Status: ctrl.Reason,
			})
		}
	}

	if in.Report != nil {
		for _, it := range in.Report.Items {
			pid := "policy:" + it.Key
			ns := namespaceOfKey(it.Key)
			addNode(GraphNode{
				ID:        pid,
				Kind:      NodePolicy,
				Label:     it.Key,
				Namespace: ns,
				Status:    it.Status,
			})
			if dom := domainForPolicyKey(it.Key); dom != "" {
				cid := "control:" + dom
				if _, ok := nodeMap[cid]; !ok {
					addNode(GraphNode{ID: cid, Kind: NodeControl, Label: dom, Level: AssuranceUnknown})
				}
				addEdge(GraphEdge{From: pid, To: cid, Relation: EdgeEnforcedVia})
			}
			for _, n := range nodeMap {
				if n.Kind == NodeWorkload && (ns == "" || n.Namespace == ns) {
					addEdge(GraphEdge{From: pid, To: n.ID, Relation: EdgeProtects})
					addEdge(GraphEdge{From: n.ID, To: pid, Relation: EdgeGovernedBy})
				}
			}
		}
	}

	nodes := make([]GraphNode, 0, len(nodeMap))
	var summary GraphSummary
	for _, n := range nodeMap {
		nodes = append(nodes, n)
		switch n.Kind {
		case NodeWorkload:
			summary.Workloads++
		case NodePolicy:
			summary.Policies++
		case NodeIdentity:
			summary.Identities++
		case NodeCloudRole:
			summary.CloudRoles++
		case NodeVulnerability:
			summary.Vulnerabilities++
		}
	}
	summary.AIApps = aiApps
	summary.AILethalTrifecta = aiTrifecta
	slices.SortFunc(nodes, func(a, b GraphNode) int { return strings.Compare(a.ID, b.ID) })

	edges := make([]GraphEdge, 0, len(edgeMap))
	for _, e := range edgeMap {
		edges = append(edges, e)
	}
	slices.SortFunc(edges, func(a, b GraphEdge) int {
		if c := strings.Compare(a.From, b.From); c != 0 {
			return c
		}
		if c := strings.Compare(a.Relation, b.Relation); c != 0 {
			return c
		}
		return strings.Compare(a.To, b.To)
	})
	summary.Nodes = len(nodes)
	summary.Edges = len(edges)
	summary.Exposed = exposedCount
	summary.AttackPaths = attackPaths
	return &SecurityGraph{Nodes: nodes, Edges: edges, Summary: summary}
}

// BlastRadius returns sorted IDs of all nodes reachable from startID along outgoing edges.
func (g *SecurityGraph) BlastRadius(startID string) []string {
	if g == nil || startID == "" {
		return nil
	}
	adj := map[string][]string{}
	for _, e := range g.Edges {
		adj[e.From] = append(adj[e.From], e.To)
	}
	seen := map[string]bool{startID: true}
	queue := []string{startID}
	var out []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, nxt := range adj[cur] {
			if seen[nxt] {
				continue
			}
			seen[nxt] = true
			out = append(out, nxt)
			queue = append(queue, nxt)
		}
	}
	slices.Sort(out)
	return out
}

// Incoming returns sorted IDs of all nodes that can reach targetID along directed edges.
func (g *SecurityGraph) Incoming(targetID string) []string {
	if g == nil || targetID == "" {
		return nil
	}
	rev := map[string][]string{}
	for _, e := range g.Edges {
		rev[e.To] = append(rev[e.To], e.From)
	}
	seen := map[string]bool{targetID: true}
	queue := []string{targetID}
	var out []string
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, prev := range rev[cur] {
			if seen[prev] {
				continue
			}
			seen[prev] = true
			out = append(out, prev)
			queue = append(queue, prev)
		}
	}
	slices.Sort(out)
	return out
}

// CriticalWorkloads returns sorted workload node IDs that combine risk signals such as
// internet exposure, exploited CVEs, dangerous RBAC/cloud reach, or an AI lethal trifecta.
func (g *SecurityGraph) CriticalWorkloads() []string {
	if g == nil {
		return nil
	}
	byID := map[string]GraphNode{}
	for _, n := range g.Nodes {
		byID[n.ID] = n
	}
	flagged := map[string]bool{}
	for _, e := range g.Edges {
		switch e.Relation {
		case EdgeVulnerableTo, EdgeAIExposure:
			if byID[e.From].Kind == NodeWorkload {
				flagged[e.From] = true
			}
		case EdgeExposes:
			if byID[e.To].Kind == NodeWorkload {
				flagged[e.To] = true
			}
		case EdgeGrants:
			for _, src := range g.Incoming(e.From) {
				if byID[src].Kind == NodeWorkload {
					flagged[src] = true
				}
			}
		}
	}
	out := make([]string, 0, len(flagged))
	for id := range flagged {
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}
