package guard

import (
	"cmp"
	"slices"
	"strings"
)

// Node kinds in DiamondKube's unified security relationship graph.
const (
	NodeWorkload = "workload"
	NodePolicy   = "policy"
	NodeControl  = "control"
	NodePrize    = "prize"
	NodeExposure = "exposure"
)

// Edge relations connecting workloads, exposures, policies, controls, and attack targets.
const (
	EdgeExposes     = "exposes"
	EdgeReaches     = "reaches"
	EdgeTargets     = "targets"
	EdgeProtects    = "protects"
	EdgeGovernedBy  = "governed-by"
	EdgeEnforcedVia = "enforced-via"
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
	Nodes       int `json:"nodes"`
	Edges       int `json:"edges"`
	Workloads   int `json:"workloads"`
	Policies    int `json:"policies"`
	Exposed     int `json:"exposed"`
	AttackPaths int `json:"attackPaths"`
}

// SecurityGraph unifies exposure, attack paths, policies, and effective control assurance
// into one deterministic, queryable graph for prioritization and blast-radius analysis.
type SecurityGraph struct {
	Nodes   []GraphNode  `json:"nodes"`
	Edges   []GraphEdge  `json:"edges"`
	Summary GraphSummary `json:"summary"`
}

// GraphInput supplies existing read-only observations to assemble a SecurityGraph.
type GraphInput struct {
	Paths   *Paths
	Report  *ThreeWayReport
	Posture *EffectivePosture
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
		}
	}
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
