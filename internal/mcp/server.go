// Package mcp exposes strictly read-only, offline DiamondKube governance and verification
// tools over stdio JSON-RPC 2.0 (Model Context Protocol). It exposes zero cluster mutation,
// apply, approve, delete, or execution tools.
package mcp

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/cyberpunk042/diamondkube/internal/assist"
	"github.com/cyberpunk042/diamondkube/internal/guard"
)

const (
	protocolVersion = "2024-11-05"
	maxMessageBytes = 1024 * 1024
)

// request models one JSON-RPC 2.0 request frame.
type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// response models one JSON-RPC 2.0 response frame.
type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// rpcError describes a JSON-RPC error code and message.
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Tool describes one read-only MCP tool advertised by Serve.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Tools returns the fixed list of read-only MCP tools. No mutation tool is ever registered.
func Tools() []Tool {
	return []Tool{
		{
			Name:        "diamondkube_validate_intent",
			Description: "Strictly validate, normalize, and digest a SecurityIntent YAML/JSON document offline.",
			InputSchema: map[string]any{"type": "object", "required": []string{"yaml"}, "properties": map[string]any{"yaml": map[string]any{"type": "string"}}},
		},
		{
			Name:        "diamondkube_evaluate_proposal",
			Description: "Extract and deterministically gate an untrusted AIProposal block (always requires human approval).",
			InputSchema: map[string]any{"type": "object", "required": []string{"text"}, "properties": map[string]any{"text": map[string]any{"type": "string"}, "baseline": map[string]any{"type": "string"}}},
		},
		{
			Name:        "diamondkube_verify_evidence",
			Description: "Validate an append-only diamondkube-evidence bundle chain directory offline.",
			InputSchema: map[string]any{"type": "object", "required": []string{"dir"}, "properties": map[string]any{"dir": map[string]any{"type": "string"}}},
		},
		{
			Name:        "diamondkube_verify_provenance",
			Description: "Validate an append-only diamondkube-provenance chain directory offline.",
			InputSchema: map[string]any{"type": "object", "required": []string{"dir"}, "properties": map[string]any{"dir": map[string]any{"type": "string"}}},
		},
		{
			Name:        "diamondkube_evaluate_compliance",
			Description: "Evaluate the built-in baseline CompliancePack against a supplied EffectivePosture JSON object (not a certification).",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"posture": map[string]any{"type": "object"}}},
		},
		{
			Name:        "diamondkube_evaluate_rollout",
			Description: "Evaluate progressive multi-cluster rollout stage gates from a RolloutInput YAML/JSON document.",
			InputSchema: map[string]any{"type": "object", "required": []string{"yaml"}, "properties": map[string]any{"yaml": map[string]any{"type": "string"}}},
		},
		{
			Name:        "diamondkube_build_audit_report",
			Description: "Assemble a chronological read-only AuditReport from optional local evidence, provenance, revision, and rollout stores (not a certification).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"cluster":       map[string]any{"type": "string"},
					"evidenceDir":   map[string]any{"type": "string"},
					"provenanceDir": map[string]any{"type": "string"},
					"rolloutState":  map[string]any{"type": "string"},
					"revisionsFile": map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "diamondkube_verify_audit_log",
			Description: "Verify a local hash-chained JSONL audit log file offline.",
			InputSchema: map[string]any{"type": "object", "required": []string{"path"}, "properties": map[string]any{"path": map[string]any{"type": "string"}}},
		},
		{
			Name:        "diamondkube_investigate_graph",
			Description: "Build a deterministic SecurityGraph, InvestigationBrief, and optional PlanSimulation from supplied read-only JSON snapshots offline.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"input":      map[string]any{"type": "object"},
					"plan":       map[string]any{"type": "object"},
					"exceptions": map[string]any{"type": "array"},
				},
			},
		},
	}
}

// callTool executes one read-only tool call and returns its JSON result or error.
func callTool(name string, rawArgs json.RawMessage) (any, error) {
	switch name {
	case "diamondkube_validate_intent":
		var in struct {
			YAML string `json:"yaml"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, err
		}
		intent, err := guard.ParseSecurityIntent([]byte(in.YAML))
		if err != nil {
			return nil, err
		}
		d, err := intent.Digest()
		if err != nil {
			return nil, err
		}
		return map[string]any{"digest": d, "intent": intent}, nil
	case "diamondkube_evaluate_proposal":
		var in struct {
			Text     string `json:"text"`
			Baseline string `json:"baseline"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, err
		}
		var base *guard.SecurityIntent
		if strings.TrimSpace(in.Baseline) != "" {
			var err error
			if base, err = guard.ParseSecurityIntent([]byte(in.Baseline)); err != nil {
				return nil, err
			}
		}
		return assist.EvaluateAssistantProposal(in.Text, base, guard.IntentCapabilities{Network: "kubernetes"}, nil)
	case "diamondkube_verify_evidence":
		var in struct {
			Dir string `json:"dir"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, err
		}
		chain, err := guard.LoadEvidenceChain(in.Dir)
		if err != nil {
			return nil, err
		}
		head := ""
		if len(chain) > 0 {
			head = chain[len(chain)-1].Digest
		}
		return map[string]any{"valid": true, "count": len(chain), "head": head}, nil
	case "diamondkube_verify_provenance":
		var in struct {
			Dir string `json:"dir"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, err
		}
		chain, err := guard.LoadProvenanceChain(in.Dir)
		if err != nil {
			return nil, err
		}
		head := ""
		if len(chain) > 0 {
			head = chain[len(chain)-1].Digest
		}
		return map[string]any{"valid": true, "count": len(chain), "head": head}, nil
	case "diamondkube_evaluate_compliance":
		var in struct {
			Posture *guard.EffectivePosture `json:"posture"`
		}
		if len(rawArgs) > 0 {
			if err := json.Unmarshal(rawArgs, &in); err != nil {
				return nil, err
			}
		}
		return guard.EvaluateCompliancePack(guard.BaselineCompliancePack(), in.Posture)
	case "diamondkube_evaluate_rollout":
		var in struct {
			YAML string `json:"yaml"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, err
		}
		parsed, err := guard.ParseRolloutInput([]byte(in.YAML))
		if err != nil {
			return nil, err
		}
		return guard.EvaluateRollout(parsed.IntentDigest, parsed.Targets)
	case "diamondkube_build_audit_report":
		var in struct {
			Cluster       string `json:"cluster"`
			EvidenceDir   string `json:"evidenceDir"`
			ProvenanceDir string `json:"provenanceDir"`
			RolloutState  string `json:"rolloutState"`
			RevisionsFile string `json:"revisionsFile"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, err
		}
		ai := guard.AuditReportInput{Cluster: in.Cluster}
		if in.RevisionsFile != "" {
			revs, err := guard.ListRevisions(guard.RevisionsNextTo(in.RevisionsFile))
			if err != nil {
				return nil, err
			}
			ai.Revisions = revs
		}
		if in.EvidenceDir != "" {
			ev, err := guard.LoadEvidenceChain(in.EvidenceDir)
			if err != nil {
				ai.EvidenceErr = err.Error()
			} else {
				ai.Evidence = ev
			}
		}
		if in.ProvenanceDir != "" {
			pr, err := guard.LoadProvenanceChain(in.ProvenanceDir)
			if err != nil {
				ai.ProvenanceErr = err.Error()
			} else {
				ai.Provenance = pr
			}
		}
		if in.RolloutState != "" {
			rs, err := guard.LoadRolloutState(in.RolloutState)
			if err != nil {
				return nil, err
			}
			ai.Rollout = rs
			ai.IntentDigest = rs.IntentDigest
		}
		return guard.BuildAuditReport(ai)
	case "diamondkube_verify_audit_log":
		var in struct {
			Path string `json:"path"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, err
		}
		events, err := guard.VerifyAuditLog(in.Path)
		if err != nil {
			return nil, err
		}
		if events == nil {
			events = []guard.AuditEvent{}
		}
		return map[string]any{"valid": true, "count": len(events), "events": events}, nil
	case "diamondkube_investigate_graph":
		var in struct {
			Input      guard.GraphInput            `json:"input"`
			Plan       *guard.RemediationPlan      `json:"plan"`
			Exceptions []guard.ExceptionEvaluation `json:"exceptions"`
		}
		if err := json.Unmarshal(rawArgs, &in); err != nil {
			return nil, err
		}
		g := guard.BuildSecurityGraph(in.Input)
		brief := guard.BuildInvestigationBrief(g, in.Input.Report, in.Input.Posture, in.Exceptions)
		res := map[string]any{"graph": g, "brief": brief}
		if in.Plan != nil {
			res["simulation"] = guard.SimulatePlanImpact(in.Plan, g)
		}
		return res, nil
	default:
		return nil, fmt.Errorf("unknown read-only tool %q", name)
	}
}

// handle processes a single JSON-RPC 2.0 request and returns nil for notifications.
func handle(req request) *response {
	if req.JSONRPC != "2.0" {
		return &response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "invalid jsonrpc version"}}
	}
	switch req.Method {
	case "notifications/initialized":
		return nil
	case "initialize":
		return &response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "diamondkube-readonly", "version": guard.Version()},
			},
		}
	case "tools/list":
		return &response{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": Tools()}}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return &response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid tool call params"}}
		}
		val, err := callTool(p.Name, p.Arguments)
		if err != nil {
			return &response{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result:  map[string]any{"isError": true, "content": []map[string]any{{"type": "text", "text": err.Error()}}},
			}
		}
		b, err := json.Marshal(val)
		if err != nil {
			return &response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32603, Message: err.Error()}}
		}
		return &response{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"content": []map[string]any{{"type": "text", "text": string(b)}}},
		}
	default:
		if len(req.ID) == 0 {
			return nil
		}
		return &response{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found"}}
	}
}

// Serve runs the bounded stdio JSON-RPC loop until r reaches EOF.
func Serve(r io.Reader, w io.Writer) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxMessageBytes)
	enc := json.NewEncoder(w)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			if e := enc.Encode(response{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}}); e != nil {
				return e
			}
			continue
		}
		if resp := handle(req); resp != nil {
			if err := enc.Encode(resp); err != nil {
				return err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return errors.Join(errors.New("mcp input stream failed"), err)
	}
	return nil
}
