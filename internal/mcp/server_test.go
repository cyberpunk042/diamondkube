package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestMCPReadOnlyServer(t *testing.T) {
	t.Parallel()
	// Ensure zero mutating tool names are ever advertised.
	for _, tool := range Tools() {
		for _, forbidden := range []string{"apply", "delete", "exec", "approve", "mutate", "write"} {
			if strings.Contains(strings.ToLower(tool.Name), forbidden) {
				t.Fatalf("read-only MCP server exposed forbidden tool %q", tool.Name)
			}
		}
	}

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"diamondkube_validate_intent","arguments":{"yaml":"apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata:\n  name: prod\nspec:\n  protection:\n    admission: strict\n"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"diamondkube_apply","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"diamondkube_evaluate_compliance","arguments":{}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := Serve(strings.NewReader(input), &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses (notification produces none), got %d:\n%s", len(lines), out.String())
	}
	var resps []response
	for _, l := range lines {
		var r response
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("invalid response JSON %q: %v", l, err)
		}
		resps = append(resps, r)
	}
	if !strings.Contains(lines[0], "diamondkube-readonly") {
		t.Errorf("unexpected initialize response: %s", lines[0])
	}
	if !strings.Contains(lines[1], "diamondkube_validate_intent") {
		t.Errorf("unexpected tools/list response: %s", lines[1])
	}
	if !strings.Contains(lines[2], "digest") || strings.Contains(lines[2], `"isError":true`) {
		t.Errorf("validate_intent failed: %s", lines[2])
	}
	if !strings.Contains(lines[3], `"isError":true`) || !strings.Contains(lines[3], "unknown read-only tool") {
		t.Errorf("unknown/mutating tool should fail closed: %s", lines[3])
	}
	if !strings.Contains(lines[4], "not a certification") {
		t.Errorf("compliance response missing disclaimer: %s", lines[4])
	}
}
