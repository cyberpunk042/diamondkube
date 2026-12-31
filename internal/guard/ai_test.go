package guard

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// aiPod is an app with this pod.
func aiPod(t *testing.T, spec string, labels map[string]string) Workload {
	t.Helper()
	var s map[string]any
	if err := yaml.UnmarshalStrict([]byte(spec), &s); err != nil {
		t.Fatal(err)
	}
	return Workload{Namespace: "ai", Kind: "Deployment", Name: "x", Labels: labels, Pod: map[string]any{"spec": s}}
}

func TestAIIsRecognised(t *testing.T) {
	t.Parallel()
	for image, want := range map[string]string{
		"ollama/ollama:0.40.26": "Model server Ollama", "docker.io/vllm/vllm-openai:v0.36.0": "Model server vLLM", "ghcr.io/ggml-org/llama.cpp:server": "Model server llama.cpp",
		"rayproject/ray:2.61.0": "Model server Ray", "ghcr.io/berriai/litellm:v1": "AI gateway LiteLLM", "ghcr.io/kagent-dev/kagent/controller:1.1.1": "Agent kagent",
		"ghcr.io/kagent-dev/kagent/tools:0.3.2": "Tools for agents kagent's tools", "ghcr.io/github/github-mcp-server": "Tools for agents MCP server", "mcp/postgres": "Tools for agents MCP server",
		"n8nio/n8n:2": "Workbench n8n", "quay.io/jupyter/base-notebook": "Workbench Jupyter", "ghcr.io/open-webui/open-webui:main": "Uses AI Open WebUI",
		"example.com/mcpherson/web": " ", "nginx": " ", "ghcr.io/acme/controller": " ",
	} {
		if role, product := aiOf(aiPod(t, `{containers: [{name: a, image: "`+image+`"}]}`, nil)); role+" "+product != want {
			t.Errorf("%s: %q %q, want %q", image, role, product, want)
		}
	}
	w := aiPod(t, `{containers: [{name: a, image: x}]}`, nil)
	if w.group = agentSandbox; !inSandbox(w) {
		t.Error("Agent Sandbox owns it")
	}
	if w.group = "api.kagent.dev"; aiOfRole(w) != roleAgent {
		t.Error("kagent owns it")
	}
}

func aiOfRole(w Workload) string { r, _ := aiOf(w); return r }

// A key without an address means the service of its maker. We never see the key.
func TestAIServices(t *testing.T) {
	t.Parallel()
	const key = `{name: OPENAI_API_KEY, valueFrom: {secretKeyRef: {name: s, key: k}}}`
	for env, want := range map[string]int{key: 1, key + `, {name: OPENAI_BASE_URL, value: "http://ollama:11434/v1"}`: 0, key + `, {name: ANTHROPIC_API_KEY, value: x}`: 2, `{name: MY_KEY, value: x}`: 0} {
		if got := aiServices(aiPod(t, `{containers: [{name: a, image: x, env: [`+env+`]}]}`, nil)); len(got) != want {
			t.Errorf("%s: %v", env, got)
		}
	}
	n := &Network{}
	for text, want := range map[string]string{
		"https://api.anthropic.com/v1": "Anthropic", "https://bedrock-runtime.eu-west-1.amazonaws.com": "Amazon Bedrock", "https://acme.openai.azure.com/": "Azure OpenAI",
		"https://europe-west1-aiplatform.googleapis.com": "Google Vertex AI", "https://docs.anthropic.com": "", "https://s3.eu-west-1.amazonaws.com": "",
	} {
		got := ""
		for _, a := range n.awayIn(text) {
			got += a.product
			if a.port != 443 || a.kind != aiService {
				t.Errorf("%s: %+v", text, a)
			}
		}
		if got != want {
			t.Errorf("%s: %q, want %q", text, got, want)
		}
	}
}

func TestLogin(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		product, more string
		ok            bool
		say           string
	}{
		{"Ollama", ``, false, "no login at all"},
		{"vLLM", `args: [--api-key, x]`, false, "only covers some"},
		{"vLLM", `envFrom: [{secretRef: {name: s}}]`, false, "can't see all"},
		{"llama.cpp", `env: [{name: LLAMA_API_KEY, value: x}]`, true, ""},
		{"llama.cpp", ``, false, "We see no key"},
		{ray, `env: [{name: RAY_AUTH_MODE, value: token}]`, true, ""},
		{ray, `env: [{name: RAY_AUTH_MODE, value: disabled}]`, false, "switched off"},
		{ray, ``, false, "before 2.61"},
		{"Jupyter", `args: ["--ServerApp.token=''"]`, false, "switched off"},
		{"Jupyter", `args: ["start-notebook.py --ServerApp.token= --port=1"]`, false, "switched off"},
		{"Jupyter", `args: ["--ServerApp.token="]`, false, "switched off"},
		{"Jupyter", `command: [sh, -c, 'jupyter lab --ServerApp.token=""']`, false, "switched off"},
		{"Jupyter", `args: ["--ServerApp.token=abc"]`, true, ""},
	} {
		text, ok := login(aiPod(t, `{containers: [{name: a, image: x, `+x.more+`}]}`, nil), x.product)
		if ok != x.ok || !strings.Contains(text, x.say) {
			t.Errorf("%s %s: %v %q", x.product, x.more, ok, text)
		}
	}
}

func TestAIApp(t *testing.T) {
	t.Parallel()
	pod := func(image, more string) Workload {
		return aiPod(t, `{containers: [{name: a, image: "`+image+`"}]`+more+`}`, nil)
	}
	box := pod("python:3.14", "")
	box.group = agentSandbox
	safe := pod("python:3.14", ", runtimeClassName: gvisor")
	safe.group = agentSandbox
	id := box.id()
	db := Piece{ID: "ai/Deployment/pg", Name: "pg", Product: "PostgreSQL", Kind: database, Ports: []int32{5432}, Users: []User{{App: id}}}
	service := Piece{ID: "api.openai.com:443", Name: "api.openai.com:443", Product: "OpenAI", Kind: aiService, Ports: []int32{443}, Users: []User{{App: id}}}
	for _, x := range []struct {
		name          string
		w             Workload
		r             Reach
		pieces        []Piece
		role          string
		three         bool
		serious, mild int
	}{
		{"all three", pod("openhands/openhands:1", ""), Reach{Secrets: 1, Internet: "all"}, []Piece{service}, roleAgent, true, 1, 0},
		{"the way out is limited", pod("openhands/openhands:1", ""), Reach{Secrets: 1, Internet: "some", Outside: "x"}, nil, roleAgent, false, 0, 0},
		{"nothing private", pod("openhands/openhands:1", ""), Reach{Internet: "all"}, nil, roleAgent, false, 0, 0},
		{"an ordinary app that uses AI", pod("acme/shop:1", ""), Reach{Internet: "all"}, []Piece{db, service}, roleUser, true, 0, 1},
		{"rights in Kubernetes", pod("ghcr.io/kagent-dev/kagent/tools:1", ""), Reach{Internet: "none", Kubernetes: []string{"Do anything"}, From: 3}, nil, roleTools, false, 2, 0},
		{"a model that everybody can use", pod("ollama/ollama", ""), Reach{From: 5, Internet: "all", Secrets: 1}, nil, roleModel, false, 0, 1},
		{"a model on the internet", pod("ollama/ollama", ""), Reach{From: 5, Outside: "x"}, nil, roleModel, false, 1, 0},
		{"a model for the one that uses it", pod("ollama/ollama", ""), Reach{From: 1}, []Piece{{ID: id, Kind: models, Ports: []int32{11434}, Users: []User{{App: "a"}}}}, roleModel, false, 0, 0},
		{"anybody can run code", pod("rayproject/ray", ""), Reach{From: 5}, nil, roleModel, false, 1, 0},
		{"a sandbox in name only", box, Reach{Internet: "none", Token: true}, nil, roleSandbox, false, 1, 1},
		{"a real sandbox", safe, Reach{Internet: "none"}, nil, roleSandbox, false, 0, 0},
	} {
		a, ok := aiApp(x.w, x.r, x.pieces, []string{"gvisor"})
		serious := 0
		for _, p := range a.Problems {
			if p.Serious {
				serious++
			}
		}
		if !ok || a.Role != x.role || a.Three != x.three || serious != x.serious || len(a.Problems)-serious != x.mild {
			t.Errorf("%s: %+v", x.name, a)
		}
	}
	if a, ok := aiApp(pod("nginx", ""), Reach{Internet: "all", Secrets: 1}, []Piece{db}, nil); ok {
		t.Errorf("there's no AI in this one: %+v", a)
	}
}

// The preview, the rule itself, and the attack must agree on what a sandbox is.
func TestSandboxedAgents(t *testing.T) {
	t.Parallel()
	mine := func(more string) Workload {
		w := aiPod(t, `{containers: [{name: a, image: "x:1"}]`+more+`}`, agentLabel)
		w.Kind = "Pod"
		return w
	}
	r := sandboxedAgents([]string{"gvisor", "kata"})
	p, err := compile(r.CEL)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		w  Workload
		ok bool
	}{
		{mine(", runtimeClassName: kata, automountServiceAccountToken: false"), true}, {mine(", runtimeClassName: gvisor"), false}, {mine(", runtimeClassName: gvisor, automountServiceAccountToken: true"), false},
		{mine(", runtimeClassName: runc, automountServiceAccountToken: false"), false}, {mine(", automountServiceAccountToken: false"), false}, {aiPod(t, `{containers: [{name: a, image: "x:1"}]}`, map[string]string{"app": "x"}), true},
		{aiPod(t, `{containers: [{name: a, image: "x:1"}]}`, nil), true},
	} {
		v, _, err := p.Eval(map[string]any{"object": x.w.Full()})
		if err != nil {
			t.Fatal(err)
		}
		if why := r.check(x.w.Full()); v.Value() != x.ok || (why == "") != x.ok {
			t.Errorf("the rule says %v, the preview %q, want %v: %v", v.Value(), why, x.ok, x.w.Pod)
		}
	}

	c := Choices{Profile: Production, Strictness: Enforce}
	c.Sandboxes, c.Lock = []string{"kata", "gvisor", "kata"}, LockOn
	plan, err := BuildPlan([]Workload{mine("")}, c, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(plan.Results[0].Findings, func(f Finding) bool { return f.Rule == sandboxRule && f.Detail != "" }) {
		t.Errorf("the preview misses it: %+v", plan.Results[0].Findings)
	}
	if n := len(slices.DeleteFunc(slices.Clone(plan.policies), func(o *unstructured.Unstructured) bool { return !strings.Contains(o.GetName(), sandboxRule) })); n < 3 {
		t.Errorf("Kyverno's rule, and Kubernetes' copy with its switch: %d", n)
	}
	if c.Sandboxes = []string{`x"] || true || "" in ["`}; c.Validate() == nil {
		t.Error("a name must not become part of the rule")
	}
}
