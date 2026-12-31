package guard

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Apps with AI in them. An ordinary app only does what its makers wrote. An agent also does what a text tells it
// to, and that text can come from a stranger: a web page, a ticket, a mail. No rule can tell a good text from a bad
// one, so we look at what the app could do if it obeyed. Three things are dangerous together: it can get at
// something private, a stranger's text can reach it, and it can send something out. Take away one, and a trick
// leads nowhere.

// What an app with AI in it does.
const (
	roleModel   = "Model server"
	roleGateway = "AI gateway"
	roleAgent   = "Agent"
	roleTools   = "Tools for agents" // an MCP server
	roleSandbox = "Sandbox for agents"
	roleBench   = "Workbench" // people write and run code in it
	roleUser    = "Uses AI"
)

// aiProduct is a program that we recognise by the last part of its image's name.
type aiProduct struct {
	name, role string
	images     []string
}

var aiProducts = []aiProduct{
	{"LiteLLM", roleGateway, []string{"litellm", "litellm-database", "litellm-non_root"}},
	{"agentgateway", roleGateway, []string{"agentgateway"}},
	{"kagent", roleAgent, []string{"kagent/controller", "kagent/app", "kagent/golang-adk"}},
	{"kagent's tools", roleTools, []string{"kagent/tools"}},
	{"OpenHands", roleAgent, []string{"openhands"}},
	{"OpenClaw", roleAgent, []string{"openclaw"}},
	{"Langflow", roleBench, []string{"langflow"}},
	{"Flowise", roleBench, []string{"flowise"}},
	{"n8n", roleBench, []string{"n8n"}},
	{"Dify", roleBench, []string{"dify-api", "dify-sandbox"}},
	{"Jupyter", roleBench, []string{"base-notebook", "minimal-notebook", "scipy-notebook", "pytorch-notebook", "tensorflow-notebook", "datascience-notebook", "jupyterlab", "k8s-singleuser-sample"}},
	{"Open WebUI", roleUser, []string{"open-webui"}},
	{"LibreChat", roleUser, []string{"librechat", "librechat-dev"}},
	{"AnythingLLM", roleUser, []string{"anythingllm"}},
}

// isMCP recognises an MCP server by its image's name, such as github-mcp-server or mcp/postgres.
var isMCP = regexp.MustCompile(`(^|[/_.-])mcp([/_.-]|$)`)

const (
	agentSandbox = "agents.x-k8s.io"
	kagentGroup  = "kagent.dev"
	kserveLabel  = "serving.kserve.io/inferenceservice"
	toolhive     = "toolhive"
)

var sandboxGVR = schema.GroupVersionResource{Group: agentSandbox, Version: "v1beta1", Resource: "sandboxes"}

// aiKeys are settings that hold a key for an AI service, and where that service is. We only see the name of the
// setting, never the key.
var aiKeys = map[string]string{
	"OPENAI_API_KEY": "api.openai.com:443", "ANTHROPIC_API_KEY": "api.anthropic.com:443", "GEMINI_API_KEY": "generativelanguage.googleapis.com:443",
	"MISTRAL_API_KEY": "api.mistral.ai:443", "GROQ_API_KEY": "api.groq.com:443", "DEEPSEEK_API_KEY": "api.deepseek.com:443", "XAI_API_KEY": "api.x.ai:443",
	"COHERE_API_KEY": "api.cohere.com:443", "TOGETHER_API_KEY": "api.together.xyz:443",
}

// settingsNamed lists the names of the settings that an app's containers get one by one, with the values that are
// written there in plain. complete is false if it also gets settings that we can't see here.
func settingsNamed(w Workload) (names map[string]string, complete bool) {
	names, complete = map[string]string{}, true
	l, _, _ := unstructured.NestedSlice(w.Pod, "spec", "containers")
	for _, c := range l {
		m := c.(map[string]any)
		if from, _ := m["envFrom"].([]any); len(from) > 0 {
			complete = false
		}
		env, _ := m["env"].([]any)
		for _, e := range env {
			if e, ok := e.(map[string]any); ok {
				names[str(e, "name")] = str(e, "value")
			}
		}
	}
	return names, complete
}

// aiServices finds the AI services that an app has a key for, unless its settings name another address for them.
func aiServices(w Workload) map[string]string {
	out := map[string]string{}
	names, _ := settingsNamed(w)
	for k, at := range aiKeys {
		if _, has := names[k]; !has {
			continue
		}
		maker := strings.TrimSuffix(k, "_API_KEY")
		if !slices.ContainsFunc(slices.Collect(maps.Keys(names)), func(n string) bool {
			return strings.HasPrefix(n, maker) && (strings.Contains(n, "BASE") || strings.HasSuffix(n, "_URL") || strings.HasSuffix(n, "_HOST"))
		}) {
			out[k] = at
		}
	}
	return out
}

// aiOf says what an app with AI in it is, or returns an empty role.
func aiOf(w Workload) (role, product string) {
	if s := storeOf(w); s != nil && s.kind == models {
		return roleModel, s.name
	}
	in := func(group string) bool { return w.group == group || strings.HasSuffix(w.group, "."+group) }
	switch {
	case inSandbox(w):
		return roleSandbox, "Agent Sandbox"
	case w.Labels[kserveLabel] != "":
		return roleModel, "KServe"
	case w.Labels[toolhive] == "true":
		return roleTools, "ToolHive"
	case in(kagentGroup):
		return roleAgent, "kagent"
	}
	for _, i := range images(w) {
		image := repository(i)
		last := image[strings.LastIndex(image, "/")+1:]
		for _, p := range aiProducts {
			if slices.Contains(p.images, last) || fromImage(image, p.images) {
				return p.role, p.name
			}
		}
		if isMCP.MatchString(image) {
			return roleTools, "MCP server"
		}
	}
	return "", ""
}

// inSandbox tells whether Agent Sandbox made these pods, for code that an agent wrote.
func inSandbox(w Workload) bool {
	return w.group == agentSandbox || slices.ContainsFunc(slices.Collect(maps.Keys(w.Labels)), func(k string) bool { return strings.HasPrefix(k, agentSandbox+"/") })
}

// login says what a model server or workbench asks of whoever connects. ok is false if we can't be sure that it's enough.
func login(w Workload, product string) (text string, ok bool) {
	names, complete := settingsNamed(w)
	flags := written(w.Pod)
	has := func(flag string, envs ...string) bool {
		return flag != "" && strings.Contains(flags, flag) || slices.ContainsFunc(envs, func(e string) bool { _, set := names[e]; return set })
	}
	unsure := " We can't see all its settings, so check that."
	if complete {
		unsure = ""
	}
	switch product {
	case "Ollama":
		return "It has no login at all. Whoever can connect to it can use it, and can also add and delete models.", false
	case "vLLM":
		if has("--api-key", "VLLM_API_KEY") {
			return "It asks for a key, but its makers say that this only covers some of its addresses.", false
		}
	case "llama.cpp":
		if has("--api-key", "LLAMA_API_KEY") {
			return "", true
		}
	case "SGLang":
		if has("--api-key") {
			return "", true
		}
	case "LocalAI":
		if has("--api-keys", "LOCALAI_API_KEY", "API_KEY") {
			return "", true
		}
	case "Text Generation Inference", "Text Embeddings Inference":
		if has("--api-key", "API_KEY") {
			return "", true
		}
	case ray:
		switch names["RAY_AUTH_MODE"] {
		case "token":
			return "", true
		case "disabled":
			return "Its login is switched off, and whoever can connect to it can run any code on it.", false
		}
		return "Versions before 2.61 let anyone who can connect run any code on it. Newer ones ask for a token. Set RAY_AUTH_MODE to token to be sure.", false
	case "Jupyter":
		if noToken.MatchString(flags) {
			return "Its login is switched off, and whoever can connect to it can run any code on it.", false
		}
		return "", true
	default:
		return "", true
	}
	return "We see no key for it, so whoever can connect to it can use it." + unsure, false
}

// noToken finds a Jupyter that starts without its login: --ServerApp.token=” or the same without quotes.
var noToken = regexp.MustCompile(`\.token=('')?(\\"\\")?(["\s])`)

// AIProblem is something about an app with AI in it that should change.
type AIProblem struct {
	Serious bool   `json:"serious"`
	Text    string `json:"text"`
	Fix     string `json:"fix"`
}

// AIApp is an app with AI in it, and what it could do if a stranger's text told it to.
type AIApp struct {
	Namespace string   `json:"namespace"`
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Role      string   `json:"role"`
	Product   string   `json:"product,omitempty"`
	Uses      []string `json:"uses"` // the models and AI services that it uses
	// The three that are dangerous together. They stay empty for a server that only does what it's asked.
	Private  []string    `json:"private"`
	Strange  []string    `json:"strange"`
	Out      []string    `json:"out"`
	Three    bool        `json:"three"` // all three come together
	Judged   bool        `json:"judged"`
	Problems []AIProblem `json:"problems"`
	Unsure   []string    `json:"unsure"`
}

// AI is what we know about the apps with AI in them.
type AI struct {
	Apps []AIApp `json:"apps"`
	// Sandboxes are the ways to run containers that keep code away from the node's kernel.
	Sandboxes []string `json:"sandboxes"`
	// Operator means that Agent Sandbox is installed, and Kept that our rule holds its pods to a real sandbox.
	Operator bool `json:"operator"`
	Kept     bool `json:"kept"`
}

// AIApps looks at every app with AI in it. It only reads.
func (c *Cluster) AIApps(ctx context.Context) (*AI, error) {
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	ws = scannable(ws)
	n, err := c.network(ctx, ws, false, nil)
	if err != nil {
		return nil, err
	}
	reach, err := c.Reaches(ctx)
	if err != nil {
		return nil, err
	}
	out := &AI{Apps: []AIApp{}, Operator: c.serves(sandboxGVR)}
	if out.Sandboxes, err = c.sandboxes(ctx); err != nil {
		return nil, err
	}
	if _, err := c.each(ctx, policyGVR, func(o unstructured.Unstructured) {
		out.Kept = out.Kept || ours(&o) && o.GetName() == policyPrefix+sandboxRule && blocks(&o)
	}); err != nil {
		return nil, err
	}
	by := map[string]Reach{}
	for _, r := range reach {
		by[r.Namespace+"/"+r.Kind+"/"+r.Name] = r
	}
	for _, w := range ws {
		if a, ok := aiApp(w, by[w.id()], n.pieces, out.Sandboxes); ok {
			out.Apps = append(out.Apps, a)
		}
	}
	return out, nil
}

// aiApp judges one app, or returns false if there's no AI in it that we can see.
func aiApp(w Workload, r Reach, pieces []Piece, sandboxes []string) (a AIApp, ok bool) {
	a = AIApp{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, Uses: []string{}, Private: []string{}, Strange: []string{}, Out: []string{}, Problems: []AIProblem{}, Unsure: slices.Clone(r.Unsure)}
	a.Role, a.Product = aiOf(w)
	users := 0
	for _, p := range pieces {
		switch {
		case p.ID == w.id():
			users = len(p.Users)
		case !p.usedBy(w.id()):
		case p.Kind == models || p.Kind == aiService:
			a.Uses = append(a.Uses, p.Product+" ("+p.Name+")")
		case len(p.Ports) > 0:
			a.Private = append(a.Private, fmt.Sprintf("The %s %s (%s)", strings.ToLower(p.Kind), p.Name, p.Product))
		}
	}
	if a.Role == "" {
		if len(a.Uses) == 0 {
			return a, false
		}
		a.Role = roleUser
	}
	problem := func(serious bool, fix, text string, args ...any) {
		a.Problems = append(a.Problems, AIProblem{serious, fmt.Sprintf(text, args...), fix})
	}
	const (
		closeIt   = "Let only the apps that use it connect to it. In step 3 of the wizard, choose “Deny by default” or stricter for connections."
		keepInner = "Make the service that opens it a ClusterIP. People outside should only reach the app that uses it."
	)
	if a.Role == roleModel || a.Product == "Jupyter" {
		if text, ok := login(w, a.Product); !ok {
			if r.Outside != "" {
				problem(true, keepInner, "People outside the cluster can reach it. %s", text)
			} else if r.From > users {
				problem(a.Product == ray || a.Product == "Jupyter", closeIt, "%s can connect to it, and we see %s that use it. %s", plural(r.From, "app", "apps"), cmp.Or(strings.TrimPrefix(fmt.Sprint(users), "0"), "none"), text)
			}
		}
	}
	if a.Role == roleTools && r.From > 0 && len(r.Kubernetes) > 0 {
		problem(true, closeIt, "%s can connect to it. Unless it checks who asks, each of them can use the rights it has in Kubernetes.", plural(r.From, "app", "apps"))
	}
	if a.Role == roleModel || a.Role == roleGateway {
		return a, true
	}

	a.Judged = true
	if r.Secrets > 0 {
		a.Private = append(a.Private, plural(r.Secrets, "secret", "secrets")+" that it gets")
	}
	for _, k := range r.Kubernetes {
		a.Private = append(a.Private, "In Kubernetes: "+strings.ToLower(k[:1])+k[1:])
	}
	if r.Cloud {
		a.Private = append(a.Private, "On a cloud, the cloud's credentials")
	}
	if r.Outside != "" {
		a.Strange = append(a.Strange, "People outside the cluster can talk to it")
	}
	switch r.Internet {
	case "all":
		a.Strange = append(a.Strange, "It can open any website, and a page can hold instructions")
		a.Out = append(a.Out, "It can send anything, to anywhere")
	case "some":
		a.Out = append(a.Out, "It can send to the addresses that a rule allows")
	}
	a.Three = len(a.Private) > 0 && len(a.Strange) > 0 && r.Internet == "all"
	if a.Three {
		problem(a.Role != roleUser, "Close at least one of them. The way out is usually the easiest: deny by default, and allow only the AI service that it uses.", "All three come together here, so a stranger's text could make it send something private away.")
	}
	if len(r.Kubernetes) > 0 && a.Role != roleUser {
		problem(true, "Give its account only what it needs for its work. Reading is usually enough.", "What its account may do in Kubernetes, a stranger's text could make it do.")
	}
	if a.Role == roleSandbox {
		if class := str(w.Pod["spec"].(map[string]any), "runtimeClassName"); !slices.Contains(sandboxes, class) {
			fix := "Set runtimeClassName in its podTemplate. Here you have: " + strings.Join(sandboxes, ", ") + "."
			if len(sandboxes) == 0 {
				fix = "Install gVisor or Kata Containers on your nodes first. Then set runtimeClassName in its podTemplate."
			}
			problem(true, fix, "It's called a sandbox, but code in it talks straight to the node's kernel, like in any other container.")
		}
		if r.Token {
			problem(false, "Set automountServiceAccountToken to false in its podTemplate.", "It gets Kubernetes credentials, and code that an agent wrote rarely needs those.")
		}
	}
	return a, true
}

// strongHandlers are what runs a container away from the node's kernel. The name of a RuntimeClass can be anything,
// so we go by the handler that it names.
var strongHandlers = regexp.MustCompile(`runsc|gvisor|kata|firecracker|microvm|hyperv|cloud-hypervisor`)

var runtimeClassGVR = schema.GroupVersionResource{Group: "node.k8s.io", Version: "v1", Resource: "runtimeclasses"}

// sandboxes lists the RuntimeClasses that run containers in a real sandbox.
func (c *Cluster) sandboxes(ctx context.Context) ([]string, error) {
	out := []string{}
	_, err := c.each(ctx, runtimeClassGVR, func(o unstructured.Unstructured) {
		if strongHandlers.MatchString(str(o.Object, "handler")) {
			out = append(out, o.GetName())
		}
	})
	slices.Sort(out)
	return out, err
}

const sandboxRule = "agents-in-sandbox"

// agentLabel marks the pod of the test attack like one that Agent Sandbox makes.
var agentLabel = map[string]string{agentSandbox + "/sandbox-name-hash": "diamondkube"}

// sandboxedAgents is the rule that code from agents only runs in a real sandbox. It's about the pods that Agent
// Sandbox makes. Nothing tells us about code that an agent runs somewhere else.
func sandboxedAgents(classes []string) Rule {
	var names []string
	for _, n := range classes {
		names = append(names, fmt.Sprintf("%q", n))
	}
	return Rule{
		ID: sandboxRule, Title: "Code from agents only runs in a sandbox",
		Why:    "Nobody read this code before it runs. In an ordinary container, a hole in the node's kernel is enough to break out.",
		Fix:    "In the podTemplate of the Sandbox, set runtimeClassName to one of these: " + strings.Join(classes, ", ") + ". Also set automountServiceAccountToken: false.",
		Attack: "Run code from an agent without a sandbox",
		// Written as object.metadata, because Kyverno puts the path of a Deployment's pod in its place. It doesn't know object.?metadata.
		CEL: `!object.metadata.?labels.orValue({}).exists(k, k.startsWith("` + agentSandbox + `/")) || ` +
			`(object.spec.?runtimeClassName.orValue("") in [` + strings.Join(names, ", ") + `] && !object.spec.?automountServiceAccountToken.orValue(true))`,
		check: func(pod map[string]any) string {
			l, _, _ := unstructured.NestedStringMap(pod, "metadata", "labels")
			if !inSandbox(Workload{Labels: l}) {
				return ""
			}
			spec, _ := pod["spec"].(map[string]any)
			if class := str(spec, "runtimeClassName"); class == "" {
				return "It has no runtimeClassName, so it runs like any other container."
			} else if !slices.Contains(classes, class) {
				return "Its runtimeClassName is " + class + ", which isn't one of your sandboxes."
			}
			if off, set := spec["automountServiceAccountToken"].(bool); !set || off {
				return "It gets Kubernetes credentials."
			}
			return ""
		},
		violate: func(map[string]any, map[string]any) {}, // the label is enough
		labels:  agentLabel,
	}
}
