package guard

import (
	"fmt"
	"sync"
	"time"

	"github.com/google/cel-go/cel"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Rule is one check on a pod. The same CEL expression is used for the preview
// and in the Kyverno policy, so the two can't drift apart.
type Rule struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Why    string `json:"why"`
	Fix    string `json:"fix"`
	Attack string `json:"attack"`
	CEL    string `json:"-"`
	// profiles that include this rule
	profiles []string
	// violate turns a compliant pod spec into one that breaks only this rule
	violate func(spec, container map[string]any)
	// check replaces the CEL preview, for rules that need more than the pod. It returns the
	// problem, or "".
	check func(pod map[string]any) string
	// from says when the rule starts for this pod, if that's later than now
	from func(pod map[string]any) time.Time
	// adjust changes the Kyverno policy, for rules that need more than CEL
	adjust func(policy *unstructured.Unstructured, action string)
	// debug also covers containers added to a running pod
	debug bool
	// skip has namespaces where the rule doesn't hold, besides those of the system
	skip []string
	// own leaves out what a mesh adds to a pod, because the preview can't judge it
	own bool
	// labels are what makes the rule look at a pod, if it doesn't look at every one
	labels map[string]string
}

// containers are the ones that a pod starts with.
const containers = `(object.spec.containers + object.spec.?initContainers.orValue([]))`

// everyContainer also counts those that someone added later.
const everyContainer = `(object.spec.containers + object.spec.?initContainers.orValue([]) + object.spec.?ephemeralContainers.orValue([]))`

func securityContext(c map[string]any) map[string]any { return c["securityContext"].(map[string]any) }

// Rules lists every check, most serious first.
var Rules = []Rule{
	{
		ID: "no-privileged", Title: "No privileged containers",
		Why:      "A privileged container can take over the whole node.",
		Fix:      "Remove securityContext.privileged, or add only the capability the app needs.",
		Attack:   "Start a privileged container",
		CEL:      containers + `.all(c, !c.?securityContext.?privileged.orValue(false))`,
		profiles: []string{Dev, Staging, Production},
		debug:    true,
		violate: func(_, c map[string]any) {
			// Kubernetes itself refuses privileged with allowPrivilegeEscalation=false.
			securityContext(c)["privileged"] = true
			securityContext(c)["allowPrivilegeEscalation"] = true
		},
	},
	{
		ID: "no-host-access", Title: "No access to the node's network or processes",
		Why:      "Sharing these lets a pod watch or reach things outside itself.",
		Fix:      "Remove hostNetwork, hostPID and hostIPC.",
		Attack:   "Join the node's network",
		CEL:      `!object.spec.?hostNetwork.orValue(false) && !object.spec.?hostPID.orValue(false) && !object.spec.?hostIPC.orValue(false)`,
		profiles: []string{Dev, Staging, Production},
		violate:  func(s, _ map[string]any) { s["hostNetwork"] = true },
	},
	{
		ID: "no-host-files", Title: "No access to the node's files",
		Why:      "A mounted node folder can expose secrets or allow an escape.",
		Fix:      "Replace the hostPath volume with a PersistentVolumeClaim or emptyDir.",
		Attack:   "Mount the node's whole disk",
		CEL:      `object.spec.?volumes.orValue([]).all(v, !has(v.hostPath))`,
		profiles: []string{Dev, Staging, Production},
		violate: func(s, _ map[string]any) {
			s["volumes"] = []any{map[string]any{"name": "node", "hostPath": map[string]any{"path": "/"}}}
		},
	},
	{
		ID: "no-root", Title: "Apps don't run as root",
		Why:      "Root inside a container makes an escape far more damaging.",
		Fix:      "Set runAsNonRoot: true. The image also needs a non-root user, or set runAsUser. If the app can't do without root, set hostUsers: false for the pod.",
		Attack:   "Run as root",
		CEL:      `!object.spec.?hostUsers.orValue(true) || ` + containers + `.all(c, c.?securityContext.?runAsNonRoot.orValue(object.spec.?securityContext.?runAsNonRoot.orValue(false)))`,
		profiles: []string{Staging, Production},
		debug:    true,
		violate:  func(_, c map[string]any) { delete(securityContext(c), "runAsNonRoot") },
	},
	{
		ID: "no-privilege-gain", Title: "Apps can't gain extra privileges",
		Why:      "Stops a process from becoming more powerful than it started.",
		Fix:      "Set allowPrivilegeEscalation: false on every container.",
		Attack:   "Allow a process to gain privileges",
		CEL:      containers + `.all(c, !c.?securityContext.?allowPrivilegeEscalation.orValue(true))`,
		profiles: []string{Staging, Production},
		debug:    true,
		violate:  func(_, c map[string]any) { delete(securityContext(c), "allowPrivilegeEscalation") },
	},
	{
		ID: "fixed-image-version", Title: "Images use a fixed version",
		Why:      "With no version, or with \"latest\", the code can change without you noticing.",
		Fix:      "Use a version tag, or better, an image digest.",
		Attack:   "Run an image tagged \"latest\"",
		CEL:      containers + `.all(c, c.image.contains('@sha256:') || (c.image.matches(':[^/:]+$') && !c.image.endsWith(':latest')))`,
		profiles: []string{Staging, Production},
		debug:    true,
		violate:  func(_, c map[string]any) { c["image"] = "registry.k8s.io/pause:latest" },
	},
	{
		ID: "read-only-files", Title: "Apps can't change their own files",
		Why:      "An attacker can't drop tools into a read-only container.",
		Fix:      "Set readOnlyRootFilesystem: true. First find where the app writes, and mount an emptyDir volume there.",
		Attack:   "Start with a writable filesystem",
		CEL:      containers + `.all(c, c.?securityContext.?readOnlyRootFilesystem.orValue(false))`,
		profiles: []string{Production},
		debug:    true,
		violate:  func(_, c map[string]any) { delete(securityContext(c), "readOnlyRootFilesystem") },
	},
}

// RulesFor returns the rules used by a profile.
func RulesFor(profile string) []Rule {
	var out []Rule
	for _, r := range Rules {
		for _, p := range r.profiles {
			if p == profile {
				out = append(out, r)
			}
		}
	}
	return out
}

var rulesEnv = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(cel.OptionalTypes(), cel.Variable("object", cel.DynType))
})

// compile makes a rule's expression ready to run.
func compile(expression string) (cel.Program, error) {
	env, err := rulesEnv()
	if err != nil {
		return nil, err
	}
	ast, iss := env.Compile(expression)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	return env.Program(ast)
}

var programs = sync.OnceValues(func() (out map[string]cel.Program, err error) {
	out = map[string]cel.Program{}
	for _, r := range Rules {
		if out[r.ID], err = compile(r.CEL); err != nil {
			return nil, fmt.Errorf("rule %s: %w", r.ID, err)
		}
	}
	return out, nil
})

// Passes reports whether a pod (an object with a "spec") meets the rule.
func (r Rule) Passes(pod map[string]any) (bool, error) {
	ps, err := programs()
	if err != nil {
		return false, err
	}
	v, _, err := ps[r.ID].Eval(map[string]any{"object": pod})
	if err != nil {
		return false, fmt.Errorf("rule %s: %w", r.ID, err)
	}
	ok, isBool := v.Value().(bool)
	if !isBool {
		return false, fmt.Errorf("rule %s did not return true or false", r.ID)
	}
	return ok, nil
}
