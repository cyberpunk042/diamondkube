package play

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

//go:embed standard.yaml
var standard string

// DiamondKube shows commands to run in a terminal. A visitor of the demo has none, so the pretend cluster can carry
// out those that change something in it itself.
var (
	patchLine  = regexp.MustCompile(`^kubectl patch (deployment|statefulset|daemonset|cronjob) -n ([a-z0-9-]+) ([a-z0-9.-]+) --patch-file (\S+)$`)
	policyLine = regexp.MustCompile(`^helm (?:install|upgrade) kyverno-policies \S+ (?:--version \S+ )?-n kyverno( --[^;|&<>$]*)?$`)
	levelSet   = regexp.MustCompile(`podSecurityStandard=(baseline|restricted)`)
	leftOut    = regexp.MustCompile(`excludeNamespaces=\{([a-z0-9,-]*)\}`)
)

// chart holds the settings that Helm would remember between two commands.
type chart struct {
	action, left string
	strict       bool
}

// Run carries out the commands, and returns what a terminal would show. Like there, one that fails doesn't stop
// the next. read opens the files that they name.
func (c *Cluster) Run(lines string, read func(name string) ([]byte, error)) string {
	var said []string
	for _, l := range strings.Split(strings.TrimSpace(lines), "\n") {
		s, err := "", fmt.Errorf("the demo doesn't know this command: %s", l)
		if m := patchLine.FindStringSubmatch(l); m != nil {
			s, err = c.patchFile(m[1], m[2], m[3], m[4], read)
		} else if m := policyLine.FindStringSubmatch(l); m != nil {
			s, err = c.standardPolicies(m[1])
		}
		if err != nil {
			s = "Error: " + err.Error()
		}
		said = append(said, s)
	}
	return strings.Join(said, "\n")
}

// patchFile is "kubectl patch --patch-file".
func (c *Cluster) patchFile(name, ns, app, file string, read func(string) ([]byte, error)) (string, error) {
	b, err := read(file)
	if err != nil {
		return "", err
	}
	if b, err = yaml.YAMLToJSON(b); err != nil {
		return "", err
	}
	api := "/apis/apps/v1"
	if name == "cronjob" {
		api = "/apis/batch/v1"
	}
	how := "application/strategic-merge-patch+json"
	if err := c.ask(http.MethodPatch, fmt.Sprintf("%s/namespaces/%s/%ss/%s", api, ns, name, app), how, b); err != nil {
		return "", err
	}
	group := map[string]string{"cronjob": "batch"}[name]
	if group == "" {
		group = "apps"
	}
	return fmt.Sprintf("%s.%s/%s patched", name, group, app), nil
}

// standardPolicies is "helm install kyverno-policies" with the settings that DiamondKube uses. The policies are
// Kyverno's own, and everything else in the demo treats them like any others.
func (c *Cluster) standardPolicies(settings string) (string, error) {
	c.mu.Lock()
	if !strings.Contains(settings, "--reuse-values") {
		c.chart = chart{action: "Audit"}
	}
	if strings.Contains(settings, "validationFailureAction=Enforce") {
		c.chart.action = "Deny"
	}
	if m := levelSet.FindStringSubmatch(settings); m != nil {
		c.chart.strict = m[1] == "restricted"
	}
	if m := leftOut.FindStringSubmatch(settings); m != nil {
		c.chart.left = "'" + strings.ReplaceAll(m[1], ",", "', '") + "'"
	}
	now := c.chart
	c.mu.Unlock()
	const path = "/apis/policies.kyverno.io/v1/validatingpolicies"
	d := yamlutil.NewYAMLOrJSONDecoder(strings.NewReader(strings.ReplaceAll(standard, "@LEFT-OUT@", now.left)), 4096)
	n := 0
	for {
		o := object{}
		if err := d.Decode(&o); err == io.EOF {
			break
		} else if err != nil {
			return "", err
		}
		name := text(o, "metadata", "name")
		if name == "" {
			continue
		}
		strict := strings.Contains(text(o, "metadata", "annotations", "policies.kyverno.io/category"), "(Restricted)")
		if strict && !now.strict {
			if c.has(path[len("/apis/policies.kyverno.io/v1/"):], name) {
				if err := c.ask(http.MethodDelete, path+"/"+name, "", nil); err != nil {
					return "", err
				}
			}
			continue
		}
		set(o, []any{now.action}, "spec", "validationActions")
		b, err := json.Marshal(o)
		if err != nil {
			return "", err
		}
		if err := c.ask(http.MethodPatch, path+"/"+name, "application/apply-patch+yaml", b); err != nil {
			return "", err
		}
		n++
	}
	return fmt.Sprintf("NAME: kyverno-policies\nNAMESPACE: kyverno\nSTATUS: deployed\n%d policies, which %s", n, map[string]string{"Audit": "only report", "Deny": "block"}[now.action]), nil
}

func (c *Cluster) has(resource, name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.objects["policies.kyverno.io/"+resource]["/"+name] != nil
}

// ask sends one request to the cluster itself, without a network in between.
func (c *Cluster) ask(method, path, how string, body []byte) error {
	r, err := http.NewRequest(method, path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", how)
	w := &kept{header: http.Header{}}
	c.ServeHTTP(w, r)
	if w.code < http.StatusBadRequest {
		return nil
	}
	var s object
	_ = json.Unmarshal(w.body.Bytes(), &s)
	return fmt.Errorf("%s", text(s, "message"))
}

// kept is an http.ResponseWriter that holds the answer, instead of sending it.
type kept struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

// Header is part of http.ResponseWriter.
func (k *kept) Header() http.Header { return k.header }

// WriteHeader is part of http.ResponseWriter.
func (k *kept) WriteHeader(code int) { k.code = code }

// Write is part of http.ResponseWriter.
func (k *kept) Write(b []byte) (int, error) { return k.body.Write(b) }
