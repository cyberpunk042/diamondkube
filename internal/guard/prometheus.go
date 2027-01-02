package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Prometheus as run by its operator, which most clusters use. A Prometheus only accepts rules and
// targets with certain labels, and silently ignores the rest.

var prometheusGVR = schema.GroupVersionResource{Group: "monitoring.coreos.com", Version: "v1", Resource: "prometheuses"}

const (
	stoppedAlert  = "DiamondKubeWatcherStopped"
	dashboardName = "diamondkube-dashboard"
)

// PromState is what the screen shows about Prometheus.
type PromState struct {
	Found  bool   `json:"found"`         // there's a Prometheus that can take our rules
	Name   string `json:"name"`          // namespace/name
	Why    string `json:"why,omitempty"` // why it can't take them
	Loaded bool   `json:"loaded"`        // it really has our rules now
	Routed bool   `json:"routed"`        // and Alertmanager sends the watcher's alert to someone
	Route  string `json:"route,omitempty"`
}

// monitoring is the cluster's Prometheus, and the objects that make it read the watcher's numbers.
type monitoring struct {
	PromState
	parts []*unstructured.Unstructured
}

// picker is what an object needs so that Prometheus takes it.
type picker struct {
	labels    map[string]string
	namespace string
}

// pick finds labels and a namespace that a selector accepts.
func pick(sel, space *metav1.LabelSelector, own string, spaces map[string]map[string]string) (picker, bool) {
	if sel == nil { // that means none at all
		return picker{}, false
	}
	p := picker{labels: map[string]string{}}
	for k, v := range sel.MatchLabels {
		p.labels[k] = v
	}
	for _, e := range sel.MatchExpressions {
		switch {
		case e.Operator == metav1.LabelSelectorOpIn && len(e.Values) > 0:
			p.labels[e.Key] = e.Values[0]
		case e.Operator == metav1.LabelSelectorOpExists && p.labels[e.Key] == "":
			p.labels[e.Key] = managedBy
		}
	}
	l := labels.Set{managedByLabel: managedBy}
	for k, v := range p.labels {
		l[k] = v
	}
	if s, err := metav1.LabelSelectorAsSelector(sel); err != nil || !s.Matches(l) || l[managedByLabel] != managedBy {
		return p, false
	}
	for _, ns := range []string{WatcherSpace, own} {
		if space == nil && ns != own {
			continue
		}
		if space != nil {
			if s, err := metav1.LabelSelectorAsSelector(space); err != nil || !s.Matches(labels.Set(spaces[ns])) {
				continue
			}
		}
		p.namespace = ns
		return p, true
	}
	return p, false
}

// monitoring works out what to add for Prometheus and Grafana. sends says whether the watcher sends
// messages itself. Then Prometheus only guards the watcher, so nobody hears the same thing twice.
func (c *Cluster) monitoring(ctx context.Context, sends bool, brand ...string) (*monitoring, error) {
	m := &monitoring{}
	var all []unstructured.Unstructured
	if _, err := c.each(ctx, prometheusGVR, func(o unstructured.Unstructured) { all = append(all, o) }); err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return m, nil
	}
	nss, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	spaces := map[string]map[string]string{WatcherSpace: {"kubernetes.io/metadata.name": WatcherSpace, managedByLabel: managedBy}}
	for _, n := range nss.Items {
		if n.Name != WatcherSpace {
			spaces[n.Name] = n.Labels
		}
	}
	for _, o := range all {
		var spec struct {
			RuleSelector                    *metav1.LabelSelector `json:"ruleSelector"`
			RuleNamespaceSelector           *metav1.LabelSelector `json:"ruleNamespaceSelector"`
			ServiceMonitorSelector          *metav1.LabelSelector `json:"serviceMonitorSelector"`
			ServiceMonitorNamespaceSelector *metav1.LabelSelector `json:"serviceMonitorNamespaceSelector"`
		}
		s, _, _ := unstructured.NestedMap(o.Object, "spec")
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(s, &spec); err != nil {
			return nil, fmt.Errorf("read Prometheus %s: %w", o.GetName(), err)
		}
		rules, ok1 := pick(spec.RuleSelector, spec.RuleNamespaceSelector, o.GetNamespace(), spaces)
		target, ok2 := pick(spec.ServiceMonitorSelector, spec.ServiceMonitorNamespaceSelector, o.GetNamespace(), spaces)
		if !ok1 || !ok2 {
			m.Name, m.Why = o.GetNamespace()+"/"+o.GetName(), "its settings don't accept rules or targets from others"
			continue
		}
		m.PromState = PromState{Found: true, Name: o.GetNamespace() + "/" + o.GetName()}
		dash, err := dashboard()
		if err != nil {
			return nil, err
		}
		m.parts = []*unstructured.Unstructured{serviceMonitor(target), alertRules(rules, sends), dash}
		if len(brand) > 0 && brand[0] != "" && brand[0] != brandDefault {
			for _, part := range m.parts {
				renameBrand(part, brandDefault, brand[0])
			}
		}
		return m, nil
	}
	return m, nil
}

// monitoringPart makes one of the Prometheus operator's objects, where that Prometheus looks for them.
func monitoringPart(kind string, p picker, spec map[string]any, brand ...string) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "monitoring.coreos.com/v1", "kind": kind, "spec": spec}}
	o.SetName(brandedName(WatcherNotes, brand...))
	o.SetNamespace(p.namespace)
	o.SetLabels(p.labels)
	mark(o)
	return o
}

// brandedName returns name with a custom brand prefix when brand differs from default.
func brandedName(name string, brand ...string) string {
	if b := first(brand); b != "" && b != brandDefault {
		return b + "-" + strings.TrimPrefix(name, brandDefault+"-")
	}
	return name
}

// serviceMonitor tells Prometheus to read the watcher's numbers.
func serviceMonitor(p picker, brand ...string) *unstructured.Unstructured {
	ns := WatcherSpace
	if b := first(brand); b != "" && b != brandDefault {
		ns = b
	}
	return monitoringPart("ServiceMonitor", p, map[string]any{
		"selector":          map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": brandedName(WatcherNotes, brand...)}},
		"namespaceSelector": map[string]any{"matchNames": []any{ns}},
		"endpoints":         []any{map[string]any{"port": "metrics", "interval": "30s"}},
	}, brand...)
}

// alertRules writes the alerts for Prometheus. The most important one says that the watcher itself is silent.
func alertRules(p picker, sends bool, brand ...string) *unstructured.Unstructured {
	ns := WatcherSpace
	if b := first(brand); b != "" && b != brandDefault {
		ns = b
	}
	wn := brandedName(WatcherNotes, brand...)
	rule := func(name, expr, wait, severity, summary, detail string) any {
		r := map[string]any{"alert": name, "expr": expr, "labels": map[string]any{"severity": severity},
			"annotations": map[string]any{"summary": summary, "description": detail}}
		if wait != "" {
			r["for"] = wait
		}
		return r
	}
	const last = "diamondkube_last_check_timestamp_seconds"
	rules := []any{rule(stoppedAlert, "absent("+last+") or time() - max("+last+") > 900", "5m", "critical", "DiamondKube's watcher has stopped",
		"Nobody would hear about missing protection. Look at the pods in the namespace "+ns+".")}
	if sends {
		rules = append(rules, rule("DiamondKubeCannotSend", "max(diamondkube_messages_waiting) > 0", "15m", "warning", "DiamondKube can't send its messages",
			"Look at the log of deployment/"+wn+" in the namespace "+ns+"."))
	} else {
		rules = append(rules,
			rule("DiamondKubeNotProtected", `max(diamondkube_problems{level="broken"}) > 0`, "", "critical", "{{ $value }} of your protections stopped working",
				"To see which: diamondkube check. To put your saved rules back: diamondkube check -restore"),
			rule("DiamondKubeAttackBlocked", `time() - max by (app, attack) (diamondkube_attack_last_timestamp_seconds{stopped="true"}) < 900`, "", "critical", "Blocked in {{ $labels.app }}: {{ $labels.attack }}",
				"It was stopped. If it wasn't you, treat the app as broken into."),
			rule("DiamondKubeExploited", "max by (vulnerability) (diamondkube_exploited_apps) > 0", "", "critical", "{{ $labels.vulnerability }} is known to be exploited, and {{ $value }} of your apps have it",
				"Update their images. To see which, and to what: open diamondkube, then the facet Vulnerabilities."),
			rule("DiamondKubeCannotStart", `time() - max by (what) (diamondkube_refused_pod_last_timestamp_seconds{kind="app"}) < 900`, "", "warning", "{{ $labels.what }} can't start new pods",
				"Its old pods keep running, if there are any. To see why: open diamondkube, then Ask, Why was it refused?"),
			rule("DiamondKubeDangerousPod", `time() - max by (what) (diamondkube_refused_pod_last_timestamp_seconds{kind="dangerous"}) < 900`, "", "critical", "Someone tried to start {{ $labels.what }}, which could take over its node",
				"It didn't start. If it wasn't you or a colleague, find out whose account it was."),
			rule("DiamondKubeConnectionRefused", "time() - max by (app) (diamondkube_refused_connection_last_timestamp_seconds) < 900", "", "warning", "{{ $labels.app }} was refused a connection",
				"If it needs it, allow it in step 4 of the wizard. If not, look at the app: someone inside it may be looking for a way on."),
			rule("DiamondKubeLooksAround", fmt.Sprintf("max by (app) (diamondkube_refused_places) >= %d", manyDoors), "", "critical", "{{ $labels.app }} looks around",
				"Many different places refused it. An ordinary app knows where it wants to go. Treat it as broken into."),
			rule("DiamondKubeSlipped", `(max by (facet) (diamondkube_facet_level offset 1d) > max by (facet) (diamondkube_facet_level)) unless on() (max(diamondkube_problems{level="broken"}) > 0)`, "10m", "warning", "{{ $labels.facet }} is less protected than a day ago",
				"To see what changed: open diamondkube, and look under Over time."),
			rule("DiamondKubeCannotCheck", `max(diamondkube_problems{level="unsure"}) > 0`, "30m", "warning", "DiamondKube can't check everything", "To see what: diamondkube check"))
	}
	return monitoringPart("PrometheusRule", p, map[string]any{"groups": []any{map[string]any{"name": "diamondkube", "rules": rules}}}, brand...)
}

// dashboard is a config map that Grafana's helper loads by its label.
func dashboard(brand ...string) (*unstructured.Unstructured, error) {
	ns := WatcherSpace
	if b := first(brand); b != "" && b != brandDefault {
		ns = b
	}
	id := 0
	panel := func(kind, title, expr, legend, unit string, x, y, w, h int, steps ...any) any {
		id++
		p := map[string]any{"id": id, "type": kind, "title": title, "gridPos": map[string]any{"x": x, "y": y, "w": w, "h": h},
			"datasource": map[string]any{"type": "prometheus", "uid": "${source}"},
			"targets":    []any{map[string]any{"refId": "A", "expr": expr, "legendFormat": legend}}}
		d := map[string]any{"unit": unit, "color": map[string]any{"mode": "palette-classic"}}
		if len(steps) > 0 {
			d["color"] = map[string]any{"mode": "thresholds"}
			d["thresholds"] = map[string]any{"mode": "absolute", "steps": steps}
		}
		p["fieldConfig"] = map[string]any{"defaults": d, "overrides": []any{}}
		return p
	}
	step := func(color string, from any) any { return map[string]any{"color": color, "value": from} }
	// levels shows a bar for each facet, in the colour and with the name of its level.
	levels := func(title string, x, y, w, h int) any {
		p := panel("state-timeline", title, "max by (facet) (diamondkube_facet_level)", "{{facet}}", "none", x, y, w, h,
			step("red", nil), step("orange", 1), step("blue", 2), step("green", 3)).(map[string]any)
		names := map[string]any{}
		for i, n := range levelNames {
			names[fmt.Sprint(i)] = map[string]any{"text": strings.ToUpper(n[:1]) + n[1:], "index": i}
		}
		p["fieldConfig"].(map[string]any)["defaults"].(map[string]any)["mappings"] = []any{map[string]any{"type": "value", "options": names}}
		p["options"] = map[string]any{"mergeValues": true, "showValue": "auto", "legend": map[string]any{"showLegend": false}}
		return p
	}
	b, err := json.MarshalIndent(map[string]any{
		"title": "DiamondKube", "uid": "diamondkube", "schemaVersion": 39, "tags": []any{"security"}, "refresh": "1m", "time": map[string]any{"from": "now-7d", "to": "now"},
		"templating": map[string]any{"list": []any{map[string]any{"name": "source", "label": "Prometheus", "type": "datasource", "query": "prometheus"}}},
		"panels": []any{
			panel("stat", "Protections not working", `max(diamondkube_problems{level="broken"})`, "", "none", 0, 0, 6, 5, step("green", nil), step("red", 1)),
			panel("stat", "Not covered yet", `max(diamondkube_problems{level="warning"})`, "", "none", 6, 0, 6, 5, step("green", nil), step("orange", 1)),
			panel("stat", "Rules compared", "max(diamondkube_rules)", "", "none", 12, 0, 6, 5),
			panel("stat", "Since the last check", "time() - max(diamondkube_last_check_timestamp_seconds)", "", "s", 18, 0, 6, 5, step("green", nil), step("red", 900)),
			levels("How well each side is protected", 0, 29, 24, 9),
			panel("timeseries", "Open problems", "max by (level) (diamondkube_problems)", "{{level}}", "none", 0, 5, 24, 8),
			panel("timeseries", "Attacks seen inside running apps in the last 15 minutes", "count by (app, attack, stopped) (time() - diamondkube_attack_last_timestamp_seconds < 900)", "{{app}}: {{attack}} (stopped: {{stopped}})", "none", 0, 13, 24, 8),
			panel("timeseries", "Apps with a vulnerability that's being exploited", "max by (vulnerability) (diamondkube_exploited_apps)", "{{vulnerability}}", "none", 0, 21, 24, 8),
		},
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": brandedName(dashboardName, brand...), "namespace": ns, "labels": map[string]any{"grafana_dashboard": "1"}},
		"data":     map[string]any{"diamondkube.json": string(b) + "\n"}}}
	mark(o)
	return o, nil
}

// ask reads from a program in the cluster, through the API server.
func (c *Cluster) ask(ctx context.Context, p *corev1.Pod, port, path string, into any) error {
	b, err := c.kube.CoreV1().RESTClient().Get().Namespace(p.Namespace).Resource("pods").Name(p.Name + ":" + port).SubResource("proxy").Suffix(path).DoRaw(ctx)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, into)
}

// prometheus reads whether Prometheus really uses our rules, and where its alerts would go. What
// can't be read counts as a no.
func (c *Cluster) prometheus(ctx context.Context) (PromState, error) {
	m, err := c.monitoring(ctx, false)
	if err != nil || !m.Found {
		return m.state(), err
	}
	s := m.PromState
	ns, _, _ := strings.Cut(s.Name, "/")
	pods, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name in (prometheus, alertmanager)"})
	if err != nil {
		return s, err
	}
	for i := range pods.Items {
		p := &pods.Items[i]
		switch p.Labels["app.kubernetes.io/name"] {
		case "prometheus":
			var a struct {
				Data struct {
					Groups []struct {
						Rules []struct{ Name string }
					}
				}
			}
			if ready(p) && c.ask(ctx, p, "9090", "api/v1/rules", &a) == nil {
				for _, g := range a.Data.Groups {
					for _, r := range g.Rules {
						s.Loaded = s.Loaded || r.Name == stoppedAlert
					}
				}
			}
		case "alertmanager":
			var a struct{ Config struct{ Original string } }
			if !s.Routed && ready(p) && c.ask(ctx, p, "9093", "api/v2/status", &a) == nil {
				s.Route = heardBy(a.Config.Original, map[string]string{"alertname": stoppedAlert, "severity": "critical", "prometheus": s.Name})
				s.Routed = s.Route != ""
			}
		}
	}
	return s, nil
}

func (m *monitoring) state() PromState {
	if m == nil {
		return PromState{}
	}
	return m.PromState
}
