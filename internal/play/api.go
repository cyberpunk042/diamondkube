package play

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	openapi_v2 "github.com/google/gnostic-models/openapiv2"
	"google.golang.org/protobuf/proto"

	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utiljson "k8s.io/apimachinery/pkg/util/json"
	"k8s.io/apimachinery/pkg/util/rand"
	"k8s.io/apimachinery/pkg/util/strategicpatch"
	"k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/yaml"
)

// version is the Kubernetes that this one pretends to be.
const version = "v1.37.2"

// asked is one request, taken apart.
type asked struct {
	kind
	ns, name, sub string
	dry           bool
	who           string // the account that asks. Empty means whoever tries the demo
}

// ServeHTTP answers like the Kubernetes API server.
func (c *Cluster) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	c.mu.Lock()
	c.settle(c.now())
	a, found := c.route(parts, r)
	a.who = r.Header.Get("Impersonate-User")
	no := c.mayNot(a, found, r)
	if found && a.sub == "exec" && no == nil {
		c.mu.Unlock()
		c.exec(w, r, a)
		return
	}
	if found && no == nil && r.Method == http.MethodGet && r.URL.Query().Get("watch") != "" {
		c.mu.Unlock()
		c.watch(w, r, a)
		return
	}
	var out any
	var err error
	code := http.StatusOK
	switch {
	case no != nil:
		err = no
	case found:
		out, code, err = c.answer(a, r)
	default:
		out, err = c.discover(parts)
	}
	b, isText := out.([]byte)
	if !isText {
		b, _ = json.Marshal(out)
	}
	c.mu.Unlock()
	if err != nil {
		var s apierrors.APIStatus
		if e, ok := err.(apierrors.APIStatus); ok {
			s = e
		} else {
			s = apierrors.NewInternalError(err)
		}
		x := s.Status()
		x.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}
		code = int(x.Code)
		b, _ = json.Marshal(x)
		isText = false
	}
	w.Header().Set("Content-Type", map[bool]string{false: "application/json", true: "text/plain"}[isText])
	w.WriteHeader(code)
	_, _ = w.Write(b)
}

// route finds what a path is about: /api/v1/namespaces/x/pods/y/log, or /apis/apps/v1/deployments.
func (c *Cluster) route(p []string, r *http.Request) (a asked, ok bool) {
	var gv schema.GroupVersion
	switch {
	case len(p) > 2 && p[0] == "api":
		gv, p = schema.GroupVersion{Version: p[1]}, p[2:]
	case len(p) > 3 && p[0] == "apis":
		gv, p = schema.GroupVersion{Group: p[1], Version: p[2]}, p[3:]
	default:
		return a, false
	}
	if len(p) > 2 && p[0] == "namespaces" && p[2] != "status" && p[2] != "finalize" {
		a.ns, p = p[1], p[2:]
	}
	l := c.kinds()
	i := slices.IndexFunc(l, func(k kind) bool { return k.GroupVersion() == gv && k.Resource == p[0] })
	if i < 0 {
		return a, false
	}
	a.kind = l[i]
	if len(p) > 1 {
		a.name = p[1]
	}
	if len(p) > 2 {
		a.sub = p[2]
	}
	a.dry = r.URL.Query().Get("dryRun") == metav1.DryRunAll
	return a, true
}

// discover says which kinds of objects there are.
func (c *Cluster) discover(p []string) (any, error) {
	path := "/" + strings.Join(p, "/")
	switch path {
	case "/version":
		return object{"major": "1", "minor": "37", "gitVersion": version, "platform": "linux/amd64"}, nil
	case "/healthz", "/readyz", "/livez":
		return []byte("ok"), nil
	case "/api":
		return metav1.APIVersions{TypeMeta: metav1.TypeMeta{Kind: "APIVersions"}, Versions: []string{"v1"}}, nil
	}
	if path == "/openapi/v2" { // kubectl only asks this for several objects in one file
		op := object{"x-kubernetes-group-version-kind": object{"group": "", "version": "v1", "kind": "Namespace"},
			"parameters": []any{object{"name": "fieldValidation", "in": "query", "type": "string"}}, "responses": object{"200": object{"description": "OK"}}}
		b, _ := json.Marshal(object{"swagger": "2.0", "info": object{"title": "Kubernetes", "version": version}, "paths": object{"/api/v1/namespaces/{name}": object{"patch": op}}})
		doc, err := openapi_v2.ParseDocument(b)
		if err != nil {
			return nil, err
		}
		return proto.Marshal(doc)
	}
	if rest, ok := strings.CutPrefix(path, "/openapi/v3"); ok {
		return c.fields(strings.TrimPrefix(rest, "/")), nil
	}
	groups := map[string][]metav1.GroupVersionForDiscovery{}
	res := metav1.APIResourceList{TypeMeta: metav1.TypeMeta{Kind: "APIResourceList", APIVersion: "v1"}}
	for _, k := range c.kinds() {
		gv := metav1.GroupVersionForDiscovery{GroupVersion: k.apiVersion(), Version: k.Version}
		if k.Group != "" && !slices.Contains(groups[k.Group], gv) {
			groups[k.Group] = append(groups[k.Group], gv)
		}
		if path == "/apis/"+k.apiVersion() || k.Group == "" && path == "/api/v1" {
			res.GroupVersion = k.apiVersion()
			res.APIResources = append(res.APIResources, metav1.APIResource{Name: k.Resource, SingularName: strings.ToLower(k.Kind), Namespaced: !k.flat, Kind: k.Kind, ShortNames: shortNames[k.Kind],
				Verbs: metav1.Verbs{"create", "delete", "get", "list", "patch", "update", "watch"}})
		}
	}
	if len(res.APIResources) > 0 {
		return res, nil
	}
	if path == "/apis" {
		out := metav1.APIGroupList{TypeMeta: metav1.TypeMeta{Kind: "APIGroupList", APIVersion: "v1"}}
		for _, g := range sorted(groups) {
			out.Groups = append(out.Groups, metav1.APIGroup{Name: g, Versions: groups[g], PreferredVersion: groups[g][0]})
		}
		return out, nil
	}
	// An API that another program adds, such as metrics, answers through that program.
	return nil, apierrors.NewGenericServerResponse(http.StatusNotFound, "get", schema.GroupResource{}, "", "the server could not find the requested resource", 0, true)
}

// shortNames lists the short names that people type.
var shortNames = map[string][]string{"Namespace": {"ns"}, "Pod": {"po"}, "Service": {"svc"}, "ConfigMap": {"cm"}, "ServiceAccount": {"sa"}, "Deployment": {"deploy"},
	"StatefulSet": {"sts"}, "DaemonSet": {"ds"}, "ReplicaSet": {"rs"}, "NetworkPolicy": {"netpol"}, "CustomResourceDefinition": {"crd"}, "Node": {"no"}, "Event": {"ev"}}

// fields tells kubectl that it may leave checking the fields of an object to the cluster. It asks before each apply.
func (c *Cluster) fields(group string) any {
	paths := object{}
	for _, k := range c.kinds() {
		where := "apis/" + k.apiVersion()
		if k.Group == "" {
			where = "api/v1"
		}
		if group == "" {
			paths[where] = object{"serverRelativeURL": "/openapi/v3/" + where}
		} else if where == group {
			paths["/"+where+"/"+k.Resource+"/{name}"] = object{"patch": object{
				"x-kubernetes-group-version-kind": object{"group": k.Group, "version": k.Version, "kind": k.Kind},
				"parameters":                      []any{object{"name": "fieldValidation", "in": "query"}}, "responses": object{}}}
		}
	}
	return object{"openapi": "3.0.0", "info": object{"title": "Kubernetes", "version": version}, "paths": paths}
}

// answer does what a request asks for, apart from watching, logs and programs in a pod.
func (c *Cluster) answer(a asked, r *http.Request) (any, int, error) {
	gr := a.GroupResource()
	key := a.ns + "/" + a.name
	if a.flat {
		key = "/" + a.name
	}
	cur, exists := c.objects[a.id()][key]
	if a.name != "" && !exists && r.Method != http.MethodPatch {
		return nil, 0, apierrors.NewNotFound(gr, a.name)
	}
	if a.sub != "" && a.sub != "log" && a.sub != "status" {
		return nil, 0, apierrors.NewNotFound(gr, a.name+"/"+a.sub)
	}
	switch r.Method {
	case http.MethodGet:
		if a.sub == "log" {
			return c.logs(cur, r), http.StatusOK, nil
		}
		if a.name != "" {
			return cur, http.StatusOK, nil
		}
		return c.list(a, r)
	case http.MethodDelete:
		if a.name == "" {
			return nil, 0, apierrors.NewMethodNotSupported(gr, "deletecollection")
		}
		if a.Kind == "Lease" {
			b, err := io.ReadAll(r.Body)
			if err != nil {
				return nil, 0, err
			}
			if len(b) != 0 {
				opts, err := read(b)
				if err != nil {
					return nil, 0, apierrors.NewBadRequest(err.Error())
				}
				for _, field := range []string{"uid", "resourceVersion"} {
					if want := text(opts, "preconditions", field); want != "" && want != text(cur, "metadata", field) {
						return nil, 0, apierrors.NewConflict(gr, a.name, fmt.Errorf("lease %s precondition failed", field))
					}
				}
			}
		}
		if !a.dry {
			if a.Kind == "Namespace" { // it takes a moment, because everything in it goes first
				set(cur, stamp(c.now()), "metadata", "deletionTimestamp")
				set(cur, "Terminating", "status", "phase")
			} else {
				c.drop(a.kind, key)
			}
			c.settle(c.now())
		}
		return metav1.Status{TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Status"}, Status: metav1.StatusSuccess}, http.StatusOK, nil
	}
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, 0, err
	}
	var o object
	switch r.Method {
	case http.MethodPost:
		if o, err = read(b); err != nil {
			return nil, 0, apierrors.NewBadRequest(err.Error())
		}
		if a.Kind == "SelfSubjectAccessReview" { // may I?
			x := at(o, "spec", "resourceAttributes")
			set(o, c.may(r.Header.Get("Impersonate-User"), text(x, "verb"), text(x, "group"), text(x, "resource"), text(x, "namespace"), text(x, "name")), "status", "allowed")
			return o, http.StatusCreated, nil
		}
		m := meta(o)
		if text(m, "name") == "" {
			m["name"] = text(m, "generateName") + rand.String(5)
		}
		if !a.flat {
			m["namespace"] = a.ns
		}
		if _, there := c.objects[a.id()][place(o)]; there {
			return nil, 0, apierrors.NewAlreadyExists(gr, text(m, "name"))
		}
		return c.create(a, o)
	case http.MethodPut:
		if o, err = read(b); err != nil {
			return nil, 0, apierrors.NewBadRequest(err.Error())
		}
		if v := text(o, "metadata", "resourceVersion"); v != "" && v != text(cur, "metadata", "resourceVersion") {
			return nil, 0, apierrors.NewConflict(gr, a.name, fmt.Errorf("the object has been modified; please apply your changes to the latest version and try again"))
		}
	case http.MethodPatch:
		if o, err = patched(a, cur, b, r); err != nil {
			return nil, 0, err
		}
		if cur == nil {
			if o == nil {
				return nil, 0, apierrors.NewNotFound(gr, a.name)
			}
			set(o, a.name, "metadata", "name")
			if !a.flat {
				set(o, a.ns, "metadata", "namespace")
			}
			return c.create(a, o)
		}
	default:
		return nil, 0, apierrors.NewMethodNotSupported(gr, r.Method)
	}
	m := meta(o)
	for _, f := range []string{"uid", "creationTimestamp", "name", "namespace"} { // these never change
		if v := at(cur, "metadata", f); v != nil {
			m[f] = v
		}
	}
	fill(o, a.kind)
	if err := c.admit(a, o, cur); err != nil {
		return nil, 0, err
	}
	if !a.dry {
		c.keep(a.kind, o)
		c.changed(a.kind, o)
	}
	return o, http.StatusOK, nil
}

// create adds an object, if its namespace exists and admission lets it in. A dry run goes just as far, and keeps nothing.
func (c *Cluster) create(a asked, o object) (any, int, error) {
	if !a.flat && c.objects["/namespaces"]["/"+a.ns] == nil {
		return nil, 0, apierrors.NewNotFound(schema.GroupResource{Resource: "namespaces"}, a.ns)
	}
	if text(c.objects["/namespaces"]["/"+a.ns], "status", "phase") == "Terminating" {
		return nil, 0, apierrors.NewForbidden(a.GroupResource(), text(o, "metadata", "name"), fmt.Errorf("unable to create new content in namespace %s because it is being terminated", a.ns))
	}
	o["apiVersion"], o["kind"] = a.apiVersion(), a.Kind
	fill(o, a.kind)
	if err := c.mutate(a, o); err != nil {
		return nil, 0, err
	}
	if err := c.admit(a, o, nil); err != nil {
		return nil, 0, err
	}
	if !a.dry {
		if a.Kind == "Pod" {
			c.newPod(o)
		} else {
			c.keep(a.kind, o)
		}
		c.changed(a.kind, o)
	}
	return o, http.StatusCreated, nil
}

// read takes what clients send: JSON, YAML, or the compact form that Go programs prefer.
func read(b []byte) (object, error) {
	if bytes.HasPrefix(b, []byte("k8s\x00")) {
		o, _, err := scheme.Codecs.UniversalDeserializer().Decode(b, nil, nil)
		if err != nil {
			return nil, err
		}
		if b, err = json.Marshal(o); err != nil {
			return nil, err
		}
	}
	b, err := yaml.YAMLToJSON(b) // JSON is YAML too
	if err != nil {
		return nil, err
	}
	o := object{}
	return o, utiljson.Unmarshal(b, &o)
}

// patched changes an object the way the request asks.
func patched(a asked, cur object, b []byte, r *http.Request) (object, error) {
	how, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if how != "application/apply-patch+yaml" && r.URL.Query().Has("force") {
		return nil, apierrors.NewBadRequest("PatchOptions.meta.k8s.io \"\" is invalid: force: Forbidden: may not be specified for non-apply patch")
	}
	if how == "application/apply-patch+yaml" {
		want, err := read(b)
		if err != nil || cur == nil {
			return want, err
		}
		b, _ = json.Marshal(want)
		how = "application/merge-patch+json" // close enough: nobody else writes the same fields here
	}
	if cur == nil {
		return nil, nil
	}
	old, err := json.Marshal(cur)
	if err != nil {
		return nil, err
	}
	switch how {
	case "application/merge-patch+json":
		b, err = jsonpatch.MergePatch(old, b)
	case "application/strategic-merge-patch+json":
		typed, x := scheme.Scheme.New(a.GroupVersion().WithKind(a.Kind))
		if x != nil {
			return nil, apierrors.NewGenericServerResponse(http.StatusUnsupportedMediaType, "patch", a.GroupResource(), a.name, "this kind takes no strategic patch", 0, true)
		}
		b, err = strategicpatch.StrategicMergePatch(old, b, typed)
	case "application/json-patch+json":
		var p jsonpatch.Patch
		if p, err = jsonpatch.DecodePatch(b); err == nil {
			b, err = p.Apply(old)
		}
	default:
		return nil, apierrors.NewBadRequest("unknown kind of patch " + how)
	}
	if err != nil {
		return nil, apierrors.NewBadRequest(err.Error())
	}
	return read(b)
}

// list returns the objects that the request's selectors pick, in pages if it asks for them.
func (c *Cluster) list(a asked, r *http.Request) (any, int, error) {
	q := r.URL.Query()
	byLabel, err := labels.Parse(q.Get("labelSelector"))
	if err != nil {
		return nil, 0, apierrors.NewBadRequest(err.Error())
	}
	byField, err := fields.ParseSelector(q.Get("fieldSelector"))
	if err != nil {
		return nil, 0, apierrors.NewBadRequest(err.Error())
	}
	items := []any{}
	for _, o := range c.all(a.id()) {
		if a.ns != "" && text(o, "metadata", "namespace") != a.ns || !byLabel.Matches(words(at(o, "metadata", "labels"))) {
			continue
		}
		f := fields.Set{}
		for _, x := range byField.Requirements() {
			f[x.Field] = text(o, strings.Split(x.Field, ".")...)
		}
		if byField.Matches(f) {
			items = append(items, o)
		}
	}
	m := object{"resourceVersion": strconv.Itoa(c.count)}
	from := 0
	if s := q.Get("continue"); s != "" { // an absent page starts at the first item
		var err error
		if from, err = strconv.Atoi(s); err != nil {
			return nil, 0, apierrors.NewBadRequest(err.Error())
		}
		from = max(0, from) // a negative start would slice out of range
	}
	items = items[min(from, len(items)):]
	if s := q.Get("limit"); s != "" {
		most, err := strconv.Atoi(s)
		if err != nil {
			return nil, 0, apierrors.NewBadRequest(err.Error())
		}
		if most > 0 && len(items) > most {
			items, m["continue"], m["remainingItemCount"] = items[:most], strconv.Itoa(from+most), int64(len(items)-most)
		}
	}
	return object{"apiVersion": a.apiVersion(), "kind": a.Kind + "List", "metadata": m, "items": items}, http.StatusOK, nil
}

// watch keeps telling what changes, for as long as someone listens. It looks a few times a second.
func (c *Cluster) watch(w http.ResponseWriter, r *http.Request, a asked) {
	w.Header().Set("Content-Type", "application/json")
	seen := map[string]string{}
	news := "ADDED"
	all := r.URL.Query().Get("sendInitialEvents") == "true" // it asks for everything that's there, and then for a mark
	if r.URL.Query().Get("resourceVersion") != "" && !all { // whoever names a version has seen an earlier state
		news = "MODIFIED"
	}
	limit := time.Minute
	if s, err := strconv.Atoi(r.URL.Query().Get("timeoutSeconds")); err == nil {
		limit = min(limit, time.Duration(s)*time.Second)
	}
	over := time.After(limit)
	for {
		now := map[string]string{}
		c.mu.Lock()
		c.settle(c.now())
		l, _, err := c.list(a, r)
		if err == nil {
			for _, o := range l.(object)["items"].([]any) {
				b, _ := json.Marshal(o)
				now[place(o.(object))] = string(b)
			}
		}
		newest := strconv.Itoa(c.count)
		c.mu.Unlock()
		tell := func(what, o string) { _, _ = fmt.Fprintf(w, "{\"type\":%q,\"object\":%s}\n", what, o) }
		for k, o := range now {
			if old, there := seen[k]; !there {
				tell(news, o)
			} else if there && old != o {
				tell("MODIFIED", o)
			}
		}
		for k, o := range seen {
			if _, there := now[k]; !there {
				tell("DELETED", o)
			}
		}
		seen, news = now, "ADDED"
		if all {
			all = false
			b, _ := json.Marshal(object{"apiVersion": a.apiVersion(), "kind": a.Kind, "metadata": object{"resourceVersion": newest, "annotations": object{metav1.InitialEventsAnnotationKey: "true"}}})
			tell("BOOKMARK", string(b))
		}
		_ = http.NewResponseController(w).Flush()
		select {
		case <-r.Context().Done():
			return
		case <-over:
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// logs is what a pod printed. Only KubeArmor's relay has anything to say.
func (c *Cluster) logs(pod object, r *http.Request) []byte {
	if text(pod, "metadata", "labels", "kubearmor-app") != "kubearmor-relay" {
		return []byte{}
	}
	since := time.Time{}
	if s, err := strconv.Atoi(r.URL.Query().Get("sinceSeconds")); err == nil {
		since = c.now().Add(-time.Duration(s) * time.Second)
	}
	var out []byte
	for _, x := range c.alerts {
		if !x.at.Before(since) {
			out = append(append(out, x.line...), '\n')
		}
	}
	return out
}

// Kubeconfig is the file that tells how to reach the pretend cluster.
func Kubeconfig(url string) []byte {
	return []byte(`apiVersion: v1
kind: Config
current-context: demo
contexts: [{name: demo, context: {cluster: demo, user: demo}}]
clusters: [{name: demo, cluster: {server: "` + url + `"}}]
users: [{name: demo, user: {token: demo}}]
`)
}
