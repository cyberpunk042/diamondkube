package play

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// An object the real API server would have refused must be refused here too, not panic later.
func TestBadShapesAreRefused(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	post := func(path, doc string) (int, string) {
		rec := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(doc))
		r.Header.Set("Content-Type", "application/yaml")
		c.ServeHTTP(rec, r)
		return rec.Code, rec.Body.String()
	}
	if code, body := post("/api/v1/namespaces/default/pods", "metadata: {name: hollow}"); code != http.StatusBadRequest || !strings.Contains(body, "spec") {
		t.Errorf("a pod without a spec: %d %s", code, body)
	}
	if code, body := post("/apis/apps/v1/namespaces/default/deployments", "metadata: {name: headless}\nspec: {replicas: 1}"); code != http.StatusBadRequest || !strings.Contains(body, "spec.template") {
		t.Errorf("a deployment without a template: %d %s", code, body)
	}
	// The cluster must still answer afterwards: nothing above took the process down.
	rec := httptest.NewRecorder()
	c.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/pods", nil))
	if rec.Code != http.StatusOK {
		t.Errorf("the cluster stopped answering after the refusals: %d", rec.Code)
	}
}

// cat and head with no arguments read nothing and end well, like the real ones do.
func TestBareCatHead(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	pod, ok := c.objects["/pods"]["databases/shop-db-0"]
	if !ok {
		t.Fatal("the shop has no database pod to exec into")
	}
	for _, cmd := range [][]string{{"cat"}, {"head"}} {
		func() {
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("%v panicked: %v", cmd, p)
				}
			}()
			out, stderr, code := c.run(pod, "", cmd)
			if code != 0 || stderr != "" || out != "" {
				t.Errorf("%v gave %q %q %d", cmd, out, stderr, code)
			}
		}()
	}
}
