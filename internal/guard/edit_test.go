package guard

import (
	"errors"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const editPatch = `
spec:
  template:
    spec:
      containers:
      - name: api
        image: shop/api:1.2@sha256:abc
        securityContext: {allowPrivilegeEscalation: false, runAsUser: 10001}
        volumeMounts: [{name: writable-tmp, mountPath: /tmp}]
      hostNetwork: null
      securityContext: {runAsNonRoot: true}
      volumes: [{name: writable-tmp, emptyDir: {}}]
`

// Every other line stays as its author wrote it: comments, order, quotes and how far lists are indented.
func TestEditKeepsTheRest(t *testing.T) {
	var patch map[string]any
	if err := yaml.Unmarshal([]byte(editPatch), &patch); err != nil {
		t.Fatal(err)
	}
	const other = "# the shop\napiVersion: v1\nkind: Service\nmetadata: {name: api}\n---\n"
	head := other + "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: api # ours\nspec:\n  template:\n    spec:\n"
	added := "        securityContext:\n          allowPrivilegeEscalation: false\n          runAsUser: 10001\n        volumeMounts:\n        - mountPath: /tmp\n          name: writable-tmp\n"
	for _, x := range []struct{ name, before, after string }{
		{"nothing there yet", "      hostNetwork: true\n      containers:\n      - image: \"shop/api:1.2\" # renovate\n        name: api\n\n      # the end\n      dnsPolicy: Default\n---\nkind: X\n",
			"      containers:\n      - image: shop/api:1.2@sha256:abc # renovate\n        name: api\n" + added + "\n      # the end\n      dnsPolicy: Default\n      securityContext:\n        runAsNonRoot: true\n      volumes:\n      - emptyDir: {}\n        name: writable-tmp\n---\nkind: X\n"},
		{"some of it, and no end of line", "      securityContext: {fsGroup: 5}\n      volumes:\n        - name: data\n          emptyDir: {}\n      containers:\n        - name: other\n          image: é\n        - name: api\n          securityContext:\n            runAsUser: 0 # why?\n          volumeMounts:\n            - {name: data, mountPath: /data}\n          image: 'shop/api:1.2'",
			"      securityContext: {fsGroup: 5, runAsNonRoot: true}\n      volumes:\n        - name: data\n          emptyDir: {}\n        - emptyDir: {}\n          name: writable-tmp\n      containers:\n        - name: other\n          image: é\n        - name: api\n          securityContext:\n            runAsUser: 10001 # why?\n            allowPrivilegeEscalation: false\n          volumeMounts:\n            - {name: data, mountPath: /data}\n            - mountPath: /tmp\n              name: writable-tmp\n          image: shop/api:1.2@sha256:abc"},
		{"empty ones", "      securityContext: {}\n      volumes: []\n      containers:\n      - securityContext:\n        name: api\n        volumeMounts: []\n        image: shop/api:1.2\n",
			"      securityContext:\n        runAsNonRoot: true\n      volumes:\n      - emptyDir: {}\n        name: writable-tmp\n      containers:\n      - securityContext:\n          allowPrivilegeEscalation: false\n          runAsUser: 10001\n        name: api\n        volumeMounts:\n        - mountPath: /tmp\n          name: writable-tmp\n        image: shop/api:1.2@sha256:abc\n"},
		{"all in braces", "      volumes: [{name: \"a]b\", emptyDir: {}}]\n      containers: [{name: api, volumeMounts: [], securityContext: {runAsUser: 0, capabilities: {drop: [ALL]}}, image: \"shop/api:1.2\"}] # small\n",
			"      volumes: [{name: \"a]b\", emptyDir: {}}, {emptyDir: {}, name: writable-tmp}]\n      containers: [{name: api, volumeMounts: [{mountPath: /tmp, name: writable-tmp}], securityContext: {runAsUser: 10001, capabilities: {drop: [ALL]}, allowPrivilegeEscalation: false}, image: shop/api:1.2@sha256:abc}] # small\n      securityContext:\n        runAsNonRoot: true\n"},
	} {
		got, err := editManifest(head+x.before, 1, "Deployment", patch)
		if err != nil {
			t.Errorf("%s: %v", x.name, err)
		} else if got != head+x.after {
			t.Errorf("%s:\n%s", x.name, strings.TrimPrefix(got, head))
		}
		windows := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
		if w, err := editManifest(windows(head+x.before), 1, "Deployment", patch); err != nil || w != windows(got) {
			t.Errorf("%s, with the line ends of Windows: %v\n%q", x.name, err, w)
		}
		if again, err := editManifest(got, 1, "Deployment", patch); err != nil || again != got {
			t.Errorf("%s, a second time: %v\n%s", x.name, err, again)
		}
	}
}

// What we can't change without a doubt stays as it is.
func TestEditGivesUp(t *testing.T) {
	var patch map[string]any
	if err := yaml.Unmarshal([]byte(editPatch), &patch); err != nil {
		t.Fatal(err)
	}
	head := "kind: Deployment\nmetadata: {name: api}\nspec:\n  template:\n    spec:\n"
	for name, body := range map[string]string{
		"a shared part":       "      securityContext: &safe {runAsUser: 5}\n      containers:\n      - {name: api, image: x}\n",
		"a merged part":       "      <<: {hostPID: true}\n      containers:\n      - name: api\n        image: x\n",
		"a comment in braces": "      volumes: [ # ours\n        {name: data, emptyDir: {}}]\n      containers:\n      - name: api\n        image: x\n",
		"a folded image":      "      containers:\n      - name: api\n        image: >-\n          x\n",
	} {
		if got, err := editManifest(head+body, 0, "Deployment", patch); !errors.Is(err, errTooClever) {
			t.Errorf("%s: %v\n%s", name, err, got)
		}
	}
}
