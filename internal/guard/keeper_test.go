package guard

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// KubeArmor can switch itself off while its pod stays ready. These are the last lines of such a pod, from
// a real cluster.
func TestArmorQuit(t *testing.T) {
	t.Parallel()
	const start = "2026-12-31 19:09:00.464810\tINFO\tStarted to monitor network security policies\n"
	logs := map[string]string{
		"works": start + "2026-12-31 19:09:01.100000\tINFO\tAll Kubernetes informer caches synced successfully\n",
		"quit": start + "2026-12-31 19:10:00.465558\tERROR\tFailed to sync Kubernetes informers\n2026-12-31 19:10:03.479686\tINFO\tStopped KubeArmor Enforcer\n" +
			"2026-12-31 19:10:03.534713\tINFO\tTerminated KubeArmor\n2026-12-31 19:10:05.536027\tINFO\tWaiting for routine terminations\n",
		"leaving": "INFO\tTerminated KubeArmor\n", // stopped on purpose, by an update
	}
	var pods corev1.PodList
	for _, name := range []string{"works", "quit", "leaving", "secret"} {
		p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "kubearmor"}, Spec: corev1.PodSpec{NodeName: "node-" + name},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}}}}
		if name == "leaving" {
			now := metav1.Now()
			p.DeletionTimestamp = &now
		}
		pods.Items = append(pods.Items, p)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, isLog := strings.CutSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/kubearmor/pods/"), "/log")
		switch text, ok := logs[name]; {
		case isLog && ok:
			_, _ = io.WriteString(w, text)
		case isLog:
			http.Error(w, "forbidden", http.StatusForbidden)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(pods)
		}
	}))
	defer s.Close()
	kube, err := kubernetes.NewForConfig(&rest.Config{Host: s.URL})
	if err != nil {
		t.Fatal(err)
	}
	quit, err := (&Cluster{kube: kube}).armorQuit(t.Context())
	if err != nil || len(quit) != 1 || quit[0] != (quitPod{"kubearmor", "quit", "node-quit"}) {
		t.Fatalf("%v, %v", quit, err)
	}
	what, command := kubeArmor.whyNot(Tool{Installed: true, quit: quit})
	if !strings.Contains(what, "switched itself off on 1 node: node-quit") || command != "kubectl delete pod -n kubearmor quit" {
		t.Errorf("%s\n%s", what, command)
	}
	if what, command = tetragon.whyNot(Tool{Installed: true}); !strings.Contains(what, "Tetragon is installed, but not running properly") || command != tetragon.broken {
		t.Errorf("%s\n%s", what, command)
	}
}
