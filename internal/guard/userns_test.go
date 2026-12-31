package guard

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"
)

func TestOwnUsers(t *testing.T) {
	t.Parallel()
	node := func(kubelet, kernel string, can bool) corev1.Node {
		n := corev1.Node{}
		n.Name = "n"
		n.Status.NodeInfo = corev1.NodeSystemInfo{OperatingSystem: "linux", KubeletVersion: kubelet, KernelVersion: kernel}
		n.Status.RuntimeHandlers = []corev1.NodeRuntimeHandler{{Name: "other"}, {Name: "", Features: &corev1.NodeRuntimeHandlerFeatures{UserNamespaces: &can}}}
		return n
	}
	good, windows := node("v1.33.0", "6.3.0", true), node("v1.30.0", "10.0.20348", false)
	windows.Status.NodeInfo.OperatingSystem = "windows"
	kind := good
	kind.Spec.ProviderID = "kind://docker/x/x-control-plane"
	for _, x := range []struct {
		nodes []corev1.Node
		why   string // must say this, or "" if they can
	}{
		{[]corev1.Node{good, windows, node("v1.38.0+k3s1", "7.0.1-gke", true)}, ""},
		{[]corev1.Node{good, node("v1.32.9", "6.8.0", true)}, "1.33"},
		{[]corev1.Node{good, node("v1.34.1", "5.15.0-1021-azure", true)}, "Linux 6.3"},
		{[]corev1.Node{good, node("v1.34.1", "something", true)}, "Linux 6.3"},
		{[]corev1.Node{good, node("v1.34.1", "6.12.0", false)}, "runs its containers"},
		{[]corev1.Node{kind}, "container of kind"},
		{[]corev1.Node{windows}, "no Linux node"},
		{nil, "no Linux node"},
	} {
		if why := ownUsers(x.nodes); (why == "") != (x.why == "") || !strings.Contains(why, x.why) {
			t.Errorf("%q, want %q", why, x.why)
		}
	}
}

func TestSharesNode(t *testing.T) {
	t.Parallel()
	for pod, want := range map[string]bool{
		`{containers: [{name: a}], volumes: [{name: v, emptyDir: {}}, {name: h, hostPath: {path: /data}}]}`: false,
		`{hostNetwork: true, containers: [{name: a}]}`:                                                      true,
		`{hostPID: true, containers: [{name: a}]}`:                                                          true,
		`{runtimeClassName: gvisor, containers: [{name: a}]}`:                                               true,
		`{containers: [{name: a, volumeDevices: [{name: v, devicePath: /dev/x}]}]}`:                         true,
		`{containers: [{name: a}], volumes: [{name: v, nfs: {server: s, path: /}}]}`:                        true,
	} {
		spec := &corev1.PodSpec{}
		if err := yaml.UnmarshalStrict([]byte(pod), spec); err != nil {
			t.Fatal(err)
		}
		if why := sharesNode(spec); (why != "") != want {
			t.Errorf("%s: %q", pod, why)
		}
	}
	if !sharedFiles("efs.csi.aws.com") || sharedFiles("ebs.csi.aws.com") {
		t.Error("a file server is told apart from a disk")
	}
}
