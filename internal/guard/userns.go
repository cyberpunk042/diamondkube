package guard

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// With a user namespace, root inside a pod is an ordinary user on the node. So an app that can't do without
// root may keep it, and somebody who breaks out of the container still has no power over the node.

// numbers finds the first two numbers of a version, such as 6.8 in 6.8.0-1021-azure.
var numbers = regexp.MustCompile(`^v?(\d+)\.(\d+)`)

// atLeast compares the first two numbers of a version. One that we can't read is too old.
func atLeast(version string, major, minor int) bool {
	m := numbers.FindStringSubmatch(version)
	if m == nil {
		return false
	}
	a, _ := strconv.Atoi(m[1])
	b, _ := strconv.Atoi(m[2])
	return a > major || a == major && b >= minor
}

// ownUsers tells why the nodes can't give a pod users of its own, or "" if they all can. An app can start on any
// of them.
func ownUsers(nodes []corev1.Node) string {
	some := false
	for _, n := range nodes {
		i := n.Status.NodeInfo
		if i.OperatingSystem != "linux" {
			continue
		}
		some = true
		switch {
		case strings.HasPrefix(n.Spec.ProviderID, "kind://"): // tried with 1.37 and 1.38, which both say that they can
			return fmt.Sprintf("the node %s is a container of kind, where such a pod doesn't start", n.Name)
		case !atLeast(i.KubeletVersion, 1, 33):
			return fmt.Sprintf("the node %s needs Kubernetes 1.33 or later for it", n.Name)
		case !atLeast(i.KernelVersion, 6, 3):
			return fmt.Sprintf("the node %s needs Linux 6.3 or later for it", n.Name)
		case !slices.ContainsFunc(n.Status.RuntimeHandlers, func(h corev1.NodeRuntimeHandler) bool {
			return h.Name == "" && h.Features != nil && h.Features.UserNamespaces != nil && *h.Features.UserNamespaces
		}):
			return fmt.Sprintf("the node %s says that what runs its containers can't do it", n.Name)
		}
	}
	if !some {
		return "we found no Linux node"
	}
	return ""
}

// sharesNode tells what in a pod's settings rules out users of its own, or "".
func sharesNode(spec *corev1.PodSpec) string {
	switch {
	case spec.HostNetwork, spec.HostPID, spec.HostIPC:
		return "it uses the node's own network or processes"
	case spec.RuntimeClassName != nil && *spec.RuntimeClassName != "":
		return "it chooses how its containers are run"
	}
	for _, ct := range slices.Concat(spec.InitContainers, spec.Containers) {
		if len(ct.VolumeDevices) > 0 {
			return "it uses a disk without a file system"
		}
	}
	for _, v := range spec.Volumes {
		if v.NFS != nil {
			return "Linux can't do it with files on an NFS server"
		}
	}
	return ""
}

// ownUsersFor tells why one app can't have users of its own, or "". It also looks at where its files are stored.
func (c *Cluster) ownUsersFor(ctx context.Context, ns string, spec *corev1.PodSpec, nodes string) string {
	if nodes != "" {
		return nodes
	}
	if why := sharesNode(spec); why != "" {
		return why
	}
	for _, v := range spec.Volumes {
		if v.PersistentVolumeClaim == nil {
			continue
		}
		claim, err := c.kube.CoreV1().PersistentVolumeClaims(ns).Get(ctx, v.PersistentVolumeClaim.ClaimName, metav1.GetOptions{})
		if err != nil || claim.Spec.VolumeName == "" {
			return "we couldn't see where it stores its files"
		}
		disk, err := c.kube.CoreV1().PersistentVolumes().Get(ctx, claim.Spec.VolumeName, metav1.GetOptions{})
		if err != nil {
			return "we couldn't see where it stores its files"
		}
		if disk.Spec.NFS != nil || disk.Spec.CSI != nil && sharedFiles(disk.Spec.CSI.Driver) {
			return "Linux can't do it with files on a shared server"
		}
	}
	return ""
}

// sharedFiles tells whether a storage driver works over the network, by files instead of by disks.
func sharedFiles(driver string) bool {
	return slices.ContainsFunc([]string{"nfs", "efs", "smb", "cifs", "file.csi", "filestore", "fsx", "cephfs"}, func(s string) bool { return strings.Contains(driver, s) })
}
