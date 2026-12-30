// Package play is a pretend Kubernetes cluster that lives in memory. The demo in the browser uses it, so that
// anyone can try DiamondKube without a cluster.
//
// It speaks the real Kubernetes API over HTTP. So DiamondKube connects to it like to any other cluster, and
// kubectl works too. Nothing in DiamondKube knows that the cluster isn't real.
//
//	api.go        requests: read, write, dry run, and a program in a pod
//	store.go      what the cluster holds, and how it's picked and filled in
//	admission.go  what Kyverno does: it runs the real policies on every new pod
//	pods.go       what Kubernetes' controllers do: apps get pods, services get addresses
//	network.go    who can connect to whom, by the network policies that are on
//	shell.go      programs in containers, and KubeArmor, which refuses some of them
//	commands.go   the few helm and kubectl commands that a visitor can run with a click
//	rights.go     who may do what, by the roles that exist
//	cluster.yaml  the cluster itself: nodes, Kyverno, KubeArmor and Calico
//	shop.yaml     the apps on it: a small shop with weak spots, and what Trivy found
//	standard.yaml Kyverno's own standard policies
//
// Only the cluster is pretend. Every decision comes from rules that DiamondKube really wrote, so a rule with a
// mistake lets the attack through here too. What it can't show is how a real network, kernel or registry behaves.
// Tests on real clusters do that, on every change.
package play
