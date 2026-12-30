package guard

import (
	"context"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// The Nirmata agent is a Service Agent: it watches Kyverno's reports, asks a language model
// for a fix, and opens a pull request with it. DiamondKube can't drive one — it needs an
// account at Nirmata and a language model of its own — but it recognises one, so step 2 can
// say what it is, and its namespace stays out of your apps' way.

// remediatorGVR is the custom resource that says what an agent remediates.
var remediatorGVR = schema.GroupVersionResource{Group: "serviceagents.nirmata.io", Version: "v1alpha1", Resource: "remediators"}

// nirmataSpace is where the agent's chart installs it.
const nirmataSpace = "nirmata"

// nirmataHelp is how the wizard says to install the agent.
const nirmataHelp = "helm repo add nirmata https://nirmata.github.io/kyverno-charts\n" +
	"helm install nirmata-agent nirmata/nirmata-agent --devel --namespace nirmata --create-namespace\n" +
	"Then create a Remediator in the nirmata namespace. It needs an account at Nirmata, or your own language model and Git credentials."

// remediator reports whether a Nirmata Service Agent is set up in this cluster. That needs
// both the Remediator kind and a Remediator object, because the chart alone doesn't decide
// what gets remediated.
func (c *Cluster) remediator(ctx context.Context) bool {
	if !c.serves(remediatorGVR) {
		return false
	}
	l, err := c.dyn.Resource(remediatorGVR).Namespace(nirmataSpace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return false
	}
	return len(l.Items) > 0
}

// agentRunning reports whether the agent's own pods run in this cluster, by the labels that
// its chart puts on them.
func agentRunning(ws []Workload) bool {
	for _, w := range ws {
		if w.Namespace == nirmataSpace && w.Labels["app.kubernetes.io/name"] == "nirmata-agent" {
			return true
		}
	}
	return false
}

// nirmataCheck is the line of step 2 about the agent. It's empty when there's none, so most
// clusters see nothing new.
func (c *Cluster) nirmataCheck(ctx context.Context, ws []Workload) CheckItem {
	if !c.remediator(ctx) {
		return CheckItem{}
	}
	item := CheckItem{Title: "Nirmata agent (optional)", Status: "pass",
		Detail: "A Nirmata Service Agent opens pull requests with fixes for the rules it refuses. DiamondKube doesn't change anything it does."}
	if agentRunning(ws) {
		item.Detail = "A Nirmata Service Agent runs here and opens pull requests with fixes for the rules it refuses. DiamondKube doesn't change anything it does."
	} else {
		item.Status = "warn"
		item.Detail = "A Nirmata Service Agent is set up, but its pods aren't running, so nothing gets fixed."
		item.Help = nirmataHelp
	}
	return item
}
