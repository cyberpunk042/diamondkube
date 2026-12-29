// Package traffic learns which apps really connect to each other, from what the cluster's network
// reports: Cilium through Hubble Relay, and Calico through Whisker.
package traffic

import (
	"context"
	"regexp"
	"strings"
	"time"
)

// Place says where a side of a connection is, if it isn't an app.
type Place string

// The places.
const (
	App     Place = ""        // a pod
	Outside Place = "outside" // not in the cluster
	Node    Place = "node"    // a node, or Kubernetes itself
	Unknown Place = "unknown" // the network couldn't tell
)

// Side is one side of a connection.
type Side struct {
	Place     Place             `json:"place,omitempty"`
	Namespace string            `json:"namespace,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"` // without those that differ for each pod
	Pod       string            `json:"pod,omitempty"`    // a pod's name, or its start. Only where there are no labels
	Kind      string            `json:"kind,omitempty"`   // of the workload, if the network knows it
	Name      string            `json:"name,omitempty"`

	Address string   `json:"-"`
	Names   []string `json:"-"` // the website names that led to this address
}

// Flow is one report of a connection. It says who opened it.
type Flow struct {
	At       time.Time
	From, To Side
	Port     int32 // that To listens on
	FromPort int32 // that From used, or 0 if we don't know
	UDP      bool
	Refused  bool // by a network rule
}

// Report is what a source tells.
type Report struct {
	Flow *Flow
	Lost uint64    // how many flows the network didn't write down in time
	Deaf []string  // nodes that we can't hear now. Only valid if Ears is set
	Ears bool      // the list of deaf nodes changed
	Upto time.Time // it told us everything until here
	From time.Time // and everything since here
}

// Source reports flows until ctx ends or something breaks. It starts at since, as far as it remembers.
type Source interface {
	Name() string
	Listen(ctx context.Context, since time.Time, tell func(Report)) error
}

// Labels that the system puts on a pod, and that say nothing about which app it is.
var ownLabels = regexp.MustCompile(`^(io\.cilium\.|io\.kubernetes\.|reserved:|gen:|cni:|container:)|(^|/)(job-name|controller-uid|chart|managed-by|resource-spec-hash|pod-template-hash|pod-template-generation|controller-revision-hash|pod-name|pod-index|job-completion-index|orchestrator|namespace|serviceaccount)$`)

func appLabels(l []string) map[string]string {
	out := map[string]string{}
	for _, s := range l {
		s = strings.TrimSpace(s)
		k, v, ok := strings.Cut(strings.TrimPrefix(s, "k8s:"), "=")
		if ok && !ownLabels.MatchString(k) {
			out[k] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
