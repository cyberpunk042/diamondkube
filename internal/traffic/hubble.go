package traffic

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/cyberpunk042/diamondkube/internal/traffic/hubble"
)

// Hubble listens to Cilium, through Hubble Relay. The relay collects the flows of every node, so we
// need no rights in Kubernetes for this.
type Hubble struct {
	Address string
	Refused bool // only ask for what a rule refused
}

// Name of the network.
func (Hubble) Name() string { return "Cilium" }

const (
	forwarded, dropped     = 1, 2
	nodeUp, nodeDown, gone = 1, 2, 3
)

// The two reasons that mean a rule refused it: no rule allows it, or a rule denies it.
var byPolicy = []int32{133, 181}

// Listen follows the flows. The relay ends the call when it can't go on.
func (h Hubble) Listen(ctx context.Context, since time.Time, tell func(Report)) error {
	conn, err := grpc.NewClient("passthrough:///"+h.Address, grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 5 * time.Minute, Timeout: 20 * time.Second}))
	if err != nil {
		return err
	}
	defer conn.Close()
	s, err := conn.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, "/observer.Observer/GetFlows")
	if err != nil {
		return relayError(h.Address, err)
	}
	proto := []string{"tcp", "udp"}
	want := []*hubble.FlowFilter{{Verdict: []int32{dropped}, Protocol: proto}}
	if !h.Refused {
		want = append(want, &hubble.FlowFilter{Verdict: []int32{forwarded}, Reply: []bool{false}, Protocol: proto})
	}
	q := &hubble.GetFlowsRequest{Follow: true, Since: timestamppb.New(since), Whitelist: want,
		// Only what we read. That's about a tenth of a flow.
		FieldMask: &fieldmaskpb.FieldMask{Paths: []string{"time", "verdict", "drop_reason_desc", "IP.source", "IP.destination", "l4",
			"source.namespace", "source.labels", "source.pod_name", "source.workloads",
			"destination.namespace", "destination.labels", "destination.pod_name", "destination.workloads", "destination_names"}}}
	if err := s.SendMsg(q); err != nil {
		return relayError(h.Address, err)
	}
	if err := s.CloseSend(); err != nil {
		return relayError(h.Address, err)
	}
	began := time.Now()
	tell(Report{From: began, Upto: began})

	got, failed := make(chan *hubble.GetFlowsResponse), make(chan error, 1)
	go func() {
		for {
			r := &hubble.GetFlowsResponse{}
			if err := s.RecvMsg(r); err != nil {
				failed <- err
				return
			}
			select {
			case got <- r:
			case <-ctx.Done():
				return
			}
		}
	}()
	var deaf []string
	tick := time.NewTicker(20 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-failed:
			return relayError(h.Address, err)
		case now := <-tick.C: // a quiet cluster is also something that we saw
			tell(Report{From: began, Upto: now})
		case r := <-got:
			switch x := r.ResponseTypes.(type) {
			case *hubble.GetFlowsResponse_Flow:
				if f := fromHubble(x.Flow); f != nil {
					tell(Report{Flow: f})
				}
			case *hubble.GetFlowsResponse_LostEvents:
				tell(Report{Lost: x.LostEvents.NumEventsLost})
			case *hubble.GetFlowsResponse_NodeStatus:
				names := x.NodeStatus.NodeNames
				deaf = slices.DeleteFunc(deaf, func(n string) bool { return slices.Contains(names, n) })
				if x.NodeStatus.StateChange == nodeDown {
					deaf = append(deaf, names...)
				}
				slices.Sort(deaf)
				tell(Report{Ears: true, Deaf: slices.Clone(deaf)})
			}
		}
	}
}

// relayError keeps only the message of a gRPC error, and names the relay that it came from.
func relayError(at string, err error) error {
	if s, ok := status.FromError(err); ok && s.Code() != codes.OK {
		if s.Code() == codes.Canceled {
			return context.Canceled
		}
		err = errors.New(s.Message())
	}
	return fmt.Errorf("Hubble Relay at %s: %w", at, err) //nolint:staticcheck // it's a name
}

// fromHubble translates one flow. It's nil for what no network rule could allow or refuse.
func fromHubble(f *hubble.Flow) *Flow {
	out := &Flow{At: f.Time.AsTime(), From: hubbleSide(f.Source, f.IP.GetSource()), To: hubbleSide(f.Destination, f.IP.GetDestination()), Refused: f.Verdict == dropped}
	if out.Refused && !slices.Contains(byPolicy, f.DropReasonDesc) {
		return nil // a broken packet, for example. No rule can help that
	}
	switch p := f.L4.GetProtocol().(type) {
	case *hubble.Layer4_TCP:
		out.Port, out.FromPort = int32(p.TCP.DestinationPort), int32(p.TCP.SourcePort)
	case *hubble.Layer4_UDP:
		out.Port, out.FromPort, out.UDP = int32(p.UDP.DestinationPort), int32(p.UDP.SourcePort), true
	}
	if out.Port == 0 || out.At.Unix() <= 0 {
		return nil
	}
	out.To.Names = f.DestinationNames
	return out
}

// hubbleSide says who one end is. Cilium has names of its own, such as reserved:world, for what isn't a pod.
func hubbleSide(e *hubble.Endpoint, ip string) Side {
	s := Side{Namespace: e.GetNamespace(), Labels: appLabels(e.GetLabels()), Address: ip}
	if s.Namespace != "" {
		if w := e.Workloads; len(w) == 1 {
			s.Kind, s.Name = w[0].Kind, w[0].Name
		}
		if s.Labels == nil {
			s.Pod = e.PodName
		}
		return s
	}
	s.Labels, s.Place = nil, Unknown
	for _, l := range e.GetLabels() {
		switch {
		case strings.HasPrefix(l, "reserved:world"), strings.HasPrefix(l, "cidr:"), strings.HasPrefix(l, "fqdn:"):
			s.Place = Outside
		case l == "reserved:host", l == "reserved:remote-node", l == "reserved:kube-apiserver", l == "reserved:health":
			s.Place = Node
			return s
		}
	}
	return s
}
