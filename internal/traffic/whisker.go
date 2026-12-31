package traffic

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Whisker asks Calico, through the page that comes with it. Calico remembers the last hour. It lets
// nobody in the cluster in, so this goes through a connection that the person's own rights allow.
type Whisker struct {
	URL   string
	Every time.Duration
}

// Name of the network.
func (Whisker) Name() string { return "Calico" }

// How long Calico keeps flows, with a margin for its own delay.
const (
	whiskerKeeps = 58 * time.Minute
	whiskerDelay = 45 * time.Second
	// Calico refuses a question about "since now", also if its clock is a little behind this one.
	whiskerLeast = time.Minute
	// whiskerLimit bounds one answer, so a misbehaving backend cannot
	// fill memory with flows that never end.
	whiskerLimit = 32 << 20
)

// whiskerFlow is one line of Whisker's answer. FromIn is the namespace of From, and FromIs are its labels.
type whiskerFlow struct {
	End      time.Time `json:"end_time"`
	Action   string    `json:"action"`
	From     string    `json:"source_name"`
	FromIn   string    `json:"source_namespace"`
	FromIs   string    `json:"source_labels"`
	To       string    `json:"dest_name"`
	ToIn     string    `json:"dest_namespace"`
	ToIs     string    `json:"dest_labels"`
	Protocol string    `json:"protocol"`
	Port     int32     `json:"dest_port"`
}

// Listen asks again and again, each time for what's new.
func (w Whisker) Listen(ctx context.Context, since time.Time, tell func(Report)) error {
	if oldest := time.Now().Add(-whiskerKeeps); since.Before(oldest) {
		since = oldest
	}
	began := since
	for {
		now := time.Now()
		l, err := w.list(ctx, since)
		if err != nil {
			return err
		}
		for _, x := range l {
			if f := fromWhisker(x); f != nil {
				tell(Report{Flow: f})
			}
		}
		// What happened just now arrives a bit later, so ask for that again.
		if upto := now.Add(-whiskerDelay); upto.After(since) {
			since = upto
			tell(Report{From: began, Upto: upto})
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(w.Every):
		}
	}
}

// list asks for all the flows since a moment. If that's just now, it asks for more and leaves out the rest.
func (w Whisker) list(ctx context.Context, since time.Time) ([]whiskerFlow, error) {
	start := since
	if least := time.Now().Add(-whiskerLeast); start.After(least) {
		start = least
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/whisker-backend/flows?startTimeGte=%d", w.URL, start.Unix()), nil)
	if err != nil {
		return nil, err
	}
	// Kubernetes already protects the way to it, and it signs its own certificate. No proxy here: it's on this computer.
	// The header timeout keeps a stalled answer from hanging the learner
	// until the overall client timeout does, and the body is capped below.
	tr := &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: 15 * time.Second, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}} //nolint:gosec
	a, err := (&http.Client{Timeout: time.Minute, Transport: tr}).Do(r)
	if err != nil {
		return nil, fmt.Errorf("ask Calico: %w", err)
	}
	defer a.Body.Close()
	if a.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ask Calico: it answered %s", a.Status)
	}
	var out struct {
		Items []whiskerFlow `json:"items"`
	}
	if err := json.NewDecoder(io.LimitReader(a.Body, whiskerLimit)).Decode(&out); err != nil {
		return nil, fmt.Errorf("ask Calico: %w", err)
	}
	if start.Before(since) {
		out.Items = slices.DeleteFunc(out.Items, func(x whiskerFlow) bool { return x.End.Before(since) })
	}
	return out.Items, nil
}

// fromWhisker translates one flow. It's nil for protocols without ports, such as ping.
func fromWhisker(x whiskerFlow) *Flow {
	p := strings.ToLower(x.Protocol)
	if (p != "tcp" && p != "udp") || x.Port == 0 {
		return nil
	}
	return &Flow{At: x.End, From: calicoSide(x.From, x.FromIn, x.FromIs), To: calicoSide(x.To, x.ToIn, x.ToIs), Port: x.Port, UDP: p == "udp", Refused: x.Action == "Deny"}
}

// calicoSide says who one end is. Calico writes the names of similar pods as one, with a star at the end.
func calicoSide(name, ns, l string) Side {
	if ns != "" && ns != "-" {
		s := Side{Namespace: ns, Labels: appLabels(strings.FieldsFunc(l, func(r rune) bool { return r == '|' || r == ',' }))}
		if s.Labels == nil {
			s.Pod = strings.TrimSuffix(name, "*")
		}
		return s
	}
	if name == "PUBLIC NETWORK" || name == "pub" { // Calico itself says "pub", and Whisker spells it out
		return Side{Place: Outside}
	}
	return Side{Place: Unknown} // a private address: a node, a service, or something nearby
}
