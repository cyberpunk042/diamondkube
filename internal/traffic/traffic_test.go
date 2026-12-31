package traffic

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/cyberpunk042/diamondkube/internal/traffic/hubble"
)

var day = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func app(name string) Side { return Side{Namespace: "shop", Labels: map[string]string{"app": name}} }

func flow(at time.Time, from, to Side, port int32) Report {
	return Report{Flow: &Flow{At: at, From: from, To: to, Port: port}}
}

func book(t *testing.T, r *Recorder) *Book {
	t.Helper()
	n, err := r.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Read(n)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDays(t *testing.T) {
	r, _ := NewRecorder("Cilium", nil)
	for _, h := range []int{0, 1, 2, 24, 25, 72} {
		r.Tell(flow(day.Add(time.Duration(h)*time.Hour), app("web"), app("api"), 8080))
	}
	r.Tell(flow(day.Add(-time.Hour), app("web"), app("api"), 8080)) // an old one that arrives late
	b := book(t, r)
	if len(b.Lines) != 1 || b.Lines[0].Days != 3 || !b.Lines[0].First.Equal(day.Add(-time.Hour)) || !b.Lines[0].Last.Equal(day.Add(72*time.Hour)) {
		t.Fatalf("got %+v", b.Lines)
	}
}

// The notes must show every time that nobody listened, and none that isn't one.
func TestGaps(t *testing.T) {
	r, _ := NewRecorder("Cilium", nil)
	hear := func(from, to int) {
		r.Tell(Report{From: day.Add(time.Duration(from) * time.Second), Upto: day.Add(time.Duration(to) * time.Second)})
	}
	hear(0, 0)
	hear(0, 20)
	hear(0, 40)
	hear(0, 3640) // it slept for an hour, for example in a laptop that was closed
	hear(0, 3660)
	r.Again()
	hear(7200, 7200) // a new call, that begins later
	hear(7200, 7220)
	r.Again()
	hear(7210, 7260) // a source that remembers what happened in between
	b := book(t, r)
	heard, missed := b.Heard()
	if len(b.Watched) != 3 || heard != 120*time.Second || missed != (3600+3540)*time.Second {
		t.Fatalf("heard %s, missed %s: %v", heard, missed, b.Watched)
	}
	if !b.Covers(day, day.Add(40*time.Second)) || b.Covers(day, day.Add(41*time.Second)) || b.Covers(day.Add(time.Hour), day.Add(2*time.Hour)) {
		t.Error("it covers the wrong times")
	}
}

// A job ends, and the last answer to it can't be told from a new connection by its address.
func TestAnswers(t *testing.T) {
	r, _ := NewRecorder("Cilium", nil)
	r.Tell(flow(day, app("job"), app("api"), 8080))
	n, _ := r.Bytes()
	again, _ := NewRecorder("Cilium", n) // it also knows this after a restart
	for _, r := range []*Recorder{r, again} {
		r.Tell(Report{Flow: &Flow{At: day, From: app("api"), To: Side{Place: Outside, Address: "10.42.0.148"}, FromPort: 8080, Port: 60316}})
		r.Tell(Report{Flow: &Flow{At: day, From: app("api"), To: Side{Place: Outside, Address: "192.0.2.7"}, FromPort: 51000, Port: 443}})
		if b := book(t, r); len(b.Lines) != 2 || b.Lines[1].Port != 443 {
			t.Errorf("got %+v", b.Lines)
		}
	}
}

func TestSmallNotes(t *testing.T) {
	r, _ := NewRecorder("Cilium", nil)
	node := Side{Place: Node}
	r.Tell(flow(day, node, app("web"), 8080)) // a health check
	r.Tell(flow(day, node, node, 10250))
	for i := range 300 { // a crawler
		r.Tell(flow(day, app("web"), Side{Place: Outside, Address: fmt.Sprintf("192.0.2.%d", i)}, 443))
	}
	b := book(t, r)
	if len(b.Lines) != maxPlaces+1 || b.Lines[maxPlaces].Address != "" || b.Full {
		t.Fatalf("got %d lines", len(b.Lines))
	}
	for i := range maxSides + 5 {
		r.Tell(flow(day, app(fmt.Sprint(i)), app("api"), 8080))
	}
	if b := book(t, r); !b.Full || len(b.Sides) != maxSides {
		t.Errorf("%d sides, full: %t", len(b.Sides), b.Full)
	}

	r, _ = NewRecorder("Cilium", nil) // many long lines
	for i := range maxLines {
		s := app("web")
		s.Labels["app"] = strings.Repeat("x", 60) + fmt.Sprint(i%900)
		to := Side{Place: Outside, Address: fmt.Sprintf("2001:db8:aaaa:bbbb:cccc:dddd:eeee:%x", i), Names: []string{strings.Repeat("y", 200) + ".example.com."}}
		r.Tell(flow(day.Add(time.Duration(i)*time.Second), s, to, 443))
	}
	n, _ := r.Bytes()
	if b := book(t, r); len(n) > maxBook || !b.Full || !b.Lines[0].Last.Equal(day.Add((maxLines-1)*time.Second)) {
		t.Errorf("%d bytes, full: %t", len(n), b.Full)
	}
}

func TestGoesOn(t *testing.T) {
	r, _ := NewRecorder("Cilium", nil)
	r.Tell(Report{From: day, Upto: day.Add(time.Minute)})
	r.Tell(flow(day, app("web"), app("api"), 8080))
	n, _ := r.Bytes()
	r, err := NewRecorder("Cilium", n)
	if err != nil {
		t.Fatal(err)
	}
	named := app("api")
	named.Kind, named.Name = "Deployment", "api"
	r.Tell(flow(day.Add(48*time.Hour), app("web"), named, 8080))
	if b := book(t, r); len(b.Lines) != 1 || b.Lines[0].Days != 2 || len(b.Sides) != 2 || b.Sides[1].Name != "api" {
		t.Errorf("got %+v", b)
	}
	if _, err := NewRecorder("Calico", n); err == nil {
		t.Error("notes about another network were taken")
	}
	for _, bad := range []string{"{", `{"version":9}`, `{"version":1,"sides":[],"lines":[{"from":0,"to":1}]}`, `{"version":1,"sides":[{}],"lines":[{"from":-1,"to":0}]}`} {
		if _, err := NewRecorder("Cilium", []byte(bad)); err == nil {
			t.Errorf("damaged notes were taken: %s", bad)
		}
	}
	if b, _ := Read(Mark(n, "id")); b.Cluster != "id" {
		t.Error("the notes don't say which cluster they are about")
	}
}

// relay answers like Hubble Relay.
func relay(t *testing.T, answer func(*hubble.GetFlowsRequest, func(*hubble.GetFlowsResponse)) error) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	s.RegisterService(&grpc.ServiceDesc{ServiceName: "observer.Observer", HandlerType: (*any)(nil), Streams: []grpc.StreamDesc{{StreamName: "GetFlows", ServerStreams: true,
		Handler: func(_ any, st grpc.ServerStream) error {
			q := &hubble.GetFlowsRequest{}
			if err := st.RecvMsg(q); err != nil {
				return err
			}
			return answer(q, func(r *hubble.GetFlowsResponse) { _ = st.SendMsg(r) })
		}}}}, nil)
	go func() { _ = s.Serve(l) }()
	t.Cleanup(s.Stop)
	return l.Addr().String()
}

func TestHubble(t *testing.T) {
	flowOf := func(verdict, reason int32, to *hubble.Endpoint, names ...string) *hubble.GetFlowsResponse {
		return &hubble.GetFlowsResponse{ResponseTypes: &hubble.GetFlowsResponse_Flow{Flow: &hubble.Flow{Time: timestamppb.New(day), Verdict: verdict, DropReasonDesc: reason,
			IP: &hubble.IP{Source: "10.0.0.1", Destination: "192.0.2.7"}, L4: &hubble.Layer4{Protocol: &hubble.Layer4_TCP{TCP: &hubble.Ports{SourcePort: 40000, DestinationPort: 443}}},
			Source: &hubble.Endpoint{Namespace: "shop", PodName: "web-5c8b95c47c-tmlxv", Labels: []string{"k8s:app=web", "k8s:io.cilium.k8s.policy.cluster=default", "k8s:io.kubernetes.pod.namespace=shop", "gen:io.cilium.k8s.named-ports=x"},
				Workloads: []*hubble.Workload{{Name: "web", Kind: "Deployment"}}},
			Destination: to, DestinationNames: names}}}
	}
	world := &hubble.Endpoint{Labels: []string{"cidr:192.0.2.0/24", "reserved:world"}}
	at := relay(t, func(q *hubble.GetFlowsRequest, send func(*hubble.GetFlowsResponse)) error {
		if !q.Follow || !q.Since.AsTime().Equal(day) || len(q.Whitelist) != 2 || len(q.FieldMask.GetPaths()) == 0 {
			t.Errorf("it asked for %v", q)
		}
		send(flowOf(1, 0, world, "api.example.com."))
		send(flowOf(2, 133, &hubble.Endpoint{Namespace: "shop", Labels: []string{"k8s:app=api"}}))
		send(flowOf(2, 130, world)) // not a rule
		send(flowOf(1, 0, &hubble.Endpoint{Labels: []string{"reserved:kube-apiserver", "reserved:remote-node"}}))
		send(&hubble.GetFlowsResponse{ResponseTypes: &hubble.GetFlowsResponse_LostEvents{LostEvents: &hubble.LostEvent{NumEventsLost: 7}}})
		for _, state := range []int32{nodeDown, nodeUp} {
			send(&hubble.GetFlowsResponse{ResponseTypes: &hubble.GetFlowsResponse_NodeStatus{NodeStatus: &hubble.NodeStatusEvent{StateChange: state, NodeNames: []string{"n2"}}}})
		}
		return errors.New("it stops")
	})
	var got []Report
	err := Hubble{Address: at}.Listen(t.Context(), day, func(r Report) { got = append(got, r) })
	if err == nil || !strings.Contains(err.Error(), "it stops") {
		t.Fatal(err)
	}
	if len(got) != 7 {
		t.Fatalf("got %d reports: %+v", len(got), got)
	}
	if f := got[1].Flow; f.From.Name != "web" || len(f.From.Labels) != 1 || f.To.Place != Outside || f.To.Address != "192.0.2.7" || f.To.Names[0] != "api.example.com." || f.Port != 443 || f.Refused {
		t.Errorf("got %+v", f)
	}
	if f := got[2].Flow; !f.Refused || f.To.Place != App || f.To.Labels["app"] != "api" {
		t.Errorf("got %+v", f)
	}
	if got[3].Flow.To.Place != Node || got[4].Lost != 7 || len(got[5].Deaf) != 1 || len(got[6].Deaf) != 0 || !got[6].Ears {
		t.Errorf("got %+v", got[3:])
	}
}

func TestWhisker(t *testing.T) {
	var asked []string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.String())
		_, _ = w.Write([]byte(`{"total":{"totalPages":1},"items":[
			{"end_time":"2026-12-01T12:00:00Z","action":"Allow","source_name":"web-5c8b95c47c-*","source_namespace":"shop","source_labels":"app=web | pod-template-hash=5c8b95c47c","dest_name":"PUBLIC NETWORK","dest_namespace":"-","protocol":"tcp","dest_port":443},
			{"end_time":"2026-12-01T12:00:00Z","action":"Deny","source_name":"bare","source_namespace":"shop","source_labels":"","dest_name":"api-*","dest_namespace":"shop","dest_labels":"app=api","protocol":"tcp","dest_port":8080},
			{"end_time":"2026-12-01T12:00:00Z","action":"Allow","source_name":"web-*","source_namespace":"shop","source_labels":"app=web","dest_name":"PRIVATE NETWORK","dest_namespace":"-","protocol":"udp","dest_port":53},
			{"end_time":"2026-12-01T12:00:00Z","action":"Allow","source_name":"web-*","source_namespace":"shop","dest_name":"pub","protocol":"icmp","dest_port":0}]}`))
	}))
	defer s.Close()
	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var got []Report
	err := Whisker{s.URL, time.Millisecond}.Listen(ctx, time.Now().Add(-24*time.Hour), func(r Report) {
		if got = append(got, r); len(got) >= 7 {
			stop()
		}
	})
	if !errors.Is(err, context.Canceled) && ctx.Err() == nil {
		t.Fatal(err)
	}
	if f := got[0].Flow; len(f.From.Labels) != 1 || f.From.Labels["app"] != "web" || f.To.Place != Outside || f.Refused {
		t.Errorf("got %+v", f)
	}
	if f := got[1].Flow; !f.Refused || f.From.Pod != "bare" || f.To.Labels["app"] != "api" {
		t.Errorf("got %+v", f)
	}
	if f := got[2].Flow; !f.UDP || f.To.Place != Unknown {
		t.Errorf("got %+v", f)
	}
	if x := got[3]; time.Since(x.From) > time.Hour || time.Since(x.From) < 57*time.Minute || time.Since(x.Upto) < 40*time.Second {
		t.Errorf("Calico only knows the last hour: %+v", x)
	}
	if !strings.HasPrefix(asked[0], "/whisker-backend/flows?startTimeGte=") {
		t.Errorf("it asked for %v", asked)
	}
}

// Calico answers with an error if someone asks for what comes from now on: its own "now" is the end.
func TestWhiskerFromNow(t *testing.T) {
	now := time.Now()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseInt(r.URL.Query().Get("startTimeGte"), 10, 64)
		if since >= time.Now().Add(-10*time.Second).Unix() { // its clock is behind
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		one := func(at time.Time, port int) string {
			return fmt.Sprintf(`{"end_time":%q,"action":"Deny","source_name":"a","source_namespace":"shop","dest_name":"b","dest_namespace":"shop","protocol":"tcp","dest_port":%d}`, at.Format(time.RFC3339), port)
		}
		_, _ = fmt.Fprintf(w, `{"items":[%s,%s]}`, one(now.Add(-30*time.Second), 1), one(now.Add(5*time.Second), 2))
	}))
	defer s.Close()
	l, err := Whisker{URL: s.URL}.list(t.Context(), now)
	if err != nil || len(l) != 1 || l[0].Port != 2 {
		t.Errorf("it should hear only what came after it started: %+v, %v", l, err)
	}
}

type memory struct {
	sync.Mutex
	b []byte
}

func (m *memory) Load(context.Context) ([]byte, error) { return m.b, nil }
func (m *memory) Save(_ context.Context, b []byte) error {
	m.Lock()
	defer m.Unlock()
	m.b = b
	return nil
}

type breaks struct{ calls int }

func (*breaks) Name() string { return "Cilium" }
func (s *breaks) Listen(ctx context.Context, since time.Time, tell func(Report)) error {
	s.calls++
	tell(Report{From: time.Now(), Upto: time.Now()})
	tell(flow(time.Now(), app("web"), app("api"), int32(8000+s.calls)))
	if s.calls < 3 {
		return errors.New("the relay restarts")
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestTriesAgain(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer stop()
	m, said := &memory{}, 0
	s := &breaks{}
	l := &Learner{Source: s, Keep: m, Every: time.Hour, Retry: time.Millisecond, Log: func(string) { said++ }}
	if err := l.Run(ctx); err != nil {
		t.Fatal(err)
	}
	b := &Book{}
	if err := json.Unmarshal(m.b, b); err != nil || len(b.Lines) != 3 || said != 2 {
		t.Errorf("%d lines, said %d times: %v", len(b.Lines), said, err)
	}
}

// A Learner without a Log must retry, not panic, when the network breaks.
func TestTriesAgainWithoutLog(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer stop()
	l := &Learner{Source: &breaks{}, Keep: &memory{}, Every: time.Hour, Retry: time.Millisecond}
	if err := l.Run(ctx); err != nil {
		t.Fatal(err)
	}
}

// A Learner with no Every or Retry set must still run: the retry loop
// needs a real delay and the ticker needs a real interval.
func TestLearnerDefaults(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer stop()
	l := &Learner{Source: &breaks{}, Keep: &memory{}}
	if err := l.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if l.Every != time.Minute || l.Retry != 15*time.Second {
		t.Errorf("defaults not applied: Every %s, Retry %s", l.Every, l.Retry)
	}
}
