package guard

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cyberpunk042/diamondkube/internal/traffic"
)

// Who can say that a connection was refused? Cilium and Calico report it for network rules. The proxies of
// Istio and Linkerd write it into their logs. Other networks keep it to themselves.

const (
	maxKnocks  = 5000            // reports between two looks
	maxMeshed  = 300             // pods whose Linkerd proxy is read
	proxyLog   = int64(16 << 20) // of one of Istio's proxies, for each look
	linkerdLog = int64(1 << 20)  // the same for Linkerd, which has one in each pod
	ztunnelPod = "app=ztunnel"   // Istio's proxy on each node
	sidecarOf  = "linkerd-proxy" // Linkerd's container
	deniedText = "denied"        // what both of Linkerd's lines say
	earlyText  = "policy rejection"
	lateText   = "policy change" // a connection that a new rule ended
)

// knock is one refused connection, as it was reported. Its sides may only have an address yet.
type knock struct {
	at       time.Time
	from, to traffic.Side
	port     int32
	udp      bool
	by       string
}

// knocks collects what a network reports, until the watcher looks at it.
type knocks struct {
	mu    sync.Mutex
	l     []knock
	began time.Time // when it was first asked to listen
	upto  time.Time
	hears string // the network that it hears now
}

// tell takes one report. After too many, the rest is dropped: they would only count up.
func (k *knocks) tell(name string, r traffic.Report) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.hears = name
	if r.Upto.After(k.upto) {
		k.upto = r.Upto
	}
	if f := r.Flow; f != nil && f.Refused && len(k.l) < maxKnocks {
		k.l = append(k.l, knock{at: f.At, from: f.From, to: f.To, port: f.Port, udp: f.UDP, by: name})
	}
}

// take returns what came since the last time.
func (k *knocks) take() (l []knock, hears string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	l, k.l = k.l, nil
	return l, k.hears
}

// since tells where to go on after an interruption. What was refused before the watcher started isn't news.
// It gives the same start again until something was heard, so what's refused in between isn't lost.
func (k *knocks) since() time.Time {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.began.IsZero() {
		k.began = time.Now()
	}
	return cmp.Or(k.upto, k.began)
}

// silent notes that nothing can be heard right now.
func (k *knocks) silent() {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.hears = ""
}

// HearInside finds what reports refused connections, for the watcher in the cluster. Nothing means that this
// network has nothing that a program in the cluster may listen to.
func HearInside(context.Context) (traffic.Source, error) {
	if at := os.Getenv(RelayVariable); at != "" {
		return traffic.Hubble{Address: at, Refused: true}, nil
	}
	return nil, nil
}

// HearOutside is the same for a watcher on this computer. It uses the person's own rights, so Calico works too.
func (c *Cluster) HearOutside(ctx context.Context) (traffic.Source, error) {
	e, err := c.ear(ctx)
	if err != nil || e.service == nil {
		return nil, err
	}
	return &forwarded{c, e.service, e.network, true}, nil
}

// hear listens for as long as the watcher runs, and tries again when it breaks.
func (w *Watcher) hear(ctx context.Context) {
	said := ""
	for ctx.Err() == nil {
		s, err := w.Hear(ctx)
		if err == nil && s != nil {
			since := w.heard.since()
			err = s.Listen(ctx, since, func(r traffic.Report) { w.heard.tell(s.Name(), r) })
		}
		w.heard.silent()
		if ctx.Err() != nil {
			return
		}
		pause := 15 * time.Second
		if err != nil && err.Error() != said {
			said = err.Error()
			w.Log("Can't hear refused connections now: " + said)
		} else if err == nil && s == nil {
			pause = 15 * time.Minute // it may be turned on later
		}
		select {
		case <-ctx.Done():
		case <-time.After(pause):
		}
	}
}

// denied looks at what was refused since the last time: by the network, and by Istio's rules. The proxies of
// Linkerd are many, so only a full look reads them.
func (w *Watcher) denied(ctx context.Context, full bool) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	now := time.Now()
	l, hears := w.heard.take()
	ears := map[string]bool{hears: true}
	add := func(name string, on bool, more []knock, err error) {
		if err != nil && ctx.Err() == nil {
			w.Log("Can't read what " + name + " refused: " + err.Error())
		}
		ears[name], l = on, append(l, more...)
	}
	on, more, err := w.Cluster.ztunnelRefused(ctx, w.read("Istio", now))
	add("Istio", on, more, err)
	if full {
		on, more, err = w.Cluster.linkerdRefused(ctx, w.read("Linkerd", now))
		add("Linkerd", on, more, err)
	} else {
		ears["Linkerd"] = slices.Contains(w.notes.Ears, "Linkerd")
	}
	w.notes.Ears = nil
	for _, e := range slices.Sorted(maps.Keys(ears)) {
		if e != "" && ears[e] {
			w.notes.Ears = append(w.notes.Ears, e)
		}
	}
	if len(l) == 0 {
		return
	}
	if w.Tested != nil {
		from, to := w.Tested(ctx)
		l = slices.DeleteFunc(l, func(k knock) bool { return !k.at.Before(from) && !k.at.After(to) })
	}
	book, err := w.Cluster.phonebook(ctx)
	if err != nil {
		if ctx.Err() == nil {
			w.Log("Can't find the apps behind refused connections: " + err.Error())
		}
		return
	}
	w.notes.knocked(now, book.of(l))
}

// read returns since when a log wasn't read, and notes that it's read now.
func (w *Watcher) read(name string, now time.Time) time.Time {
	since := cmp.Or(w.reads[name], now.Add(-w.Quick))
	w.reads[name] = now
	return since
}

var (
	ztunnelFrom = regexp.MustCompile(`src\.addr"?[=:] ?"?([^\s",]+)`)
	ztunnelTo   = regexp.MustCompile(`dst\.addr"?[=:] ?"?([^\s",]+)`)
	ztunnelIn   = regexp.MustCompile(`dst\.hbone_addr"?[=:] ?"?([^\s",]+)`) // the real place, if it came through a tunnel
	linkerdFrom = regexp.MustCompile(`client(?:\.ip)?=([0-9a-fA-F.:\[\]]+)`)
	linkerdTo   = regexp.MustCompile(`server\{port=(\d+)`)
	colors      = regexp.MustCompile("\x1b\\[[0-9;]*m")
)

// readZtunnel reads one line of Istio's proxy on a node. It writes one for each connection. Both ends write
// about a refusal, and only the end that refused it knows why.
func readZtunnel(line string) (k knock, ok bool) {
	if !strings.Contains(line, earlyText) && !strings.Contains(line, lateText) {
		return k, false
	}
	from, to := ztunnelFrom.FindStringSubmatch(line), ztunnelTo.FindStringSubmatch(line)
	if in := ztunnelIn.FindStringSubmatch(line); in != nil {
		to = in
	}
	if from == nil || to == nil {
		return k, false
	}
	a, err1 := netip.ParseAddrPort(from[1])
	b, err2 := netip.ParseAddrPort(to[1])
	if err1 != nil || err2 != nil {
		return k, false
	}
	return knock{from: traffic.Side{Address: a.Addr().Unmap().String()}, to: traffic.Side{Address: b.Addr().Unmap().String()}, port: int32(b.Port()), by: "Istio"}, true
}

// readLinkerd reads one line of Linkerd's proxy next to an app.
func readLinkerd(line string) (from string, port int32, ok bool) {
	line = colors.ReplaceAllString(line, "")
	at := strings.Index(line, " "+deniedText)
	if at < 0 || !strings.Contains(line, "policy") {
		return "", 0, false
	}
	m, p := linkerdFrom.FindStringSubmatch(line[at:]), linkerdTo.FindStringSubmatch(line)
	if m == nil {
		return "", 0, false
	}
	ip, err := netip.ParseAddr(m[1])
	if err != nil {
		ap, err := netip.ParseAddrPort(m[1])
		if err != nil {
			return "", 0, false
		}
		ip = ap.Addr()
	}
	if p != nil {
		n, _ := strconv.ParseInt(p[1], 10, 32)
		port = int32(n)
	}
	return ip.Unmap().String(), port, true
}

// lines reads a part of a pod's log, line by line, with the time that Kubernetes noted. It never holds all of it.
func (c *Cluster) lines(ctx context.Context, p *corev1.Pod, container string, since time.Time, most int64, tell func(at time.Time, line string)) error {
	s := metav1.NewTime(since)
	r, err := c.kube.CoreV1().Pods(p.Namespace).GetLogs(p.Name, &corev1.PodLogOptions{Container: container, SinceTime: &s, Timestamps: true, LimitBytes: &most}).Stream(ctx)
	if err != nil {
		return fmt.Errorf("read the log of %s: %w", p.Name, err)
	}
	defer r.Close()
	b := bufio.NewReaderSize(r, 64<<10)
	for {
		line, long, err := b.ReadLine()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		stamp, text, ok := strings.Cut(string(line), " ")
		for long && err == nil { // the rest of a line that's too long to matter
			_, long, err = b.ReadLine()
		}
		// Kubernetes only knows whole seconds for the start, so it repeats some lines.
		if at, err := time.Parse(time.RFC3339Nano, stamp); ok && err == nil && at.After(since) {
			tell(at, text)
		}
	}
}

// ztunnelRefused reads what Istio's rules refused in ambient mode. on is false if Istio doesn't run that way here.
func (c *Cluster) ztunnelRefused(ctx context.Context, since time.Time) (on bool, out []knock, err error) {
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{LabelSelector: ztunnelPod, FieldSelector: "status.phase=Running"})
	if err != nil {
		return false, nil, err
	}
	for i := range pods.Items {
		err = cmp.Or(err, c.lines(ctx, &pods.Items[i], "", since, proxyLog, func(at time.Time, line string) {
			if k, ok := readZtunnel(line); ok && len(out) < maxKnocks {
				k.at = at
				out = append(out, k)
			}
		}))
		on = true
	}
	return on, out, err
}

// linkerdRefused reads what Linkerd's rules refused. Each app has a proxy of its own, which says so.
func (c *Cluster) linkerdRefused(ctx context.Context, since time.Time) (on bool, out []knock, err error) {
	if !c.serves(serverGVR) {
		return false, nil, nil
	}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{LabelSelector: "linkerd.io/control-plane-ns", FieldSelector: "status.phase=Running"})
	if err != nil {
		return false, nil, err
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 5)
	for i := range pods.Items[:min(len(pods.Items), maxMeshed)] {
		p := &pods.Items[i]
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			e := c.lines(ctx, p, sidecarOf, since, linkerdLog, func(at time.Time, line string) {
				from, port, ok := readLinkerd(line)
				mu.Lock()
				defer mu.Unlock()
				if ok && len(out) < maxKnocks {
					out = append(out, knock{at: at, from: traffic.Side{Address: from}, to: traffic.Side{Address: p.Status.PodIP}, port: port, by: "Linkerd"})
				}
			})
			mu.Lock()
			defer mu.Unlock()
			on, err = true, cmp.Or(err, e)
		})
	}
	wg.Wait()
	return on, out, err
}
