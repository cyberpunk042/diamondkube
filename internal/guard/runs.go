package guard

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const (
	runsEvery = 2 * time.Second // how often we ask whether a job started
	runsFor   = 25 * time.Hour  // so that one that runs each day has its turn
	jobLabel  = "job-name"      // Kubernetes gives it to every pod of a job
)

func isJob(kind string) bool { return kind == "Job" || kind == "CronJob" }

// JobRun says how far we are with one Job or CronJob whose next run we wait for.
type JobRun struct {
	App      string `json:"app"`                // namespace/kind/name
	State    string `json:"state"`              // waiting, running, seen, missed or never
	Schedule string `json:"schedule,omitempty"` // when it runs, as the CronJob says it
	Text     string `json:"text"`
}

// The states of a JobRun.
const (
	runWaiting = "waiting" // it hasn't started since
	runRunning = "running" // it runs, and we look inside
	runSeen    = "seen"    // it finished, and we looked inside before
	runMissed  = "missed"  // it finished, and we couldn't look. We wait for the next one
	runNever   = "never"   // it won't run by itself
)

// Runs keeps what we saw inside jobs while they ran. Nobody can look inside a container that has finished.
type Runs struct {
	mu   sync.Mutex
	apps map[string]*jobSeen
	stop context.CancelFunc // nil if we don't wait
	end  time.Time
	turn int // counts how often someone began to wait
}

// jobSeen is what we know about one job.
type jobSeen struct {
	JobRun
	spec       string // of the app that we looked at. After a change, it proves nothing
	containers map[string]looked
}

// versionOf tells two versions of an app apart.
func versionOf(w Workload) string {
	b, _ := json.Marshal(w.Pod) // it came from JSON
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// of returns what we saw inside an app, if it's still the same app.
func (r *Runs) of(w Workload) map[string]looked {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if s := r.apps[w.id()]; s != nil && s.spec == versionOf(w) {
		return maps.Clone(s.containers)
	}
	return nil
}

// States lists every job that we wait for, or waited for. Until is empty if we don't wait any more.
func (r *Runs) States() (l []JobRun, until string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	l = []JobRun{}
	for _, k := range slices.Sorted(maps.Keys(r.apps)) {
		l = append(l, r.apps[k].JobRun)
	}
	if r.stop != nil {
		until = r.end.UTC().Format(time.RFC3339)
	}
	return l, until
}

// Stop ends the waiting. What we saw stays.
func (r *Runs) Stop() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stop != nil {
		r.stop()
		r.stop = nil
	}
}

// WaitForRuns looks inside these jobs, by namespace/kind/name, as soon as they run. It returns at once, and goes on
// until each was seen, or for a day. It never starts one: a job does real work.
func (c *Cluster) WaitForRuns(ctx context.Context, r *Runs, ids []string) error {
	ws, err := c.Workloads(ctx)
	if err != nil {
		return err
	}
	apps := map[string]*jobSeen{}
	found := map[string]Workload{}
	for _, w := range ws {
		if !isJob(w.Kind) || !slices.Contains(ids, w.id()) {
			continue
		}
		s := &jobSeen{JobRun: JobRun{App: w.id(), State: runWaiting, Text: "We haven't seen it run yet."}, spec: versionOf(w), containers: map[string]looked{}}
		if w.Kind == "CronJob" {
			x, err := c.kube.BatchV1().CronJobs(w.Namespace).Get(ctx, w.Name, metav1.GetOptions{})
			if err != nil {
				return fmt.Errorf("read %s: %w", appInWords(w.id()), err)
			}
			s.Schedule = x.Spec.Schedule
			if x.Spec.Suspend != nil && *x.Spec.Suspend {
				s.State, s.Text = runNever, "It's suspended, so it only runs if someone starts it."
			}
		}
		apps[w.id()], found[w.id()] = s, w
	}
	if len(apps) == 0 {
		return errors.New("none of these jobs is there any more")
	}
	r.Stop()
	background, stop := context.WithTimeout(context.WithoutCancel(ctx), runsFor)
	keep := map[string]*jobSeen{}
	r.mu.Lock()
	for id, s := range r.apps {
		if apps[id] == nil && s.State == runSeen {
			keep[id] = s
		}
	}
	maps.Copy(keep, apps)
	r.apps, r.stop, r.end = keep, stop, time.Now().Add(runsFor)
	r.turn++
	turn := r.turn
	r.mu.Unlock()
	go func() {
		defer func() {
			stop()
			r.mu.Lock()
			if r.turn == turn { // or else, someone already waits again
				r.stop = nil
			}
			r.mu.Unlock()
		}()
		c.waitForRuns(background, r, apps, found)
	}()
	return nil
}

// done tells whether we saw a run of each of these jobs.
func (r *Runs) done(apps map[string]*jobSeen) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range apps {
		if s.State != runSeen {
			return false
		}
	}
	return true
}

// waitForRuns asks for running pods of jobs, and follows each one that's ours until it ends.
func (c *Cluster) waitForRuns(ctx context.Context, r *Runs, apps map[string]*jobSeen, found map[string]Workload) {
	owners := map[types.UID]string{} // of a job, so that we ask for each job only once
	followed := map[types.UID]bool{}
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		// A cluster that doesn't answer for a moment is no reason to give up.
		l, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{LabelSelector: jobLabel, FieldSelector: "status.phase=" + string(corev1.PodRunning)})
		if err == nil {
			for _, p := range l.Items {
				job := ownerOf(p.OwnerReferences, "Job")
				if followed[p.UID] || job == nil {
					continue
				}
				id, known := owners[job.UID]
				if !known {
					if id, err = c.appOfJob(ctx, p.Namespace, job.Name); err != nil {
						continue // ask again next time
					}
					owners[job.UID] = id
				}
				w, ours := found[id]
				if followed[p.UID] = true; !ours {
					continue
				}
				wg.Go(func() { c.follow(ctx, r, apps[id], w, p) })
			}
		}
		if r.done(apps) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(runsEvery):
		}
	}
}

// ownerOf finds the owner of this kind. "kubectl create job --from" names one too.
func ownerOf(l []metav1.OwnerReference, kind string) *metav1.OwnerReference {
	i := slices.IndexFunc(l, func(o metav1.OwnerReference) bool { return o.Kind == kind && strings.HasPrefix(o.APIVersion, "batch/") })
	if i < 0 {
		return nil
	}
	return &l[i]
}

// appOfJob says which app a job belongs to: its CronJob, or itself.
func (c *Cluster) appOfJob(ctx context.Context, ns, name string) (string, error) {
	j, err := c.kube.BatchV1().Jobs(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return "", err
	}
	if o := ownerOf(j.OwnerReferences, "CronJob"); o != nil {
		return ns + "/CronJob/" + o.Name, nil
	}
	return ns + "/Job/" + name, nil
}

// follow looks inside one pod again and again until it ends, because a job often writes its files last.
func (c *Cluster) follow(ctx context.Context, r *Runs, s *jobSeen, w Workload, p corev1.Pod) {
	say := func(state, text string, args ...any) {
		r.mu.Lock()
		defer r.mu.Unlock()
		if s.State != runSeen { // a job can have several pods, and one is enough
			s.State, s.Text = state, fmt.Sprintf(text, args...)
		}
	}
	say(runRunning, "It runs now, and we look inside.")
	spec, err := podSpec(w)
	if err != nil {
		say(runMissed, "We couldn't read its settings.")
		return
	}
	began, looks, seen, why := time.Now(), 0, map[string]looked{}, "it finished before we could look inside"
	if p.Status.StartTime != nil {
		began = p.Status.StartTime.Time
	}
	pod := &p
	for alive(pod) {
		start, some := time.Now(), false
		for _, ct := range slices.Concat(spec.InitContainers, spec.Containers) {
			if !runs(pod, ct.Name) || imageIn(pod, ct.Name) != ct.Image {
				continue
			}
			x := c.lookInside(ctx, pod, ct)
			if x.ok {
				seen[ct.Name], some = seen[ct.Name].with(x), true
			} else if len(seen) == 0 && c.stillRuns(ctx, pod, ct.Name) {
				why = x.why
			}
		}
		if some {
			looks++
		}
		// Reading a large disk is work for the node, so rest much longer than it took.
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(max(runsEvery, 5*time.Since(start)), 5*time.Minute)):
		}
		if next, err := c.kube.CoreV1().Pods(p.Namespace).Get(ctx, p.Name, metav1.GetOptions{}); err == nil && next.UID == p.UID {
			pod = next
		} else if err != nil && ctx.Err() == nil && !apierrors.IsNotFound(err) {
			continue // we'll hear about it later
		} else {
			break
		}
	}
	took := lasted(endOf(pod).Sub(began))
	switch {
	case pod.Status.Phase == corev1.PodFailed:
		say(runMissed, "Its last run failed, so it may not have done all its work. We wait for the next one.")
		return
	case len(seen) == 0:
		say(runMissed, "It ran, but %s. We wait for the next run.", why)
		return
	}
	for name, x := range seen {
		x.run = fmt.Sprintf("We looked inside %s during a whole run, which took %s", times(looks), took)
		seen[name] = x
	}
	r.mu.Lock()
	for name, x := range seen {
		s.containers[name] = s.containers[name].with(x)
	}
	r.mu.Unlock()
	say(runSeen, "It ran for %s, and we looked inside %s.", took, times(looks))
}

// endOf returns when the last container of a pod finished, or now if nobody wrote that down.
func endOf(p *corev1.Pod) time.Time {
	var end time.Time
	for _, s := range p.Status.ContainerStatuses {
		if t := s.State.Terminated; t != nil && t.FinishedAt.After(end) {
			end = t.FinishedAt.Time
		}
	}
	if end.IsZero() {
		return time.Now()
	}
	return end
}

// lasted is span for something that may take only seconds.
func lasted(d time.Duration) string {
	if n := max(1, int(d.Seconds())); n < 120 {
		if n == 1 {
			return "1 second"
		}
		return fmt.Sprint(n, " seconds")
	}
	return span(d)
}

func times(n int) string {
	if n == 1 {
		return "once"
	}
	return fmt.Sprint(n, " times")
}

// with adds a later look into the same container. A file that it deleted since still needs a place.
func (a looked) with(b looked) looked {
	for _, x := range a.folders {
		if !slices.Contains(b.folders, x) {
			b.folders = append(b.folders, x)
		}
	}
	for _, x := range a.stuck {
		if !slices.Contains(b.stuck, x) {
			b.stuck = append(b.stuck, x)
		}
	}
	slices.Sort(b.folders)
	slices.Sort(b.stuck)
	b.lowPort = a.lowPort || b.lowPort
	return b
}

func alive(p *corev1.Pod) bool {
	return p.Status.Phase == corev1.PodRunning || p.Status.Phase == corev1.PodPending
}

// runs tells whether one container of a pod runs at this moment.
func runs(p *corev1.Pod, container string) bool {
	return slices.ContainsFunc(slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses), func(s corev1.ContainerStatus) bool {
		return s.Name == container && s.State.Running != nil
	})
}

// stillRuns asks again, to tell "it has no tools" from "it finished while we looked".
func (c *Cluster) stillRuns(ctx context.Context, pod *corev1.Pod, container string) bool {
	p, err := c.kube.CoreV1().Pods(pod.Namespace).Get(ctx, pod.Name, metav1.GetOptions{})
	return err == nil && p.UID == pod.UID && runs(p, container)
}

// lastRun finds the newest pod of a Job or CronJob: one that runs, or else the last that finished well. It goes by
// who owns a pod, because a job's own labels are often empty.
func (c *Cluster) lastRun(ctx context.Context, w Workload) (*corev1.Pod, error) {
	jobs := map[string]bool{w.Name: true}
	if w.Kind == "CronJob" {
		l, err := c.kube.BatchV1().Jobs(w.Namespace).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		jobs = map[string]bool{}
		for _, j := range l.Items {
			if o := ownerOf(j.OwnerReferences, "CronJob"); o != nil && o.Name == w.Name {
				jobs[j.Name] = true
			}
		}
	}
	l, err := c.kube.CoreV1().Pods(w.Namespace).List(ctx, metav1.ListOptions{LabelSelector: jobLabel})
	if err != nil {
		return nil, err
	}
	mine := slices.DeleteFunc(l.Items, func(p corev1.Pod) bool {
		o := ownerOf(p.OwnerReferences, "Job")
		return o == nil || !jobs[o.Name] || p.Status.Phase != corev1.PodRunning && p.Status.Phase != corev1.PodSucceeded
	})
	if len(mine) == 0 {
		return nil, nil
	}
	rank := func(p corev1.Pod) int {
		if p.Status.Phase == corev1.PodRunning {
			return 1
		}
		return 0
	}
	best := slices.MaxFunc(mine, func(a, b corev1.Pod) int {
		return cmp.Or(rank(a)-rank(b), a.CreationTimestamp.Compare(b.CreationTimestamp.Time))
	})
	return &best, nil
}
