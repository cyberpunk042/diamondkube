package guard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	authv1 "k8s.io/api/authorization/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
	coordinationclient "k8s.io/client-go/kubernetes/typed/coordination/v1"
	clienttesting "k8s.io/client-go/testing"
)

// leaseTestAPI models the atomic name reservation and delete preconditions of the API server.
// Ordinary client-go fakes do not assign identities or enforce those preconditions. Each
// client below is independent but all share this simulated API state.
type leaseTestAPI struct {
	mu      sync.Mutex
	current *coordinationv1.Lease
	serial  int
	journal journalTestStore
}

func (s *leaseTestAPI) client(objects ...runtime.Object) *kubefake.Clientset {
	kube := kubefake.NewClientset(objects...)
	kube.PrependReactor("create", "selfsubjectaccessreviews", func(a clienttesting.Action) (bool, runtime.Object, error) {
		r := a.(clienttesting.CreateAction).GetObject().(*authv1.SelfSubjectAccessReview).DeepCopy()
		r.Status.Allowed = true
		return true, r, nil
	})
	kube.PrependReactor("create", "leases", s.create)
	kube.PrependReactor("get", "leases", s.get)
	kube.PrependReactor("delete", "leases", s.delete)
	kube.PrependReactor("create", "configmaps", s.journal.create)
	kube.PrependReactor("get", "configmaps", s.journal.get)
	return kube
}

func (s *leaseTestAPI) create(a clienttesting.Action) (bool, runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := a.(clienttesting.CreateAction).GetObject().(*coordinationv1.Lease).DeepCopy()
	if a.GetNamespace() != mutationLeaseNamespace || m.Namespace != mutationLeaseNamespace || m.Name != mutationLeaseName {
		return true, nil, errors.New("wrong lease location")
	}
	if s.current != nil {
		return true, nil, apierrors.NewAlreadyExists(coordinationv1.Resource("leases"), m.Name)
	}
	s.serial++
	m.UID = types.UID(fmt.Sprintf("lease-%d", s.serial))
	m.ResourceVersion = fmt.Sprint(s.serial)
	s.current = m
	return true, m.DeepCopy(), nil
}

func (s *leaseTestAPI) get(a clienttesting.Action) (bool, runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil {
		return true, nil, apierrors.NewNotFound(coordinationv1.Resource("leases"), a.(clienttesting.GetAction).GetName())
	}
	return true, s.current.DeepCopy(), nil
}

func (s *leaseTestAPI) delete(a clienttesting.Action) (bool, runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	action := a.(clienttesting.DeleteAction)
	if s.current == nil {
		return true, nil, apierrors.NewNotFound(coordinationv1.Resource("leases"), action.GetName())
	}
	p := action.GetDeleteOptions().Preconditions
	if action.GetNamespace() != mutationLeaseNamespace || action.GetName() != mutationLeaseName ||
		p == nil || p.UID == nil || p.ResourceVersion == nil ||
		*p.UID != s.current.UID || *p.ResourceVersion != s.current.ResourceVersion {
		return true, nil, apierrors.NewConflict(coordinationv1.Resource("leases"), action.GetName(), errors.New("lease identity changed"))
	}
	s.current = nil
	return true, nil, nil
}

// leaseDeleteProbe verifies that release really uses a detached, bounded context, rather
// than relying on the fake client's ignoring cancellation.
type leaseDeleteProbe struct {
	coordinationclient.LeaseInterface
	checked bool
}

func (p *leaseDeleteProbe) Delete(ctx context.Context, name string, opts metav1.DeleteOptions) error {
	p.checked = true
	deadline, ok := ctx.Deadline()
	if err := ctx.Err(); err != nil || !ok || time.Until(deadline) > mutationLeaseTimeout {
		return fmt.Errorf("release context was cancelled or unbounded: %v", err)
	}
	return p.LeaseInterface.Delete(ctx, name, opts)
}

// Two independently constructed clients must compete using the server, not a local mutex.
func TestMutationLeaseContention(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	kubes := []*kubefake.Clientset{server.client(), server.client()}
	type result struct {
		lease *MutationLease
		err   error
	}
	begin := make(chan struct{})
	results := make(chan result, len(kubes))
	for _, kube := range kubes {
		go func() {
			c := &Cluster{kube: kube}
			<-begin
			l, err := c.AcquireMutationLease(t.Context())
			results <- result{l, err}
		}()
	}
	close(begin)
	var winner *MutationLease
	busy := 0
	for range kubes {
		r := <-results
		switch {
		case r.err == nil && r.lease != nil:
			if winner != nil {
				t.Fatal("two clients acquired the same lock")
			}
			winner = r.lease
		case errors.Is(r.err, ErrBusy) && r.lease == nil && apierrors.IsAlreadyExists(r.err):
			busy++
		default:
			t.Fatalf("unexpected acquisition: %v, %v", r.lease, r.err)
		}
	}
	if winner == nil || busy != 1 {
		t.Fatalf("winner %v, busy %d", winner, busy)
	}
	holders := map[string]bool{}
	for _, kube := range kubes {
		actions := kube.Actions()
		if len(actions) != 3 || !actions[2].Matches("create", "leases") {
			t.Fatalf("acquisition did not issue exactly two reviews and one Create: %v", actions)
		}
		m := actions[2].(clienttesting.CreateAction).GetObject().(*coordinationv1.Lease)
		if m.Spec.HolderIdentity == nil || *m.Spec.HolderIdentity == "" || m.Spec.AcquireTime == nil ||
			m.Spec.LeaseDurationSeconds != nil || m.Spec.RenewTime != nil || m.Labels[managedByLabel] != managedBy {
			t.Fatalf("unexpected lock specification: %+v", m)
		}
		holders[*m.Spec.HolderIdentity] = true
	}
	if len(holders) != 2 {
		t.Fatal("acquisition attempts reused a holder identity")
	}
	if server.current == nil || *server.current.Spec.HolderIdentity != winner.holder {
		t.Fatal("losing client changed the winner's lock")
	}
	probe := &leaseDeleteProbe{LeaseInterface: winner.client}
	winner.client = probe
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := winner.Release(ctx); err != nil || !probe.checked {
		t.Fatalf("release after cancellation: %v", err)
	}
	if server.current != nil {
		t.Fatal("lock not deleted")
	}
	next, err := (&Cluster{kube: server.client()}).AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if next.holder == winner.holder || next.uid == winner.uid {
		t.Fatal("new owner reused the previous identity")
	}
	if err := winner.Release(t.Context()); !apierrors.IsConflict(err) {
		t.Fatalf("old receipt deleted a new lock: %v", err)
	}
	if err := next.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
}

// A changed or replaced Lease must survive a release attempted with the old receipt.
func TestMutationLeaseReleasePreconditions(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"modified", "replaced", "missing"} {
		t.Run(scenario, func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			c := &Cluster{kube: kube}
			l, err := c.AcquireMutationLease(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "modified":
				server.current.ResourceVersion = "updated"
			case "replaced":
				server.current.UID = "replacement"
			case "missing":
				server.current = nil
			}
			if err := l.Release(t.Context()); err == nil ||
				(scenario == "missing" && !apierrors.IsNotFound(err)) ||
				(scenario != "missing" && !apierrors.IsConflict(err)) {
				t.Fatalf("release did not report changed identity: %v", err)
			}
			if scenario != "missing" && server.current == nil {
				t.Fatal("another lease was deleted")
			}
			actions := kube.Actions()
			if len(actions) != 4 || !actions[3].Matches("delete", "leases") {
				t.Errorf("release retried or tried another operation: %v", actions)
			}
		})
	}
}

// A lock may already exist, even without our label or with an ancient acquisition time.
// The primitive never takes it over or cleans it up.
func TestMutationLeaseLeavesExistingObjectAlone(t *testing.T) {
	t.Parallel()
	old := metav1.NewMicroTime(time.Unix(0, 0))
	holder := "other-writer"
	duration := int32(1)
	server := &leaseTestAPI{current: &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{Namespace: mutationLeaseNamespace, Name: mutationLeaseName, UID: "older", ResourceVersion: "1"},
		Spec:       coordinationv1.LeaseSpec{HolderIdentity: &holder, AcquireTime: &old, LeaseDurationSeconds: &duration},
	}}
	kube := server.client()
	if l, err := (&Cluster{kube: kube}).AcquireMutationLease(t.Context()); !errors.Is(err, ErrBusy) || l != nil {
		t.Fatalf("existing lease was not respected: %v, %v", l, err)
	}
	if actions := kube.Actions(); len(actions) != 3 || !actions[2].Matches("create", "leases") {
		t.Fatalf("existing lock was touched: %v", actions)
	}
	if server.current == nil || server.current.UID != "older" || *server.current.Spec.HolderIdentity != holder {
		t.Fatal("existing lease changed")
	}
}

// Permission denial and uncertain Create responses must never grant a mutation receipt.
func TestMutationLeaseAcquireFailures(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"forbidden", "transport error", "response lost", "invalid response", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			failure := errors.New("connection lost")
			kube.PrependReactor("create", "leases", func(a clienttesting.Action) (bool, runtime.Object, error) {
				switch scenario {
				case "forbidden":
					return true, nil, apierrors.NewForbidden(coordinationv1.Resource("leases"), mutationLeaseName, failure)
				case "response lost", "invalid response":
					_, obj, err := server.create(a)
					if err != nil {
						return true, nil, err
					}
					if scenario == "response lost" {
						return true, nil, failure
					}
					obj.(*coordinationv1.Lease).UID = ""
					return true, obj, nil
				default:
					return true, nil, failure
				}
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if scenario == "cancelled" {
				cancel()
			}
			l, err := (&Cluster{kube: kube}).AcquireMutationLease(ctx)
			if l != nil || err == nil || errors.Is(err, ErrBusy) {
				t.Fatalf("failed acquisition was accepted or mistaken for contention: %v, %v", l, err)
			}
			switch scenario {
			case "cancelled":
				if !errors.Is(err, context.Canceled) || len(kube.Actions()) != 0 {
					t.Errorf("cancelled acquisition reached the API: %v", err)
				}
			case "forbidden":
				if !apierrors.IsForbidden(err) {
					t.Errorf("permission failure lost: %v", err)
				}
			default:
				if !strings.Contains(err.Error(), "unconfirmed") {
					t.Errorf("acquisition uncertainty was not reported: %v", err)
				}
				if scenario != "invalid response" && !errors.Is(err, failure) {
					t.Errorf("underlying failure lost: %v", err)
				}
			}
			wantRetained := scenario == "response lost" || scenario == "invalid response"
			if (server.current != nil) != wantRetained {
				t.Fatalf("unexpected lock state: %v", server.current)
			}
			if wantRetained && !strings.Contains(err.Error(), *server.current.Spec.HolderIdentity) {
				t.Errorf("uncertain holder identity missing: %v", err)
			}
			for _, a := range kube.Actions() {
				if !a.Matches("create", "leases") && !a.Matches("create", "selfsubjectaccessreviews") {
					t.Errorf("failed acquisition attempted cleanup: %v", a)
				}
			}
		})
	}
}

// Failure to release a confirmed lock is explicit; no fallback deletion is attempted.
func TestMutationLeaseReleaseFailure(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	kube := server.client()
	l, err := (&Cluster{kube: kube}).AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	kube.PrependReactor("delete", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(coordinationv1.Resource("leases"), mutationLeaseName, errors.New("denied"))
	})
	if err := l.Release(t.Context()); !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), l.holder) {
		t.Errorf("release failure lost: %v", err)
	}
	if server.current == nil || len(kube.Actions()) != 4 {
		t.Error("failed release tried to remove the lock another way")
	}
	if err := (&MutationLease{}).Release(t.Context()); err == nil {
		t.Error("invalid receipt was accepted")
	}
}

// Fixed names coordinate within a cluster, not across independent Kubernetes clusters.
func TestMutationLeaseIndependentClusters(t *testing.T) {
	t.Parallel()
	a, b := &leaseTestAPI{}, &leaseTestAPI{}
	for _, server := range []*leaseTestAPI{a, b} {
		l, err := (&Cluster{kube: server.client()}).AcquireMutationLease(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := l.Release(t.Context()); err != nil {
				t.Error(err)
			}
		}()
	}
	if a.current == nil || b.current == nil {
		t.Fatal("independent clusters did not both acquire a lock")
	}
}

func TestMutationLifecycleReleaseFailure(t *testing.T) {
	t.Parallel()
	failure := errors.New("operation failed")
	releaseFailure := errors.New("delete failed")
	for _, cause := range []error{nil, failure} {
		server := &leaseTestAPI{}
		kube := server.client()
		kube.PrependReactor("delete", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, releaseFailure
		})
		c := &Cluster{kube: kube}
		var session *Mutation
		err := c.WithMutation(t.Context(), func(m *Mutation) error {
			session = m
			if server.current == nil {
				t.Error("callback started without a lease")
			}
			other := &Cluster{kube: server.client()}
			if err := other.WithMutation(t.Context(), func(*Mutation) error {
				t.Error("contending callback ran")
				return nil
			}); !errors.Is(err, ErrBusy) {
				t.Errorf("contention: %v", err)
			}
			return cause
		})
		var release *MutationReleaseError
		if !errors.As(err, &release) || release.Completed != (cause == nil) || !errors.Is(err, releaseFailure) {
			t.Fatalf("wrong release result: %v", err)
		}
		if cause != nil && !errors.Is(err, cause) {
			t.Fatalf("operation error lost: %v", err)
		}
		if server.current == nil {
			t.Fatal("unconfirmed release deleted the lease")
		}
		if err := session.RemoveAll(t.Context()); err == nil {
			t.Fatal("expired mutation session was usable")
		}
		if err := c.beginMutation(t.Context()); err != nil {
			t.Fatalf("local guard leaked: %v", err)
		}
		c.mutation.Unlock()
	}
}

func TestMutationLifecycleAcquisitionFailure(t *testing.T) {
	t.Parallel()
	kube := (&leaseTestAPI{}).client()
	failure := errors.New("create failed")
	kube.PrependReactor("create", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, failure
	})
	c := &Cluster{kube: kube}
	err := c.WithMutation(t.Context(), func(*Mutation) error {
		t.Error("unconfirmed acquisition allowed the callback")
		return nil
	})
	if !errors.Is(err, failure) || len(kube.Actions()) != 6 {
		t.Fatalf("acquisition: %v, actions: %v", err, kube.Actions())
	}
	if err := c.beginMutation(t.Context()); err != nil {
		t.Fatalf("local guard leaked: %v", err)
	}
	c.mutation.Unlock()
}

func TestMutationLeasePermissionPreflight(t *testing.T) {
	t.Parallel()
	failure := errors.New("review unavailable")
	for _, tc := range []struct {
		name   string
		verb   string
		status authv1.SubjectAccessReviewStatus
		err    error
	}{
		{name: "allowed"},
		{name: "create denied", verb: "create", status: authv1.SubjectAccessReviewStatus{Denied: true}},
		{name: "delete denied", verb: "delete", status: authv1.SubjectAccessReviewStatus{Denied: true}},
		{name: "no opinion", verb: "delete"},
		{name: "evaluation error", verb: "delete", status: authv1.SubjectAccessReviewStatus{Allowed: true, EvaluationError: "authorizer failed"}},
		{name: "contradictory", verb: "delete", status: authv1.SubjectAccessReviewStatus{Allowed: true, Denied: true}},
		{name: "review failure", verb: "delete", err: failure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			var reviews []string
			kube.PrependReactor("create", "selfsubjectaccessreviews", func(a clienttesting.Action) (bool, runtime.Object, error) {
				r := a.(clienttesting.CreateAction).GetObject().(*authv1.SelfSubjectAccessReview).DeepCopy()
				attr := r.Spec.ResourceAttributes
				// Journal scope is tested separately; exercise Lease authorization here.
				if attr != nil && (attr.Resource == "configmaps" || attr.Verb == "get") {
					r.Status.Allowed = true
					return true, r, nil
				}
				if attr == nil || attr.Namespace != mutationLeaseNamespace || attr.Group != "coordination.k8s.io" ||
					attr.Version != "v1" || attr.Resource != "leases" {
					t.Fatalf("wrong authorization scope: %+v", attr)
				}
				wantName := ""
				if attr.Verb == "delete" {
					wantName = mutationLeaseName
				}
				if attr.Name != wantName {
					t.Errorf("%s authorization name = %q, want %q", attr.Verb, attr.Name, wantName)
				}
				reviews = append(reviews, attr.Verb)
				r.Status.Allowed = true
				if attr.Verb == tc.verb {
					r.Status = tc.status
					return true, r, tc.err
				}
				return true, r, nil
			})
			c := &Cluster{kube: kube}
			called := false
			err := c.WithMutation(t.Context(), func(*Mutation) error {
				called = true
				return nil
			})
			if tc.verb == "" {
				if err != nil || !called || server.current != nil {
					t.Fatalf("authorized operation: %v, called %v, lock %v", err, called, server.current)
				}
			} else {
				if err == nil || called || server.current != nil || !strings.Contains(err.Error(), tc.verb) {
					t.Fatalf("unconfirmed permission allowed mutation: %v, called %v, lock %v", err, called, server.current)
				}
				if tc.err != nil && !errors.Is(err, tc.err) {
					t.Errorf("review error lost: %v", err)
				}
				for _, a := range kube.Actions() {
					if !a.Matches("create", "selfsubjectaccessreviews") {
						t.Errorf("failed preflight reached a mutation: %v", a)
					}
				}
			}
			want := "create,delete"
			if tc.verb == "create" {
				want = "create"
			}
			if strings.Join(reviews, ",") != want {
				t.Errorf("review order = %v, want %s", reviews, want)
			}
			if err := c.beginMutation(t.Context()); err != nil {
				t.Fatalf("local guard leaked: %v", err)
			}
			c.mutation.Unlock()
		})
	}
}

func TestMutationLeasePermissionCancellation(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	kube := server.client()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	kube.PrependReactor("create", "selfsubjectaccessreviews", func(a clienttesting.Action) (bool, runtime.Object, error) {
		r := a.(clienttesting.CreateAction).GetObject().(*authv1.SelfSubjectAccessReview).DeepCopy()
		r.Status.Allowed = true
		cancel()
		return true, r, nil
	})
	c := &Cluster{kube: kube}
	if l, err := c.AcquireMutationLease(ctx); l != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled review allowed acquisition: %v, %v", l, err)
	}
	if len(kube.Actions()) != 1 || server.current != nil {
		t.Fatalf("cancelled review touched the Lease: %v", kube.Actions())
	}
}

func TestInspectMutationLease(t *testing.T) {
	t.Parallel()
	assertReadOnly := func(t *testing.T, kube *kubefake.Clientset, want int) {
		t.Helper()
		actions := kube.Actions()
		if len(actions) != want {
			t.Fatalf("actions = %d (%v), want %d", len(actions), actions, want)
		}
		for _, a := range actions {
			if !a.Matches("get", "leases") {
				t.Fatalf("inspection issued non-read action: %v", a)
			}
		}
	}

	t.Run("absent", func(t *testing.T) {
		kube := (&leaseTestAPI{}).client()
		info, err := (&Cluster{kube: kube}).InspectMutationLease(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if info.Exists || info.Namespace != mutationLeaseNamespace || info.Name != mutationLeaseName {
			t.Fatalf("unexpected absent info: %+v", info)
		}
		assertReadOnly(t, kube, 1)
	})

	t.Run("held by us", func(t *testing.T) {
		server := &leaseTestAPI{}
		kube := server.client()
		c := &Cluster{kube: kube}
		lease, err := c.AcquireMutationLease(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		reader := server.client()
		info, err := (&Cluster{kube: reader}).InspectMutationLease(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !info.Exists || info.Holder != lease.holder || info.UID != string(lease.uid) ||
			info.ResourceVersion != lease.version || info.ManagedBy != managedBy || !info.ManagedByUs ||
			info.Terminating || info.HasExpiry || info.AcquireTime == nil || info.Age == "" {
			t.Fatalf("unexpected held info: %+v", info)
		}
		assertReadOnly(t, reader, 1)
		if err := lease.Release(t.Context()); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("foreign terminating expiring and future time", func(t *testing.T) {
		future := metav1.NewMicroTime(time.Now().Add(5 * time.Minute).UTC())
		deleted := metav1.NewTime(time.Now().UTC())
		holder := "other-writer"
		dur := int32(30)
		server := &leaseTestAPI{current: &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace:         mutationLeaseNamespace,
				Name:              mutationLeaseName,
				UID:               "foreign-uid",
				ResourceVersion:   "7",
				DeletionTimestamp: &deleted,
				Labels:            map[string]string{managedByLabel: "other"},
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       &holder,
				AcquireTime:          &future,
				LeaseDurationSeconds: &dur,
			},
		}}
		reader := server.client()
		info, err := (&Cluster{kube: reader}).InspectMutationLease(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !info.Exists || info.Holder != holder || info.ManagedBy != "other" || info.ManagedByUs ||
			!info.Terminating || !info.HasExpiry || info.Age != "0s" || info.UID != "foreign-uid" || info.ResourceVersion != "7" {
			t.Fatalf("unexpected foreign info: %+v", info)
		}
		assertReadOnly(t, reader, 1)
	})

	t.Run("forbidden and cancelled", func(t *testing.T) {
		kube := (&leaseTestAPI{}).client()
		kube.PrependReactor("get", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, apierrors.NewForbidden(coordinationv1.Resource("leases"), mutationLeaseName, errors.New("denied"))
		})
		if info, err := (&Cluster{kube: kube}).InspectMutationLease(t.Context()); info != nil || !apierrors.IsForbidden(err) {
			t.Fatalf("forbidden: info=%v err=%v", info, err)
		}
		assertReadOnly(t, kube, 1)

		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		cancelledKube := (&leaseTestAPI{}).client()
		if info, err := (&Cluster{kube: cancelledKube}).InspectMutationLease(ctx); info != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled: info=%v err=%v", info, err)
		}
		assertReadOnly(t, cancelledKube, 0)
	})
}

// Reentrant calls on a held session return ErrBusy, and nil or expired sessions issue no API calls.
func TestMutationSessionReentrancyAndExpiry(t *testing.T) {
	t.Parallel()
	var nilSession *Mutation
	if err := nilSession.RemoveAll(t.Context()); err == nil {
		t.Fatal("nil session accepted an operation")
	}

	server := &leaseTestAPI{}
	kube := server.client()
	c := &Cluster{kube: kube}
	var saved Mutation
	if err := c.WithMutation(t.Context(), func(m *Mutation) error {
		saved = *m
		entered := make(chan struct{})
		release := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			done <- m.run(func(*Cluster) error {
				close(entered)
				<-release
				return nil
			})
		}()
		<-entered
		if err := saved.run(func(*Cluster) error {
			t.Error("concurrent operation ran on a busy session")
			return nil
		}); !errors.Is(err, ErrBusy) {
			t.Errorf("reentrant call = %v, want ErrBusy", err)
		}
		close(release)
		return <-done
	}); err != nil {
		t.Fatal(err)
	}
	actionsBefore := len(kube.Actions())
	if err := saved.RemoveAll(t.Context()); err == nil {
		t.Fatal("copied expired session remained usable")
	}
	if len(kube.Actions()) != actionsBefore {
		t.Fatal("expired session issued an API call")
	}
}

// A panic inside WithMutation must still invalidate the session, release the Lease and unlock the local guard.
func TestMutationLifecyclePanicReleasesGuards(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	kube := server.client()
	c := &Cluster{kube: kube}
	var expired *Mutation
	var panicked any
	func() {
		defer func() { panicked = recover() }()
		_ = c.WithMutation(t.Context(), func(m *Mutation) error {
			expired = m
			panic("boom")
		})
	}()
	if panicked != "boom" {
		t.Fatalf("panic = %v, want boom", panicked)
	}
	if server.current != nil {
		t.Fatal("panic left the cluster Lease held")
	}
	if err := expired.RemoveAll(t.Context()); err == nil {
		t.Fatal("session stayed active after panic")
	}
	if err := c.beginMutation(t.Context()); err != nil {
		t.Fatalf("local guard leaked after panic: %v", err)
	}
	c.mutation.Unlock()
}

// When Create succeeds server-side but the response is lost, the callback must not run and
// InspectMutationLease must report the exact holder identity returned in the error.
func TestMutationLifecycleLostCreateCorrelatesWithInspect(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	kube := server.client()
	lost := errors.New("connection reset")
	kube.PrependReactor("create", "leases", func(a clienttesting.Action) (bool, runtime.Object, error) {
		if _, _, err := server.create(a); err != nil {
			return true, nil, err
		}
		return true, nil, lost
	})
	c := &Cluster{kube: kube}
	err := c.WithMutation(t.Context(), func(*Mutation) error {
		t.Error("callback ran after unconfirmed Create")
		return nil
	})
	if !errors.Is(err, lost) || !strings.Contains(err.Error(), "unconfirmed") {
		t.Fatalf("unexpected error: %v", err)
	}
	info, inspectErr := (&Cluster{kube: server.client()}).InspectMutationLease(t.Context())
	if inspectErr != nil {
		t.Fatal(inspectErr)
	}
	if !info.Exists || !info.ManagedByUs || info.Holder == "" || !strings.Contains(err.Error(), info.Holder) {
		t.Fatalf("error %q did not correlate with inspected lease %+v", err, info)
	}
	if err := c.beginMutation(t.Context()); err != nil {
		t.Fatalf("local guard leaked after lost Create: %v", err)
	}
	c.mutation.Unlock()
}

// InspectMutationLease must reflect active, cleanly released and failed-release states accurately.
func TestMutationLifecycleInspectAcrossReleaseOutcome(t *testing.T) {
	t.Parallel()
	for _, failRelease := range []bool{false, true} {
		name := "release succeeds"
		if failRelease {
			name = "release fails"
		}
		t.Run(name, func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			if failRelease {
				kube.PrependReactor("delete", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, errors.New("delete denied")
				})
			}
			observer := &Cluster{kube: server.client()}
			var heldHolder string
			opErr := errors.New("mutation failed")
			err := (&Cluster{kube: kube}).WithMutation(t.Context(), func(*Mutation) error {
				info, err := observer.InspectMutationLease(t.Context())
				if err != nil {
					return err
				}
				if !info.Exists || !info.ManagedByUs || info.Holder == "" {
					t.Errorf("expected live managed lease during mutation, got %+v", info)
				}
				heldHolder = info.Holder
				return opErr
			})
			if !errors.Is(err, opErr) {
				t.Fatalf("operation error lost: %v", err)
			}
			after, inspectErr := observer.InspectMutationLease(t.Context())
			if inspectErr != nil {
				t.Fatal(inspectErr)
			}
			if failRelease {
				var rel *MutationReleaseError
				if !errors.As(err, &rel) || rel.Completed {
					t.Fatalf("expected incomplete MutationReleaseError, got %v", err)
				}
				if !after.Exists || after.Holder != heldHolder || !after.ManagedByUs {
					t.Fatalf("expected retained lease %q after failed release, got %+v", heldHolder, after)
				}
			} else if after.Exists {
				t.Fatalf("expected no lease after successful release, got %+v", after)
			}
		})
	}
}

// An endpoint-level 404 is not evidence that the named lock is absent.
func TestInspectMutationLeaseAmbiguousNotFound(t *testing.T) {
	t.Parallel()
	kube := (&leaseTestAPI{}).client()
	kube.PrependReactor("get", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewGenericServerResponse(404, "get", coordinationv1.Resource("leases"), "", "endpoint missing", 0, false)
	})
	if info, err := (&Cluster{kube: kube}).InspectMutationLease(t.Context()); info != nil || err == nil {
		t.Fatalf("ambiguous inspection reported a free lock: %+v, %v", info, err)
	}
	if actions := kube.Actions(); len(actions) != 1 || !actions[0].Matches("get", "leases") {
		t.Fatalf("inspection was not read-only: %v", actions)
	}
}

// Recovery requires the exact observation and explicit confirmation; deletion itself is conditional.
func TestRecoverMutationLease(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"confirmed", "unconfirmed", "changed holder", "changed version", "replaced", "foreign", "terminating", "expiring", "missing", "race", "denied", "busy", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			server := &leaseTestAPI{}
			writer := &Cluster{kube: server.client()}
			lease, err := writer.AcquireMutationLease(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			kube := server.client()
			operator := &Cluster{kube: kube}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			info, err := operator.InspectMutationLease(ctx)
			if err != nil {
				t.Fatal(err)
			}
			switch scenario {
			case "changed holder":
				holder := "different"
				server.current.Spec.HolderIdentity = &holder
			case "changed version":
				server.current.ResourceVersion = "changed"
			case "replaced":
				server.current.UID = "replacement"
			case "foreign":
				server.current.Labels = nil
			case "terminating":
				stamp := metav1.Now()
				server.current.DeletionTimestamp = &stamp
			case "expiring":
				duration := int32(1)
				server.current.Spec.LeaseDurationSeconds = &duration
			case "missing":
				server.current = nil
			case "race":
				kube.PrependReactor("delete", "leases", func(a clienttesting.Action) (bool, runtime.Object, error) {
					server.current.UID = "replacement-after-read"
					return server.delete(a)
				})
			case "denied":
				kube.PrependReactor("delete", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewForbidden(coordinationv1.Resource("leases"), mutationLeaseName, errors.New("denied"))
				})
			case "busy":
				if err := operator.beginMutation(ctx); err != nil {
					t.Fatal(err)
				}
				defer operator.mutation.Unlock()
			case "cancelled":
				cancel()
			}
			kube.ClearActions()
			err = operator.RecoverMutationLease(ctx, info.Holder, info.UID, info.ResourceVersion, scenario != "unconfirmed")
			if (err == nil) != (scenario == "confirmed") {
				t.Fatalf("recovery: %v", err)
			}
			if (server.current == nil) != (scenario == "confirmed" || scenario == "missing") {
				t.Fatal("recovery deleted the wrong lock or failed to remove the exact one")
			}
			wantActions := 1
			switch scenario {
			case "confirmed", "race", "denied":
				wantActions = 2
			case "unconfirmed", "busy", "cancelled":
				wantActions = 0
			}
			if actions := kube.Actions(); len(actions) != wantActions {
				t.Fatalf("unexpected recovery actions: %v", actions)
			}
			if scenario == "race" && !apierrors.IsConflict(err) {
				t.Fatalf("identity race not preserved: %v", err)
			}
			if scenario == "confirmed" {
				next, err := writer.AcquireMutationLease(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if err := lease.Release(t.Context()); !apierrors.IsConflict(err) {
					t.Fatalf("old receipt could release new lock: %v", err)
				}
				if err := next.Release(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
