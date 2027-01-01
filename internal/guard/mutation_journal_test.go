package guard

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"

	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clienttesting "k8s.io/client-go/testing"
)

// journalTestStore shares immutable journal ConfigMaps across independent fake clients.
// The ordinary fake does not assign server identities, so model create-only name reservation.
type journalTestStore struct {
	mu     sync.Mutex
	maps   map[string]*corev1.ConfigMap
	serial int
}

func (s *journalTestStore) create(a clienttesting.Action) (bool, runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := a.(clienttesting.CreateAction).GetObject().(*corev1.ConfigMap).DeepCopy()
	if !strings.HasPrefix(m.Name, "diamondkube-journal-") {
		return false, nil, nil
	}
	if a.GetNamespace() != mutationLeaseNamespace || m.Namespace != mutationLeaseNamespace ||
		m.Immutable == nil || !*m.Immutable {
		return true, nil, errors.New("journal must be immutable and in the system namespace")
	}
	if s.maps == nil {
		s.maps = map[string]*corev1.ConfigMap{}
	}
	if s.maps[m.Name] != nil {
		return true, nil, apierrors.NewAlreadyExists(corev1.Resource("configmaps"), m.Name)
	}
	s.serial++
	m.UID = types.UID(fmt.Sprintf("journal-%d", s.serial))
	m.ResourceVersion = fmt.Sprint(s.serial)
	s.maps[m.Name] = m
	return true, m.DeepCopy(), nil
}

func (s *journalTestStore) get(a clienttesting.Action) (bool, runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := a.(clienttesting.GetAction).GetName()
	if !strings.HasPrefix(name, "diamondkube-journal-") {
		return false, nil, nil
	}
	if a.GetNamespace() != mutationLeaseNamespace {
		return true, nil, errors.New("wrong journal namespace")
	}
	m := s.maps[name]
	if m == nil {
		return true, nil, apierrors.NewNotFound(corev1.Resource("configmaps"), name)
	}
	return true, m.DeepCopy(), nil
}

// Both records survive Lease deletion and a new client can correlate them. The result slot
// cannot be overwritten or contradicted, including after a cancelled operation.
func TestMutationJournalLifecycle(t *testing.T) {
	t.Parallel()
	for _, completed := range []bool{false, true} {
		t.Run(fmt.Sprint(completed), func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			writer := &Cluster{kube: kube}
			lease, err := writer.AcquireMutationLease(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			intent, err := writer.beginMutationJournal(t.Context(), lease, "apply")
			if err != nil {
				t.Fatal(err)
			}
			if len(server.journal.maps) != 1 || intent.entry.Stage != "intent" {
				t.Fatalf("missing intent: %+v", intent)
			}
			if _, err := writer.beginMutationJournal(t.Context(), lease, "restore"); !apierrors.IsAlreadyExists(err) {
				t.Fatalf("duplicate intent was not rejected: %v", err)
			}
			observer := &Cluster{kube: server.client()}
			i, result, err := observer.readMutationJournal(t.Context(), lease.holder, lease.uid)
			if err != nil || result != nil || i == nil || i.uid != intent.uid || i.entry.Operation != "apply" {
				t.Fatalf("read interrupted mutation: %+v %+v %v", i, result, err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			end, err := writer.finishMutationJournal(ctx, intent, completed)
			if err != nil {
				t.Fatal(err)
			}
			want := "uncertain"
			if completed {
				want = "completed"
			}
			if end.entry.Stage != want || end.entry.IntentUID != intent.uid || len(server.journal.maps) != 2 {
				t.Fatalf("wrong outcome: %+v", end)
			}
			if _, err := writer.finishMutationJournal(t.Context(), intent, !completed); !apierrors.IsAlreadyExists(err) {
				t.Fatalf("second result was not rejected: %v", err)
			}
			if err := lease.Release(t.Context()); err != nil {
				t.Fatal(err)
			}
			i, result, err = (&Cluster{kube: server.client()}).readMutationJournal(t.Context(), lease.holder, lease.uid)
			if err != nil || i == nil || result == nil || i.uid != intent.uid || result.uid != end.uid ||
				result.entry.Stage != want || result.entry.IntentUID != i.uid {
				t.Fatalf("journal disappeared or changed after release: %+v %+v %v", i, result, err)
			}
			for _, a := range kube.Actions() {
				if a.GetResource().Resource == "configmaps" && !a.Matches("create", "configmaps") && !a.Matches("get", "configmaps") {
					t.Fatalf("journal was modified or deleted: %v", a)
				}
			}
		})
	}
}

// A write with a lost response, a changed reply, denied access or no live Lease never
// produces a receipt. The server-side intent (if any) remains available for investigation.
func TestMutationJournalIntentFailures(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"denied", "lost", "changed reply", "cancelled", "replaced lease"} {
		t.Run(scenario, func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			c := &Cluster{kube: kube}
			lease, err := c.AcquireMutationLease(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			failure := errors.New("connection lost")
			switch scenario {
			case "cancelled":
				cancel()
			case "replaced lease":
				server.current.UID = "another"
			default:
				kube.PrependReactor("create", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
					if scenario == "denied" {
						return true, nil, apierrors.NewForbidden(corev1.Resource("configmaps"), "journal", failure)
					}
					_, obj, err := server.journal.create(a)
					if err != nil {
						return true, nil, err
					}
					if scenario == "lost" {
						return true, nil, failure
					}
					obj.(*corev1.ConfigMap).UID = ""
					return true, obj, nil
				})
			}
			kube.ClearActions()
			if receipt, err := c.beginMutationJournal(ctx, lease, "apply"); receipt != nil || err == nil {
				t.Fatalf("unconfirmed intent accepted: %+v %v", receipt, err)
			}
			retained := scenario == "lost" || scenario == "changed reply"
			if (len(server.journal.maps) == 1) != retained {
				t.Fatalf("unexpected persistent records: %v", server.journal.maps)
			}
			for _, a := range kube.Actions() {
				if a.GetResource().Resource == "configmaps" && !a.Matches("create", "configmaps") {
					t.Fatalf("intent failure attempted cleanup: %v", a)
				}
				if (scenario == "cancelled" || scenario == "replaced lease") && a.Matches("create", "configmaps") {
					t.Fatalf("unconfirmed Lease created a journal: %v", a)
				}
			}
		})
	}
}

func TestMutationJournalRejectsInvalidEvidence(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"foreign", "mutable", "unknown field", "wrong holder", "replaced intent", "mismatched result", "endpoint missing"} {
		t.Run(scenario, func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			c := &Cluster{kube: kube}
			lease, err := c.AcquireMutationLease(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			intent, err := c.beginMutationJournal(t.Context(), lease, "restore")
			if err != nil {
				t.Fatal(err)
			}
			name := journalName(lease.holder, lease.uid, "intent")
			m := server.journal.maps[name]
			switch scenario {
			case "foreign":
				m.Labels[managedByLabel] = "another"
			case "mutable":
				m.Immutable = nil
			case "unknown field":
				m.Data[mutationJournalKey] = strings.Replace(m.Data[mutationJournalKey], "{", `{"extra":true,`, 1)
			case "wrong holder":
				m.Data[mutationJournalKey] = strings.Replace(m.Data[mutationJournalKey], lease.holder, "different", 1)
			case "replaced intent":
				m.UID = "new-intent"
			case "mismatched result":
				if _, err := c.finishMutationJournal(t.Context(), intent, true); err != nil {
					t.Fatal(err)
				}
				result := server.journal.maps[journalName(lease.holder, lease.uid, "result")]
				result.Data[mutationJournalKey] = strings.Replace(result.Data[mutationJournalKey], string(intent.uid), "other-intent", 1)
			case "endpoint missing":
				kube.PrependReactor("get", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
					if a.(clienttesting.GetAction).GetName() == name {
						return false, nil, nil
					}
					return true, nil, apierrors.NewGenericServerResponse(404, "get", corev1.Resource("configmaps"), "", "endpoint missing", 0, false)
				})
			}
			if scenario == "replaced intent" {
				if r, err := c.finishMutationJournal(t.Context(), intent, true); err == nil || r != nil || len(server.journal.maps) != 1 {
					t.Fatalf("replaced intent accepted: %+v %v", r, err)
				}
			} else if _, r, err := c.readMutationJournal(t.Context(), lease.holder, lease.uid); err == nil || r != nil {
				t.Fatalf("invalid evidence accepted: %+v %v", r, err)
			}
		})
	}
}

// A lost result response must not be converted to success or prompt a second write.
// Independent inspection can still discover the recorded outcome.
func TestMutationJournalUnconfirmedResult(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	kube := server.client()
	c := &Cluster{kube: kube}
	lease, err := c.AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	intent, err := c.beginMutationJournal(t.Context(), lease, "remove")
	if err != nil {
		t.Fatal(err)
	}
	lost := errors.New("result response lost")
	kube.PrependReactor("create", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
		if _, _, err := server.journal.create(a); err != nil {
			return true, nil, err
		}
		return true, nil, lost
	})
	kube.ClearActions()
	if r, err := c.finishMutationJournal(t.Context(), intent, true); r != nil || !errors.Is(err, lost) {
		t.Fatalf("unconfirmed result accepted: %+v %v", r, err)
	}
	writes := 0
	for _, a := range kube.Actions() {
		if a.Matches("create", "configmaps") {
			writes++
		}
	}
	if writes != 1 || len(server.journal.maps) != 2 {
		t.Fatalf("result retried or lost: %v", kube.Actions())
	}
	if err := lease.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, result, err := (&Cluster{kube: server.client()}).readMutationJournal(t.Context(), lease.holder, lease.uid)
	if err != nil || result == nil || result.entry.Stage != "completed" {
		t.Fatalf("lost response evidence: %+v %v", result, err)
	}
	if r, err := c.finishMutationJournal(t.Context(), intent, false); err == nil || r != nil {
		t.Fatalf("released Lease allowed another result: %+v %v", r, err)
	}
}

// Preflight reviews exactly the permissions needed by the journal, before making any writes.
func TestMutationJournalPermissionPreflight(t *testing.T) {
	t.Parallel()
	for _, denied := range []int{-1, 0, 1, 2} {
		t.Run(fmt.Sprint(denied), func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			expected := []authv1.ResourceAttributes{
				{Namespace: mutationLeaseNamespace, Verb: "get", Group: "coordination.k8s.io", Version: "v1", Resource: "leases", Name: mutationLeaseName},
				{Namespace: mutationLeaseNamespace, Verb: "create", Version: "v1", Resource: "configmaps"},
				{Namespace: mutationLeaseNamespace, Verb: "get", Version: "v1", Resource: "configmaps"},
			}
			reviews := 0
			kube.PrependReactor("create", "selfsubjectaccessreviews", func(a clienttesting.Action) (bool, runtime.Object, error) {
				r := a.(clienttesting.CreateAction).GetObject().(*authv1.SelfSubjectAccessReview).DeepCopy()
				if reviews < len(expected) && !reflect.DeepEqual(r.Spec.ResourceAttributes, &expected[reviews]) {
					t.Fatalf("unexpected review %d: %+v", reviews, r.Spec.ResourceAttributes)
				}
				r.Status.Allowed = reviews != denied
				reviews++
				return true, r, nil
			})
			called := false
			err := (&Cluster{kube: kube}).WithMutationOperation(t.Context(), "apply", func(*Mutation) error {
				called = true
				return nil
			})
			if denied < 0 {
				if err != nil || !called || reviews != 5 {
					t.Fatalf("authorized mutation: %v, called %v, reviews %d", err, called, reviews)
				}
				return
			}
			if err == nil || called || reviews != denied+1 || server.current != nil {
				t.Fatalf("denied journal review: %v, called %v, reviews %d", err, called, reviews)
			}
			for _, a := range kube.Actions() {
				if !a.Matches("create", "selfsubjectaccessreviews") {
					t.Fatalf("denied permission reached an API write: %v", a)
				}
			}
		})
	}
}

// The complete lifecycle records intent before any work and releases only after a confirmed
// result. It preserves operation outcomes even if the journal or release API fails.
func TestJournaledMutationLifecycle(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"success", "operation error", "cancelled", "intent denied", "intent lost", "result denied", "result lost", "operation and result error", "release denied"} {
		t.Run(scenario, func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			c := &Cluster{kube: kube}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			failure := errors.New("journal API failure")
			opFailure := errors.New("operation error")
			kube.PrependReactor("create", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
				m := a.(clienttesting.CreateAction).GetObject().(*corev1.ConfigMap)
				intent := strings.HasSuffix(m.Name, "-intent")
				switch {
				case intent && scenario == "intent denied", !intent && (scenario == "result denied" || scenario == "operation and result error"):
					return true, nil, failure
				case intent && scenario == "intent lost", !intent && scenario == "result lost":
					if _, _, err := server.journal.create(a); err != nil {
						return true, nil, err
					}
					return true, nil, failure
				}
				return false, nil, nil
			})
			if scenario == "release denied" {
				kube.PrependReactor("delete", "leases", func(clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, failure
				})
			}
			called := false
			var holder string
			var uid types.UID
			err := c.WithMutationOperation(ctx, "restore", func(*Mutation) error {
				called = true
				holder, uid = *server.current.Spec.HolderIdentity, server.current.UID
				i, r, readErr := (&Cluster{kube: server.client()}).readMutationJournal(ctx, holder, uid)
				if readErr != nil || i == nil || i.entry.Operation != "restore" || r != nil {
					t.Fatalf("work started without confirmed intent: %+v %+v %v", i, r, readErr)
				}
				if scenario == "cancelled" {
					cancel()
					return ctx.Err()
				}
				if scenario == "operation error" || scenario == "operation and result error" {
					return opFailure
				}
				return nil
			})
			noWork := scenario == "intent denied" || scenario == "intent lost"
			keepLease := scenario == "result denied" || scenario == "result lost" || scenario == "operation and result error" || scenario == "release denied"
			if called == noWork || (server.current != nil) != keepLease || (err == nil) != (scenario == "success") {
				t.Fatalf("unexpected lifecycle: called %v, lock %v, err %v", called, server.current, err)
			}
			var journalErr *MutationJournalError
			if scenario == "result denied" || scenario == "result lost" || scenario == "operation and result error" {
				if !errors.As(err, &journalErr) || journalErr.Completed != (scenario != "operation and result error") || !errors.Is(err, failure) {
					t.Fatalf("journal outcome lost: %v", err)
				}
			}
			if (scenario == "operation error" || scenario == "operation and result error") && !errors.Is(err, opFailure) {
				t.Fatalf("operation outcome lost: %v", err)
			}
			if scenario == "cancelled" && !errors.Is(err, context.Canceled) {
				t.Fatalf("operation cancellation lost: %v", err)
			}
			if called {
				_, r, readErr := (&Cluster{kube: server.client()}).readMutationJournal(t.Context(), holder, uid)
				missing := scenario == "result denied" || scenario == "operation and result error"
				if readErr != nil || (r == nil) != missing {
					t.Fatalf("unexpected journal result: %+v %v", r, readErr)
				}
				if r != nil {
					want := "completed"
					if scenario == "operation error" || scenario == "cancelled" {
						want = "uncertain"
					}
					if r.entry.Stage != want {
						t.Errorf("result stage: %s, want %s", r.entry.Stage, want)
					}
				}
			}
			if err := c.beginMutation(t.Context()); err != nil {
				t.Fatalf("local guard leaked: %v", err)
			}
			c.mutation.Unlock()
		})
	}
}

// The demo's actual HTTP API must support the same journal lifecycle as Kubernetes.
func TestPretendJournaledMutation(t *testing.T) {
	t.Parallel()
	c, _ := pretend(t)
	var holder string
	var uid types.UID
	if err := c.WithMutationOperation(t.Context(), "apply", func(*Mutation) error {
		info, err := c.InspectMutationLease(t.Context())
		if err != nil {
			return err
		}
		holder, uid = info.Holder, types.UID(info.UID)
		i, r, err := c.readMutationJournal(t.Context(), holder, uid)
		if err != nil || i == nil || r != nil {
			t.Fatalf("intent on pretend cluster: %+v %+v %v", i, r, err)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	i, r, err := c.readMutationJournal(t.Context(), holder, uid)
	if err != nil || i == nil || r == nil || r.entry.Stage != "completed" {
		t.Fatalf("journal on pretend cluster after release: %+v %+v %v", i, r, err)
	}
}
