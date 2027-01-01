package guard

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

// journalTestAPI shares immutable ConfigMaps and the Lease across independent fake clients.
// The ordinary fake does not assign server identities, so model create-only name reservation.
type journalTestAPI struct {
	leases leaseTestAPI
	mu     sync.Mutex
	maps   map[string]*corev1.ConfigMap
	serial int
}

func (s *journalTestAPI) client() *kubefake.Clientset {
	kube := s.leases.client()
	kube.PrependReactor("create", "configmaps", s.create)
	kube.PrependReactor("get", "configmaps", s.get)
	return kube
}

func (s *journalTestAPI) create(a clienttesting.Action) (bool, runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := a.(clienttesting.CreateAction).GetObject().(*corev1.ConfigMap).DeepCopy()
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

func (s *journalTestAPI) get(a clienttesting.Action) (bool, runtime.Object, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := a.(clienttesting.GetAction).GetName()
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
			server := &journalTestAPI{}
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
			if len(server.maps) != 1 || intent.entry.Stage != "intent" {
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
			if end.entry.Stage != want || end.entry.IntentUID != intent.uid || len(server.maps) != 2 {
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
			server := &journalTestAPI{}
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
				server.leases.current.UID = "another"
			default:
				kube.PrependReactor("create", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
					if scenario == "denied" {
						return true, nil, apierrors.NewForbidden(corev1.Resource("configmaps"), "journal", failure)
					}
					_, obj, err := server.create(a)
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
			if (len(server.maps) == 1) != retained {
				t.Fatalf("unexpected persistent records: %v", server.maps)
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
			server := &journalTestAPI{}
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
			m := server.maps[name]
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
				result := server.maps[journalName(lease.holder, lease.uid, "result")]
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
				if r, err := c.finishMutationJournal(t.Context(), intent, true); err == nil || r != nil || len(server.maps) != 1 {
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
	server := &journalTestAPI{}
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
		if _, _, err := server.create(a); err != nil {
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
	if writes != 1 || len(server.maps) != 2 {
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
