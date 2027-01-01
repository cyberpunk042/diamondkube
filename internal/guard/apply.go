package guard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/util/retry"

	"github.com/cyberpunk042/diamondkube/internal/rewrite"
)

// ErrChanged means the cluster no longer matches the preview.
var ErrChanged = errors.New("the cluster or your choices changed since the preview. Preview again before applying")

// ErrBusy means another policy-changing operation is still running on this Cluster instance.
var ErrBusy = errors.New("another cluster change is in progress; try again when it finishes")

// beginMutation rejects a cancelled or overlapping operation before it can read or change cluster state.
// The caller must defer mutation.Unlock after a successful acquisition.
func (c *Cluster) beginMutation(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !c.mutation.TryLock() {
		return ErrBusy
	}
	return nil
}

// Event is one line of progress.
type Event struct {
	Level   string `json:"level"` // info, ok or error
	Message string `json:"message"`
	Percent int    `json:"percent"`
}

// Snapshot remembers the wizard's policies from before a change.
type Snapshot []*unstructured.Unstructured

// managed lists everything in the cluster that we made, in an order that's safe to apply. To remove it, go
// backward.
func (c *Cluster) managed(ctx context.Context) (Snapshot, error) {
	out := Snapshot{}
	// The egress gateway. Its namespace comes first, so that it's there before the rest, and goes last.
	if ns, err := c.dyn.Resource(spaceGVR).Get(ctx, egressSpace, metav1.GetOptions{}); err == nil && ours(ns) && ns.GetDeletionTimestamp() == nil {
		out = append(out, ns)
		for _, gvr := range []schema.GroupVersionResource{doorGVR, siteGVR} {
			if !c.serves(gvr) {
				continue
			}
			l, err := c.dyn.Resource(gvr).Namespace(egressSpace).List(ctx, metav1.ListOptions{LabelSelector: managedByLabel + "=" + managedBy})
			if err != nil {
				return nil, err
			}
			for i := range l.Items {
				out = append(out, &l.Items[i])
			}
		}
	} else if err != nil && !apierrors.IsNotFound(err) {
		return nil, err
	}
	for _, gvr := range []schema.GroupVersionResource{policyGVR, imagePolicyGVR, guardGVR, tracingGVR, networkGVR, ciliumGVR, ciliumWideGVR, stagedGVR, calicoGVR, calicoStagedGVR, encryptGVR, accessGVR, identityGVR, addressGVR, admitGVR, serverGVR, routeGVR, ingressGVR, lockBindGVR, lockGVR, mutatingGVR} {
		if !c.serves(gvr) {
			continue
		}
		l, err := c.dyn.Resource(gvr).List(ctx, metav1.ListOptions{LabelSelector: managedByLabel + "=" + managedBy})
		if (gvr == lockGVR || gvr == lockBindGVR || gvr == mutatingGVR) && apierrors.IsForbidden(err) {
			continue // an account for the check from before these existed. See readable
		}
		if err != nil {
			return nil, err
		}
		for i := range l.Items {
			out = append(out, &l.Items[i])
		}
	}
	// What Kyverno made for new namespaces, on our behalf. Then the policy behind it, which has to
	// go first when everything is removed.
	l, err := c.dyn.Resource(networkGVR).List(ctx, metav1.ListOptions{LabelSelector: generatedBy + "=" + newSpaces})
	if err != nil {
		return nil, err
	}
	for i := range l.Items {
		out = append(out, &l.Items[i])
	}
	if c.serves(generatingGVR) {
		l, err := c.dyn.Resource(generatingGVR).List(ctx, metav1.ListOptions{LabelSelector: managedByLabel + "=" + managedBy})
		if err != nil {
			return nil, err
		}
		for i := range l.Items {
			out = append(out, &l.Items[i])
		}
	}
	return out, nil
}

// client returns the API for a policy's kind and namespace.
func (c *Cluster) client(o *unstructured.Unstructured) dynamic.ResourceInterface {
	gvr, _ := gvrOf(o)
	r := c.dyn.Resource(gvr)
	if ns := o.GetNamespace(); ns != "" {
		return r.Namespace(ns)
	}
	return r
}

// key tells objects apart: kind/namespace/name.
func key(o *unstructured.Unstructured) string {
	return o.GetKind() + "/" + o.GetNamespace() + "/" + o.GetName()
}

// Apply applies the previewed plan and attempts recovery if a change fails.
// It returns what was there before, and a record of what is on now.
func (c *Cluster) Apply(ctx context.Context, choices Choices, digest string, emit func(Event)) (before Snapshot, record *Record, err error) {
	err = c.WithMutationOperation(ctx, "apply", func(m *Mutation) error {
		var applyErr error
		before, record, applyErr = m.Apply(ctx, choices, digest, emit)
		return applyErr
	})
	return
}

// apply executes the plan and recovers from failures while the caller holds both mutation guards.
func (c *Cluster) apply(ctx context.Context, choices Choices, digest string, emit func(Event), checkpoint func(context.Context, Snapshot, []imageListBaseline) error) (_ Snapshot, _ *Record, applyErr error) {
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, nil, err
	}
	facts, err := c.Facts(ctx, ws, choices)
	if err != nil {
		return nil, nil, err
	}
	p, err := BuildPlan(ws, choices, facts)
	if err != nil {
		return nil, nil, err
	}
	c.SetBrand(choices.Name) // the gate, the watcher and the tests all name things by this brand
	if p.Digest != digest {
		return nil, nil, ErrChanged
	}
	k, err := c.kyverno(ctx)
	if err != nil {
		return nil, nil, err
	}
	if !k.Ready || !c.policyAPI() {
		return nil, nil, errors.New("kyverno isn't ready. See step 2")
	}
	if len(p.Choices.SignedPlaces) > 0 && !c.serves(imagePolicyGVR) {
		return nil, nil, errors.New("this version of Kyverno can't check signatures. Turn that off in step 3")
	}
	if p.Choices.Lock == LockOn && !c.serves(lockGVR) {
		return nil, nil, errors.New("this version of Kubernetes can't follow the rules by itself. That needs 1.30 or later. Turn it off in step 3")
	}
	if p.Choices.refusesExploited() && c.scanner() == "" {
		return nil, nil, errNoScanner
	}
	if p.Choices.scansFirst() {
		if err := c.canGate(); err != nil {
			return nil, nil, err
		}
	}
	if p.Choices.Runtime != RuntimeOff {
		k, t, err := c.keeper(ctx)
		if err != nil {
			return nil, nil, err
		}
		if !t.Ready {
			return nil, nil, errors.New(k.name + " isn't ready. See step 2, or turn off runtime protection in step 3")
		}
	}
	if err := c.CanRestore(ctx, p.policies); err != nil {
		return nil, nil, err
	}
	emit(Event{"ok", "The cluster still matches your preview.", 10})

	before, err := c.managed(ctx)
	if err != nil {
		return nil, nil, err
	}
	is := map[string]*unstructured.Unstructured{}
	for _, o := range before {
		is[key(o)] = o
	}
	taken := slices.DeleteFunc(slices.Clone(p.policies), func(o *unstructured.Unstructured) bool { return is[key(o)] != nil })
	if err := together(ctx, taken, func(ctx context.Context, o *unstructured.Unstructured) error {
		cur, err := c.client(o).Get(ctx, o.GetName(), metav1.GetOptions{})
		if err == nil && !ours(cur) {
			return fmt.Errorf("a policy named %s already exists and wasn't made by this wizard. Nothing was changed", o.GetName())
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return err
		}
		return nil
	}); err != nil {
		return nil, nil, err
	}
	// Persist the exact observed policy inventory and the planning-time list identities
	// before the first image-list or policy write.
	var lists []imageListBaseline
	if p.Choices.refusesExploited() {
		lists = append(lists, facts.refusedBaseline)
	}
	if p.Choices.scansFirst() {
		lists = append(lists, facts.scannedBaseline)
	}
	if err := checkpoint(ctx, before, lists); err != nil {
		return nil, nil, fmt.Errorf("persist before-state checkpoint: %w", err)
	}
	fail := func(cause error) (Snapshot, *Record, error) {
		emit(Event{"error", cause.Error(), 0})
		emit(Event{"info", "Putting the policies back…", 0})
		if err := restoreAfterFailure(ctx, before, func(rollback context.Context, snap Snapshot) error {
			// A slow apply followed by a full rollback can outlast the initial 25-minute pause.
			if err := c.renewWatcherPause(rollback); err != nil {
				emit(Event{"error", "Could not extend the watcher pause during rollback: " + err.Error(), 0})
			}
			return c.restore(rollback, snap)
		}); err != nil {
			return before, nil, fmt.Errorf("%w. Undo also failed: %v", cause, err)
		}
		return nil, nil, fmt.Errorf("%w. Policy rollback completed", cause)
	}

	// Live admission policies may already read these lists. Recover them on every error
	// after a write, including early returns before policy changes start.
	var refusedChange, scannedChange *imageListChange
	defer func() {
		applyErr = c.finishImageListChanges(ctx, applyErr, refusedChange, scannedChange)
	}()
	if p.Choices.refusesExploited() {
		refusedChange, err = c.saveRefused(ctx, p.refused, p.Choices.grace(), facts.refusedBaseline)
		if err != nil {
			return nil, nil, fmt.Errorf("write the list of refused images: %w", err)
		}
		emit(Event{"info", fmt.Sprintf("Wrote the list of refused images. It has %s so far.", plural(len(p.refused), "image", "images")), 10})
	}

	if p.Choices.scansFirst() {
		scannedChange, err = c.saveScanned(ctx, p.scanned, facts.scannedBaseline)
		if err != nil {
			return nil, nil, fmt.Errorf("write the list of scanned images: %w", err)
		}
		emit(Event{"info", fmt.Sprintf("Wrote the list of scanned images. It has %s so far.", plural(len(p.scanned), "image", "images")), 10})
	}

	// Temporary rules can be left over from a change that was interrupted.
	stray := slices.DeleteFunc(slices.Clone(before), func(o *unstructured.Unstructured) bool { return !isTemporary(o.GetName()) })
	before = slices.DeleteFunc(before, func(o *unstructured.Unstructured) bool { return isTemporary(o.GetName()) })
	way := passageFor(before, p.policies)
	var apps map[string]copies
	var restarts map[string]int32
	var parts map[string]bool
	watch := (p.Choices.denies() && !p.Choices.Trial) || p.Choices.Mesh != MeshOff
	if watch {
		if apps, restarts, err = c.running(ctx); err != nil {
			return nil, nil, err
		}
	}
	if len(p.Choices.System) > 0 {
		if parts, err = c.extensions(ctx); err != nil {
			return nil, nil, err
		}
		if err := c.namesWork(ctx); err != nil {
			return nil, nil, fmt.Errorf("something was already wrong before we changed anything: %w", err)
		}
	}
	staying := map[string]bool{}
	for _, o := range p.policies {
		staying[o.GetNamespace()] = true
	}
	if err := together(ctx, way.temporary, func(ctx context.Context, x *unstructured.Unstructured) error {
		// A namespace that we have no rules for any more may be going away, or gone.
		// A forbidden error there is not a reason to stop: only other
		// errors in a namespace that isn't going away are.
		if err := c.put(ctx, x); err != nil && (staying[x.GetNamespace()] || !(apierrors.IsForbidden(err) || spaceGone(err))) {
			return fmt.Errorf("prepare %s: %w", x.GetNamespace(), err)
		}
		return nil
	}); err != nil {
		return fail(err)
	}

	keep := map[string]bool{}
	for _, o := range p.policies {
		keep[key(o)] = true
	}
	tell := progress(emit, len(p.policies))
	if err := oneByOne(ctx, p.policies, way, func(ctx context.Context, o *unstructured.Unstructured) error {
		if cur := is[key(o)]; cur == nil || !asWanted(o, cur) {
			if err := c.put(ctx, o); err != nil {
				return fmt.Errorf("apply %s: %w", o.GetName(), err)
			}
		}
		tell("Applied " + nameOf(o))
		return nil
	}); err != nil {
		return fail(err)
	}
	// In reverse, a namespace's network limit goes before the exceptions to it.
	old, last := Snapshot{}, slices.Concat(way.temporary, stray)
	for _, o := range slices.Backward(before) {
		switch {
		case keep[key(o)]:
		case way.last(o):
			last = append(last, o)
		default:
			old = append(old, o)
		}
	}
	if err := oneByOne(ctx, old, way, func(ctx context.Context, o *unstructured.Unstructured) error {
		if err := c.remove(ctx, o); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("remove old policy %s: %w", o.GetName(), err)
		}
		if len(old) <= fewRules {
			tell("Removed " + o.GetName() + ", no longer needed")
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	if len(old) > fewRules {
		emit(Event{"info", fmt.Sprintf("Removed %d policies that are no longer needed", len(old)), 72})
	}
	emit(Event{"info", "Waiting for Kyverno to load the policies…", 75})
	if err := c.waitReady(ctx, p.policies); err != nil {
		return fail(err)
	}
	if k := keptBy(p.policies); k == tetragon {
		emit(Event{"info", "Waiting for Tetragon to load its policies on every node…", 77})
		if err := c.waitKept(ctx, p.policies); err != nil {
			return fail(err)
		}
	}
	if err := c.ciliumTook(ctx, p.policies); err != nil {
		return fail(err)
	}
	if slices.ContainsFunc(p.policies, func(o *unstructured.Unstructured) bool { return o.GetNamespace() == egressSpace }) {
		emit(Event{"info", "Waiting for the egress gateway to start…", 78})
		if err := c.gatewayTook(ctx, p.policies); err != nil {
			return fail(err)
		}
	}
	if err := c.settleGate(ctx, before, p.policies); err != nil {
		return fail(err)
	}
	if hasGate(p.policies) {
		emit(Event{"info", "New images wait for their scan from now on. The watcher lets them start afterwards, so it has to run. You can start it in the last step.", 79})
	}
	silent, err := c.routesTaken(ctx, p.policies)
	if err != nil {
		return fail(err)
	}
	for _, s := range silent {
		emit(Event{"info", "The gateway hasn't said yet whether it took the route for " + s + ".", 80})
	}
	saved, err := c.record(ctx, p)
	if err != nil {
		return fail(err)
	}
	if err := together(ctx, last, func(ctx context.Context, o *unstructured.Unstructured) error {
		if err := c.remove(ctx, o); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("turn on the limits in %s: %w", o.GetNamespace(), err)
		}
		return nil
	}); err != nil {
		return fail(err)
	}
	if watch {
		spaces := map[string]bool{}
		for _, n := range p.Network {
			if n.Deny && !p.Choices.Trial {
				spaces[n.Namespace] = true
			}
		}
		if closed := len(spaces); closed > 0 {
			emit(Event{"info", plural(closed, "namespace now denies", "namespaces now deny") + " connections by default.", 84})
		}
		emit(Event{"info", fmt.Sprintf("Watching your apps for %d seconds…", int(watchFor.Seconds())), 85})
		if err := c.stillWorks(ctx, apps, restarts); err != nil {
			return fail(err)
		}
		emit(Event{"ok", "Every app that was running still is.", 98})
		if len(p.Choices.System) > 0 {
			if err := c.systemWorks(ctx, parts); err != nil {
				return fail(err)
			}
			emit(Event{"ok", "A new pod still starts and looks up names, and every part that adds to Kubernetes still answers.", 99})
		}
	}
	n := map[string]int{}
	for _, o := range p.policies {
		if o.GetNamespace() != egressSpace || o.GetKind() == "ServiceEntry" { // the gateway counts by its websites
			n[o.GetKind()]++
		}
	}
	emit(Event{"ok", fmt.Sprintf("Kyverno loaded all %d policies.", n["ValidatingPolicy"]+n["ImageValidatingPolicy"]+n["GeneratingPolicy"]), 100})
	if g := locked(p.policies); g > 0 {
		emit(Event{"ok", fmt.Sprintf("Kubernetes itself follows %s too, also when Kyverno is off.", plural(g, "rule", "rules")), 100})
	}
	if g := n[kubeArmor.kind]; g > 0 {
		emit(Event{"ok", fmt.Sprintf("KubeArmor received %d policies. It starts using them within seconds.", g), 100})
	}
	if g := n[tetragon.kind]; g > 0 {
		emit(Event{"ok", fmt.Sprintf("Tetragon loaded all %d policies, on every node.", g), 100})
	}
	if g := n["GlobalNetworkPolicy"]; g > 0 {
		emit(Event{"ok", "Calico refuses everything else in every app namespace, today's and tomorrow's.", 100})
	}
	if g := n["CiliumClusterwideNetworkPolicy"]; g > 0 {
		emit(Event{"ok", "Cilium refuses everything else in every app namespace, today's and tomorrow's.", 100})
	}
	if g := n["StagedKubernetesNetworkPolicy"] + n["StagedGlobalNetworkPolicy"]; g > 0 {
		emit(Event{"ok", fmt.Sprintf("Calico is trying out %d network policies. They refuse nothing.", g), 100})
	}
	if g := n["PeerAuthentication"] + n["AuthorizationPolicy"] + n["Server"] + n["MeshTLSAuthentication"] + n["NetworkAuthentication"]; g > 0 {
		emit(Event{"ok", fmt.Sprintf("%s received %d rules. Step 6 tests them.", facts.Network.meshName(), g), 100})
	}
	if g := n["ServiceEntry"]; g > 0 {
		emit(Event{"ok", plural(g, "website goes", "websites go") + " through the egress gateway.", 100})
	}
	if g := n["HTTPRoute"] + n["Ingress"]; g > 0 {
		emit(Event{"ok", plural(g, "way in for visitors is open.", "ways in for visitors are open."), 100})
	}
	if g := n["NetworkPolicy"] + n["CiliumNetworkPolicy"]; g > 0 {
		emit(Event{"ok", fmt.Sprintf("Your cluster received %d network policies. Step 6 tests whether it follows them.", g), 100})
	}
	return before, saved, nil
}

// restoreAfterFailure gives rollback its own deadline, even when applying exhausted its context.
func restoreAfterFailure(ctx context.Context, before Snapshot, restore func(context.Context, Snapshot) error) error {
	// A large cluster may need as much time to restore as to apply.
	rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Minute)
	defer cancel()
	return restore(rollback, before)
}

// byKyverno tells whether Kyverno made a rule for a new namespace, on our behalf. It lets nobody else
// add, change or remove the labels that say so.
func byKyverno(o *unstructured.Unstructured) bool { return o.GetLabels()[generatedBy] == newSpaces }

// asOurs is the same rule, without Kyverno's labels.
func asOurs(o *unstructured.Unstructured) *unstructured.Unstructured {
	o = o.DeepCopy()
	l := o.GetLabels()
	maps.DeleteFunc(l, func(k, _ string) bool { return strings.HasPrefix(k, "generate.kyverno.io/") || k == managedByLabel })
	l[managedByLabel] = managedBy
	o.SetLabels(l)
	return o
}

// put makes a policy exactly this. Anything others added to it goes, because an added
// condition can switch a policy off without touching our own fields.
func (c *Cluster) put(ctx context.Context, o *unstructured.Unstructured) error {
	if o.GetKind() == "Namespace" {
		if err := c.afterLeaving(ctx); err != nil {
			return err
		}
	}
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		cur, err := c.client(o).Get(ctx, o.GetName(), metav1.GetOptions{})
		if byKyverno(o) && (apierrors.IsNotFound(err) || (err == nil && !byKyverno(cur))) {
			o = asOurs(o)
		}
		if err == nil && byKyverno(cur) && !byKyverno(o) { // take it over
			id := cur.GetUID()
			if err := c.client(o).Delete(ctx, o.GetName(), metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &id}}); err != nil && !apierrors.IsNotFound(err) {
				return err
			}
			_, err := c.client(o).Create(ctx, o, metav1.CreateOptions{FieldManager: managedBy})
			return err
		}
		if apierrors.IsNotFound(err) {
			_, err = c.client(o).Create(ctx, o, metav1.CreateOptions{FieldManager: managedBy})
			return err
		}
		if err != nil {
			return err
		}
		if !ours(cur) {
			return errors.New("a policy with this name exists without the wizard's mark, so we left it alone. Delete it first")
		}
		next := o.DeepCopy()
		next.SetResourceVersion(cur.GetResourceVersion())
		next.SetFinalizers(cur.GetFinalizers())
		if s, ok := cur.Object["status"]; ok {
			next.Object["status"] = s
		}
		_, err = c.client(o).Update(ctx, next, metav1.UpdateOptions{FieldManager: managedBy})
		return err
	})
}

// anyFailure stands for whatever a policy says about a Kyverno that doesn't answer.
const anyFailure = "*"

// waitReady waits until Kyverno uses these policies: it says so, and the cluster sends new pods to it.
func (c *Cluster) waitReady(ctx context.Context, ps []*unstructured.Unstructured) error {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	want := map[string]string{} // policy name to its failurePolicy
	for _, p := range ps {
		if on, set, _ := unstructured.NestedBool(p.Object, "spec", "evaluation", "admission", "enabled"); set && !on {
			continue // it only looks at what's there, so no pod is sent to it
		}
		// For the policies about running apps, see waitKept.
		if k := p.GetKind(); k == "ValidatingPolicy" || k == "NamespacedValidatingPolicy" || k == "ImageValidatingPolicy" || k == "GeneratingPolicy" || k == "MutatingPolicy" {
			want[p.GetName()], _, _ = unstructured.NestedString(p.Object, "spec", "failurePolicy")
			if k == "NamespacedValidatingPolicy" {
				want[p.GetName()] = anyFailure // another namespace can have one with this name
			}
		}
	}
	for {
		slow, err := c.notLoaded(ctx, want)
		if err != nil && ctx.Err() == nil {
			return err
		}
		if err == nil && slow == "" {
			// The API server needs a moment to pick up new webhook settings.
			select {
			case <-ctx.Done():
			case <-time.After(settle):
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("kyverno didn't load %s within a minute", slow)
		case <-time.After(300 * time.Millisecond):
		}
	}
}

// settle is well above the 1.5 seconds we measured on a small cluster.
const settle = 4 * time.Second

// notLoaded returns a policy that isn't in force yet, or "".
//
// Kyverno's ready mark can be left over from a policy's previous version. So this also checks
// that the cluster sends pods to Kyverno for each policy, with the right behaviour on failure.
func (c *Cluster) notLoaded(ctx context.Context, want map[string]string) (string, error) {
	if len(want) == 0 {
		return "", nil
	}
	ready := map[string]bool{}
	for _, gvr := range []schema.GroupVersionResource{policyGVR, newGVR("NamespacedValidatingPolicy"), imagePolicyGVR, generatingGVR, mutatingGVR} {
		if _, err := c.each(ctx, gvr, func(o unstructured.Unstructured) {
			if ours(&o) || o.GetLabels()[rewrite.Label] != "" {
				yes, _, _ := unstructured.NestedBool(o.Object, "status", "conditionStatus", "ready")
				before, seen := ready[o.GetName()]
				ready[o.GetName()] = yes && (before || !seen)
			}
		}); err != nil {
			return "", err
		}
	}
	inForce := map[string]map[string]bool{}
	add := func(w admissionv1.WebhookClientConfig, on *admissionv1.FailurePolicyType) {
		at := hookPath(w)
		kinds := []string{"/vpol/", "/nvpol/", "/ivpol/", "/gpol/", "/mpol/"}
		// A webhook with no FailurePolicy (the field is optional) has no
		// behaviour to match against, so the policy is not counted as in
		// force: waitReady keeps waiting, and apply fails safe instead of
		// panicking on the nil pointer.
		if on == nil || !slices.ContainsFunc(kinds, func(k string) bool { return strings.HasPrefix(at, k) }) {
			return
		}
		for _, name := range strings.Split(at, "/") {
			if inForce[name] == nil {
				inForce[name] = map[string]bool{}
			}
			inForce[name][string(*on)] = true
		}
	}
	hooks, err := c.kube.AdmissionregistrationV1().ValidatingWebhookConfigurations().List(ctx, metav1.ListOptions{})
	if err != nil && !apierrors.IsForbidden(err) {
		return "", err
	}
	forbidden := err != nil
	if !forbidden {
		for _, h := range hooks.Items {
			for _, w := range h.Webhooks {
				add(w.ClientConfig, w.FailurePolicy)
			}
		}
	}
	if _, waits := want[waitPolicy]; waits && !forbidden { // the only one of ours that changes a pod
		hooks, err := c.kube.AdmissionregistrationV1().MutatingWebhookConfigurations().List(ctx, metav1.ListOptions{})
		if err != nil {
			return "", err
		}
		for _, h := range hooks.Items {
			for _, w := range h.Webhooks {
				add(w.ClientConfig, w.FailurePolicy)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if want[name] == anyFailure && ready[name] && (forbidden || len(inForce[name]) > 0) {
			continue
		}
		if !ready[name] || (!forbidden && (len(inForce[name]) != 1 || (want[name] != "" && !inForce[name][want[name]]))) {
			return name, nil
		}
	}
	return "", nil
}

// hookPath is where Kubernetes asks. Kyverno can also run outside the cluster, and then it has a web address.
func hookPath(w admissionv1.WebhookClientConfig) string {
	if w.Service != nil && w.Service.Path != nil {
		return *w.Service.Path
	}
	if w.URL != nil {
		if u, err := url.Parse(*w.URL); err == nil {
			return u.Path
		}
	}
	return ""
}

// passage says how to get from one set of rules to another without cutting an app off, and without
// opening anything that's closed before and after. Rules arrive one by one, and work at once.
type passage struct {
	// temporary rules arrive first and leave last. Where something opens or closes, they allow everything.
	// Where it stays closed, they are the old versions of rules that change, because rules there add up.
	temporary []*unstructured.Unstructured
	// closed has the namespaces that stay closed, by the kind of rule. Their old rules leave last too.
	closed map[string]bool
	paused map[string]bool // where a temporary rule allows everything, by its key
}

// shut names what refuses by default, for every pod of a namespace.
func shut(l []*unstructured.Unstructured) map[string]bool {
	m := map[string]bool{}
	for _, o := range l {
		if o.GetKind() == "AuthorizationPolicy" && o.GetName() == noCalls {
			m["calls/"+o.GetNamespace()] = true
		}
		if o.GetKind() != "NetworkPolicy" || isTemporary(o.GetName()) {
			continue
		}
		if s, _, _ := unstructured.NestedMap(o.Object, "spec", "podSelector"); len(s) > 0 {
			continue // only some pods
		}
		types, _, _ := unstructured.NestedStringSlice(o.Object, "spec", "policyTypes")
		for _, t := range types {
			m[t+"/"+o.GetNamespace()] = true
		}
	}
	return m
}

// isTemporary knows the rules that only exist during a change.
func isTemporary(name string) bool {
	return name == pausePolicy || strings.HasPrefix(name, pausePolicy+"-")
}

// addsUp returns where a rule belongs, if rules of its kind add up: each one allows more.
func addsUp(o *unstructured.Unstructured) string {
	switch o.GetKind() {
	case "NetworkPolicy", "CiliumNetworkPolicy":
		return "network/" + o.GetNamespace()
	case "AuthorizationPolicy":
		if !byLinkerd(o) { // there, each rule belongs to one port, and changes in one step
			return "calls/" + o.GetNamespace()
		}
	}
	return ""
}

// passageFor plans the way from the rules that are on to the ones that are wanted. A namespace that refuses
// by default before and after stays closed all the time. One that only starts or stops doing so gets a
// temporary rule that lets everything through until all its rules are there.
func passageFor(from, to []*unstructured.Unstructured) passage {
	p := passage{closed: map[string]bool{}, paused: map[string]bool{}}
	a, b := shut(from), shut(to)
	stays := func(what, ns string) bool { return a[what+"/"+ns] && b[what+"/"+ns] }
	seen := map[string]bool{}
	for _, o := range slices.Concat(to, from) {
		ns := o.GetNamespace()
		if seen[o.GetKind()+"/"+ns] || isTemporary(o.GetName()) {
			continue
		}
		var x *unstructured.Unstructured
		switch {
		case o.GetKind() == "NetworkPolicy" && o.GetName() == denyPolicy:
			in, out := stays("Ingress", ns), stays("Egress", ns)
			if in || out {
				p.closed["network/"+ns] = true
			}
			if in && out {
				seen["NetworkPolicy/"+ns] = true
				continue
			}
			x = pause(ns, !in, !out)
		case o.GetKind() == "AuthorizationPolicy" && o.GetName() == noCalls:
			if stays("calls", ns) {
				p.closed["calls/"+ns], seen["AuthorizationPolicy/"+ns] = true, true
				continue
			}
			x = pauseCalls(ns)
		default:
			continue
		}
		seen[o.GetKind()+"/"+ns], p.paused[key(x)] = true, true
		p.temporary = append(p.temporary, x)
	}
	want := map[string]*unstructured.Unstructured{}
	for _, o := range to {
		want[key(o)] = o
	}
	for _, o := range from {
		next := want[key(o)]
		if next == nil || isTemporary(o.GetName()) || !p.closed[addsUp(o)] || asWanted(next, o) {
			continue
		}
		x := &unstructured.Unstructured{Object: map[string]any{"apiVersion": o.GetAPIVersion(), "kind": o.GetKind(), "spec": o.Object["spec"]}}
		x.SetNamespace(o.GetNamespace())
		x.SetName(pausePolicy + "-" + strings.TrimPrefix(o.GetName(), policyPrefix))
		x.SetLabels(map[string]string{managedByLabel: managedBy})
		p.temporary = append(p.temporary, x)
	}
	return p
}

// last says whether an old rule leaves only at the very end, because it may be all that keeps an app
// connected until then.
func (p passage) last(o *unstructured.Unstructured) bool { return p.closed[addsUp(o)] }

// spaceGone says whether something can't be written because its namespace was deleted, or is being deleted.
func spaceGone(err error) bool {
	var s apierrors.APIStatus
	if apierrors.IsNotFound(err) && errors.As(err, &s) {
		d := s.Status().Details
		return d != nil && d.Kind == "namespaces"
	}
	return apierrors.HasStatusCause(err, corev1.NamespaceTerminatingCause)
}

// Restore puts the wizard's policies back to the snapshot. It never touches other policies.
// A namespace that was deleted since then needs no rules, and mustn't keep the others from getting theirs.
func (c *Cluster) Restore(ctx context.Context, before Snapshot) error {
	return c.WithMutationOperation(ctx, "restore", func(m *Mutation) error { return m.Restore(ctx, before) })
}

// restore puts the policies back while the calling operation already holds the mutation guard.
func (c *Cluster) restore(ctx context.Context, before Snapshot) error {
	return c.restoreWithCheckpoint(ctx, before, nil)
}

// restoreWithCheckpoint records the pre-restore observation for a public mutation; internal
// rollback reuses the original Apply checkpoint rather than recording a new baseline.
func (c *Cluster) restoreWithCheckpoint(ctx context.Context, before Snapshot, checkpoint func(context.Context, Snapshot) error) error {
	now, err := c.managed(ctx)
	if err != nil {
		return err
	}
	if checkpoint != nil {
		if err := checkpoint(ctx, now); err != nil {
			return fmt.Errorf("persist before-state checkpoint: %w", err)
		}
	}
	way := passageFor(now, before)
	if err := together(ctx, way.temporary, func(ctx context.Context, x *unstructured.Unstructured) error {
		if err := c.put(ctx, x); err != nil && !apierrors.IsForbidden(err) && !spaceGone(err) {
			return fmt.Errorf("prepare %s: %w", x.GetNamespace(), err)
		}
		return nil
	}); err != nil {
		return err
	}
	keep, is := map[string]bool{}, map[string]*unstructured.Unstructured{}
	for _, o := range before {
		keep[key(o)] = true
	}
	for _, o := range now {
		is[key(o)] = o
	}
	if err := oneByOne(ctx, before, way, func(ctx context.Context, o *unstructured.Unstructured) error {
		clean := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": o.GetAPIVersion(), "kind": o.GetKind(),
			"metadata": map[string]any{"name": o.GetName()}, "spec": o.Object["spec"],
		}}
		clean.SetNamespace(o.GetNamespace())
		clean.SetLabels(o.GetLabels())
		clean.SetAnnotations(o.GetAnnotations())
		if cur := is[key(o)]; cur != nil && asWanted(clean, cur) {
			return nil
		}
		if err := c.put(ctx, clean); err != nil && !spaceGone(err) {
			return fmt.Errorf("restore %s: %w", o.GetName(), err)
		}
		return nil
	}); err != nil {
		return err
	}
	remove := func(ctx context.Context, o *unstructured.Unstructured) error {
		if err := c.remove(ctx, o); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("remove %s: %w", o.GetName(), err)
		}
		return nil
	}
	passing := map[string]bool{}
	for _, o := range way.temporary {
		passing[key(o)] = true
	}
	old, last := Snapshot{}, slices.Clone(way.temporary)
	for _, o := range slices.Backward(now) {
		switch {
		case keep[key(o)] || passing[key(o)]:
		case way.last(o) || isTemporary(o.GetName()):
			last = append(last, o)
		default:
			old = append(old, o)
		}
	}
	if err := oneByOne(ctx, old, way, remove); err != nil {
		return err
	}
	if err := together(ctx, last, remove); err != nil {
		return err
	}
	return c.settleGate(ctx, now, before)
}

// fewRules is how many we name one by one while they're applied.
const fewRules = 200

// progress says what was applied. For many rules, it only says so now and then.
func progress(emit func(Event), of int) func(string) {
	var mu sync.Mutex
	n, last := 0, 0
	return func(what string) {
		mu.Lock()
		defer mu.Unlock()
		n = min(n+1, of)
		at := 10 + 60*n/max(of, 1)
		if of > fewRules {
			if at == last {
				return
			}
			what = fmt.Sprintf("Applied %d of %d policies", n, of)
		}
		last = at
		emit(Event{"info", what, at})
	}
}

// together does something with a few objects at the same time, so that a large cluster doesn't take
// forever. It stops at the first problem.
func together(ctx context.Context, l []*unstructured.Unstructured, f func(context.Context, *unstructured.Unstructured) error) error {
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(8)
	for _, o := range l {
		g.Go(func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return f(ctx, o)
		})
	}
	return g.Wait()
}

// oneByOne does something with each rule in this order, except where the order can't matter: for rules
// that only watch the inside of an app, and for the network of a namespace that's paused or stays closed.
func oneByOne(ctx context.Context, l []*unstructured.Unstructured, way passage, f func(context.Context, *unstructured.Unstructured) error) error {
	free := func(o *unstructured.Unstructured) bool {
		if keeperOf(o) != nil {
			return true
		}
		switch o.GetKind() {
		case "NetworkPolicy", "CiliumNetworkPolicy":
			return way.closed["network/"+o.GetNamespace()] || way.paused["NetworkPolicy/"+o.GetNamespace()+"/"+pausePolicy]
		}
		return false
	}
	for len(l) > 0 {
		n := slices.IndexFunc(l, func(o *unstructured.Unstructured) bool { return free(o) != free(l[0]) })
		if n < 0 {
			n = len(l)
		}
		if free(l[0]) {
			if err := together(ctx, l[:n], f); err != nil {
				return err
			}
		} else {
			for _, o := range l[:n] {
				if err := f(ctx, o); err != nil {
					return err
				}
			}
		}
		l = l[n:]
	}
	return nil
}

// asWanted says whether the cluster already has exactly this rule, so that there's nothing to write.
func asWanted(want, have *unstructured.Unstructured) bool {
	return byKyverno(want) == byKyverno(have) && maps.Equal(want.GetLabels(), have.GetLabels()) &&
		maps.Equal(want.GetAnnotations(), have.GetAnnotations()) && same(want.Object["spec"], have.Object["spec"])
}

// RemoveAll takes away every policy, and the lists that they read.
func (c *Cluster) RemoveAll(ctx context.Context) error {
	return c.WithMutationOperation(ctx, "remove", func(m *Mutation) error { return m.RemoveAll(ctx) })
}

func (c *Cluster) removeAll(ctx context.Context, checkpoint func(context.Context, Snapshot) error) error {
	if err := c.restoreWithCheckpoint(ctx, nil, checkpoint); err != nil {
		return err
	}
	return errors.Join(c.removeRefused(ctx), c.removeScanned(ctx))
}

// Proof is the result of one test attack.
type Proof struct {
	Rule      string `json:"rule"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	App       string `json:"app,omitempty"`
	// Outcome is blocked, blocked-by-other, reported, allowed, absent, invalid or not-tested.
	Outcome string `json:"outcome"`
	Detail  string `json:"detail"`

	policy    string // that should have stopped it
	confirmed bool   // KubeArmor or Tetragon reported it, so nothing else stopped it
}

// compliantPod meets every rule. Attacks change exactly one thing in it.
func compliantPod() map[string]any {
	return map[string]any{"containers": []any{map[string]any{
		"name": "test", "image": "registry.k8s.io/pause:3.10",
		"resources": map[string]any{"requests": map[string]any{"cpu": "1m", "memory": "8Mi"}, "limits": map[string]any{"cpu": "10m", "memory": "16Mi"}},
		"securityContext": map[string]any{
			"runAsNonRoot": true, "runAsUser": int64(65535), "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
			"capabilities": map[string]any{"drop": []any{"ALL"}}, "seccompProfile": map[string]any{"type": "RuntimeDefault"},
		},
	}}}
}

// attackPod breaks one rule and follows all the others, so that a refusal can only come from that one.
func attackPod(r Rule) map[string]any {
	s := compliantPod()
	r.violate(s, s["containers"].([]any)[0].(map[string]any))
	return s
}

// tryPod asks the real API server, with every admission check, but stores and starts nothing.
func (c *Cluster) tryPod(ctx context.Context, ns string, spec map[string]any, labels ...map[string]string) error {
	_, err := c.tryPodAs(ctx, ns, spec, labels...)
	return err
}

// tryPodAs does the same, and returns the pod as it would be stored.
func (c *Cluster) tryPodAs(ctx context.Context, ns string, spec map[string]any, labels ...map[string]string) (*corev1.Pod, error) {
	pod := &corev1.Pod{}
	o := map[string]any{"metadata": map[string]any{"generateName": "diamondkube-test-", "namespace": ns}, "spec": spec}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o, pod); err != nil {
		return nil, err
	}
	for _, l := range labels {
		pod.Labels = l
	}
	return c.kube.CoreV1().Pods(ns).Create(ctx, pod, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
}

// Prove tries one attack per active rule and reports who stopped it.
func (c *Cluster) Prove(ctx context.Context) ([]Proof, error) {
	out := []Proof{}
	if c.policyAPI() {
		ps, err := c.managed(ctx)
		if err != nil {
			return nil, err
		}
		nss, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		var names []string
		for _, n := range nss.Items {
			if n.Status.Phase == corev1.NamespaceActive && !slices.Contains(systemNamespaces, n.Name) {
				names = append(names, n.Name)
			}
		}
		control := map[string]error{}
		rules := append(slices.Clone(Rules), knownImages(Choices{}, ImageFacts{}), exploitedImages(Choices{}, nil), scannedImages(nil, nil), sandboxedAgents(nil))
		for _, r := range rules {
			i := slices.IndexFunc(ps, func(o *unstructured.Unstructured) bool { return o.GetName() == policyPrefix+r.ID && !isLock(o) })
			if i < 0 {
				continue
			}
			twice := slices.ContainsFunc(ps, func(o *unstructured.Unstructured) bool {
				return o.GetName() == policyPrefix+r.ID && o.GetKind() == lockBindKind
			})
			pr := Proof{Rule: r.ID, Name: r.Attack}
			actions, _, _ := unstructured.NestedStringSlice(ps[i].Object, "spec", "validationActions")
			deny := slices.Contains(actions, "Deny")
			skip := excluded(ps[i])
			for _, n := range names {
				if !slices.Contains(skip, n) {
					pr.Namespace = n
					break
				}
			}
			if pr.Namespace == "" {
				pr.Outcome, pr.Detail = "reported", "Every namespace is set to report only, so nothing would block this."
				out = append(out, pr)
				continue
			}
			ctl, seen := control[pr.Namespace]
			if !seen {
				ctl = c.tryPod(ctx, pr.Namespace, compliantPod())
				control[pr.Namespace] = ctl
			}
			if ctl != nil {
				pr.Outcome, pr.Detail = "invalid", "A harmless pod was refused too, so this test proves nothing: "+ctl.Error()
				out = append(out, pr)
				continue
			}
			if r.ID == scannedRule && deny {
				c.proveGate(ctx, &pr, attackPod(r))
				out = append(out, pr)
				continue
			}
			err := c.tryPod(ctx, pr.Namespace, attackPod(r), r.labels)
			switch {
			case err == nil && deny:
				pr.Outcome, pr.Detail = "allowed", "The cluster accepted it. This rule isn't working."
				if r.ID == exploitedRule {
					pr.Detail = "The cluster accepted it, so Kyverno can't read the list of refused images. Look at the config map " + c.watcherName(RefusedList) + " in " + c.brandName() + "."
				}
			case err == nil:
				pr.Outcome, pr.Detail = "reported", "Accepted, because this rule only reports."
			case strings.Contains(err.Error(), lockKind+" '"+policyPrefix):
				by := ""
				if !strings.Contains(err.Error(), lockKind+" '"+policyPrefix+r.ID+"'") { // Kubernetes only names one of the rules that a pod breaks
					by = ", by another rule that this breaks too"
				}
				pr.Outcome, pr.Detail = "blocked", "Kubernetes itself refused the pod"+by+", so that also works when Kyverno is off. Kyverno refused a Deployment with it, by the policy "+policyPrefix+r.ID+"."
				if err := c.tryDeployment(ctx, pr.Namespace, attackPod(r), r.labels); err == nil {
					pr.Outcome, pr.Detail = "allowed", "Kubernetes itself refused the pod, but Kyverno accepted a Deployment with it. Its rule isn't working."
				} else if !strings.Contains(err.Error(), policyPrefix+r.ID) {
					pr.Outcome, pr.Detail = "blocked-by-other", "Kubernetes itself refused the pod. A Deployment with it was refused too, but not by Kyverno's rule: "+shorten(err.Error())
				}
			case twice && strings.Contains(err.Error(), policyPrefix+r.ID):
				pr.Outcome, pr.Detail = "allowed", "Kyverno refused it, but Kubernetes itself would have let it in. With Kyverno off, this could start."
			case strings.Contains(err.Error(), policyPrefix+r.ID):
				pr.Outcome, pr.Detail = "blocked", "Kyverno refused it with the policy "+policyPrefix+r.ID+"."
			case apierrors.IsForbidden(err) || apierrors.IsInvalid(err) || apierrors.IsBadRequest(err):
				pr.Outcome, pr.Detail = "blocked-by-other", err.Error()
			default:
				pr.Outcome, pr.Detail = "invalid", "The test couldn't finish: "+err.Error()
			}
			out = append(out, pr)
		}
		out = append(out, c.proveExceptions(ctx, ps, names)...)
		pr, err := c.proveSigned(ctx, ps, names)
		if err != nil {
			return nil, err
		}
		out = append(out, pr...)
	}
	return out, nil
}

// excluded returns the namespaces a "NotIn" policy leaves out.
func excluded(o *unstructured.Unstructured) []string {
	ex, _, _ := unstructured.NestedSlice(o.Object, "spec", "matchConstraints", "namespaceSelector", "matchExpressions")
	if len(ex) == 0 {
		return nil
	}
	m, _ := ex[0].(map[string]any)
	v, _, _ := unstructured.NestedStringSlice(m, "values")
	return v
}
