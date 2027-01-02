#!/usr/bin/env bash
# Operational acceptance test for the real observe-only controller image.
# Requires a disposable Kind cluster named diamondkube-controller with Kyverno
# and the image loaded into its nodes. Never uses the ambient kubeconfig context.
set -euo pipefail

context=kind-diamondkube-controller
ns=controller-smoke
name=$ns-reconciler
lease=diamondkube-reconciler-leader
image=diamondkube.test/diamondkube:ci
binary=${1:?usage: controller-smoke.sh PATH_TO_DIAMONDKUBE}
tmp=$(mktemp -d)

k() {
    kubectl --context "$context" "$@"
}
# Keep failure diagnostics in the CI log without leaking the mounted Secret.
cleanup() {
    local rc=$?
    if (( rc != 0 )); then
        k -n "$ns" get deployment,pods,pvc,leases -o wide || true
        k -n "$ns" describe pods || true
        k -n "$ns" logs -l "app.kubernetes.io/name=$name" --all-containers --tail=40 || true
        k -n "$ns" logs -l "app.kubernetes.io/name=$name" --all-containers --previous --tail=40 || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

# All eventual assertions are bounded, with a specific diagnostic on timeout.
wait_for() {
    local description=$1 seconds=$2
    shift 2
    local deadline=$((SECONDS + seconds))
    until "$@"; do
        if (( SECONDS >= deadline )); then
            echo "Timed out: $description" >&2
            return 1
        fi
        sleep 2
    done
    echo "Passed: $description"
}
pod() {
    k -n "$ns" get pods -l "app.kubernetes.io/name=$name" -o json |
        jq -er '[.items[] | select(.metadata.deletionTimestamp == null)] | if length == 1 then .[0].metadata.name else empty end'
}
endpoint() {
    local p
    p=$(pod) || return 1
    k --request-timeout=10s get --raw "/api/v1/namespaces/$ns/pods/$p:9464/proxy/$1"
}
healthy_cycle() {
    local observed
    observed=$(endpoint status 2>/dev/null) || return 1
    jq -e --argjson after "$1" '
        .cycle > $after and .mode == "observe" and .stage == "done"
        and .reconciliation == "drift-detected" and .executed == false and (.err // "") == ""
    ' <<<"$observed" >/dev/null || return 1
    endpoint healthz >/dev/null 2>&1 || return 1
    printf '%s\n' "$observed" > "$tmp/status.json"
}
cycle() {
    jq -er '.cycle' "$tmp/status.json"
}
restart_count() {
    local p
    p=$(pod) || return 1
    k -n "$ns" get pod "$p" -o json |
        jq -er '.status.containerStatuses[] | select(.name == "reconciler") | .restartCount'
}
first_logged_cycle() {
    k -n "$ns" logs "$1" | awk 'match($0,/cycle=[0-9]+/) && !seen++ {print substr($0,RSTART+6,RLENGTH-6)}'
}
lease_field() {
    k -n "$ns" get lease "$lease" -o "jsonpath={.spec.$1}"
}
renewed() {
    local h r
    h=$(lease_field holderIdentity) || return 1
    r=$(lease_field renewTime) || return 1
    [[ "$h" == "$1" && -n "$r" && "$r" != "$2" ]]
}
denied_observation() {
    local observed
    observed=$(endpoint status 2>/dev/null) || return 1
    jq -e '.executed == false and ((.err // "") | contains("forbidden"))' <<<"$observed" >/dev/null || return 1
    endpoint livez >/dev/null 2>&1 || return 1
    # Liveness remains available, but readiness must be unhealthy.
    if endpoint healthz >/dev/null 2>&1; then return 1; fi
    printf '%s\n' "$observed" > "$tmp/status.json"
}
failed_container() {
    local p logs
    p=$(pod) || return 1
    if [[ "$p" == "$1" ]]; then return 1; fi
    k -n "$ns" get pod "$p" -o json |
        jq -e '.status.containerStatuses[]? | select(.name == "reconciler") | .lastState.terminated.exitCode > 0' >/dev/null || return 1
    logs=$(k -n "$ns" logs "$p" --previous 2>/dev/null) || return 1
    grep -q 'append controller evidence' <<<"$logs"
}
lost_leadership() {
    local count p logs
    p=$(pod) || return 1
    [[ "$p" == "$1" ]] || return 1
    count=$(restart_count) || return 1
    (( count > $2 )) || return 1
    logs=$(k -n "$ns" logs "$p" --previous 2>/dev/null) || return 1
    grep -q 'reconciler leadership lost' <<<"$logs"
}
assert_read_only() {
    local verb resource
    for verb in create update patch delete; do
        for resource in validatingpolicies.policies.kyverno.io networkpolicies.networking.k8s.io; do
            [[ $(k auth can-i "$verb" "$resource" --namespace "$ns" --as "system:serviceaccount:$ns:$name" 2>/dev/null || true) == no ]]
        done
    done
    [[ $(k auth can-i list secrets -n "$ns" --as "system:serviceaccount:$ns:$name" 2>/dev/null || true) == no ]]
    [[ $(k auth can-i create leases.coordination.k8s.io -n kube-system --as "system:serviceaccount:$ns:$name" 2>/dev/null || true) == no ]]
    [[ $(k auth can-i create leases.coordination.k8s.io -n "$ns" --as "system:serviceaccount:$ns:$name") == yes ]]
}
no_policy_writes() {
    k get validatingpolicies -l app.kubernetes.io/managed-by=diamondkube -o json | jq -e '.items | length == 0' >/dev/null
    k get networkpolicies -A -l app.kubernetes.io/managed-by=diamondkube -o json | jq -e '.items | length == 0' >/dev/null
    k -n kube-system get leases -o json | jq -e 'all(.items[]; .metadata.name != "diamondkube-mutation")' >/dev/null
}

# Use a strict desired admission policy with no applied record: real drift must
# be visible, without authorizing or creating policies. The namespace is unique
# to this disposable cluster and enforces restricted Pod Security.
k create namespace "$ns"
k label namespace "$ns" pod-security.kubernetes.io/enforce=restricted
cat > "$tmp/intent.yaml" <<'YAML'
apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata:
  name: controller-smoke
spec:
  protection:
    admission: strict
  remediation:
    mode: controlled
YAML
"$binary" reconcile -intent "$tmp/intent.yaml" -validate
"$binary" reconcile -manifest -brand "$ns" -image "$image" -every 5s -leader-elect -watch > "$tmp/controller.yaml"
k -n "$ns" create secret generic "$name-config" --from-file="intent.yaml=$tmp/intent.yaml"
k apply -f "$tmp/controller.yaml"
assert_read_only
no_policy_writes
k -n "$ns" rollout status "deployment/$name" --timeout=180s
wait_for "healthy observe-only drift report" 90 healthy_cycle 1
endpoint metrics | grep 'diamondkube_reconcile_executed 0'
seed=$(cycle)
holder=$(lease_field holderIdentity)
renew_time=$(lease_field renewTime)
[[ -n "$holder" && -n "$renew_time" ]]
wait_for "same leader renews its Lease" 45 renewed "$holder" "$renew_time"
wait_for "at least one more completed cycle" 60 healthy_cycle "$seed"

# Restart the process in a new pod on the same claim. Check the FIRST logged
# cycle, not just eventual counter growth (which could hide a reset to zero).
old_pod=$(pod)
old_claim=$(k -n "$ns" get pvc "$name-state" -o jsonpath='{.metadata.uid}')
k -n "$ns" delete pod "$old_pod" --wait=true --timeout=90s
wait_for "replacement pod is healthy" 120 healthy_cycle "$seed"
new_pod=$(pod)
[[ "$new_pod" != "$old_pod" ]]
[[ $(k -n "$ns" get pvc "$name-state" -o jsonpath='{.metadata.uid}') == "$old_claim" ]]
first_cycle=$(first_logged_cycle "$new_pod")
[[ "$first_cycle" =~ ^[0-9]+$ ]] && (( first_cycle > seed ))
echo "Passed: first replacement cycle resumed from persistent state"

# Revoke ONLY the observation ClusterRoleBinding, leaving Lease rights intact.
# The same process must become unready but remain live and recover after RBAC
# restoration. This models API authorization interruption, not network failure.
p=$(pod)
restarts=$(restart_count)
k delete clusterrolebinding "$name"
wait_for "observation denied while liveness remains available" 90 denied_observation
failed_cycle=$(cycle)
k -n "$ns" wait --for=condition=Ready=false "pod/$p" --timeout=120s
k apply -f "$tmp/controller.yaml"
wait_for "observation recovers after RBAC restoration" 240 healthy_cycle "$failed_cycle"
k -n "$ns" wait --for=condition=Ready "pod/$p" --timeout=90s
[[ $(pod) == "$p" && $(restart_count) == "$restarts" ]]

# A foreign holder with a fresh 120-second Lease forces the active worker to
# exit. Only the test administrator removes this injected Lease after proving
# the loss; the controller's own role cannot delete the mutation Lease.
k -n "$ns" patch lease "$lease" --type=merge -p '{"spec":{"holderIdentity":"ci-foreign-holder","leaseDurationSeconds":120,"renewTime":"'"$(date -u +%Y-%m-%dT%H:%M:%S.%6NZ)"'"}}'
wait_for "worker exits on leadership loss" 100 lost_leadership "$p" "$restarts"
[[ $(lease_field holderIdentity) == ci-foreign-holder ]]
k -n "$ns" delete lease "$lease"
wait_for "controller resumes after injected Lease is removed" 120 healthy_cycle "$failed_cycle"
[[ $(lease_field holderIdentity) != ci-foreign-holder ]]

# Mount the SAME claim read-only to inject an actual filesystem write failure.
# Confirm a nonzero container exit and the explicit evidence-persistence error.
p=$(pod)
safe_cycle=$(cycle)
wait_for "complete another cycle before fault" 60 healthy_cycle "$safe_cycle"
k -n "$ns" patch deployment "$name" --type=strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"reconciler","volumeMounts":[{"name":"state","mountPath":"/var/lib/diamondkube","readOnly":true}]}]}}}}'
wait_for "read-only state volume stops the process" 150 failed_container "$p"
k -n "$ns" patch deployment "$name" --type=strategic -p '{"spec":{"template":{"spec":{"containers":[{"name":"reconciler","volumeMounts":[{"name":"state","mountPath":"/var/lib/diamondkube","readOnly":false}]}]}}}}'
wait_for "read-write volume restored and controller resumes" 150 healthy_cycle "$safe_cycle"
first_cycle=$(first_logged_cycle "$(pod)")
[[ "$first_cycle" =~ ^[0-9]+$ ]] && (( first_cycle > safe_cycle ))
no_policy_writes

# Stop the writer before an independent read-only verification of the entire
# evidence chain from the claim, using the same shipping CLI image.
k -n "$ns" scale "deployment/$name" --replicas=0
no_controller_pods() {
    k -n "$ns" get pods -l "app.kubernetes.io/name=$name" -o json | jq -e '.items | length == 0' >/dev/null
}
wait_for "all controller pods stopped" 90 no_controller_pods
cat <<YAML | k apply -f -
apiVersion: v1
kind: Pod
metadata:
  name: evidence-verifier
  namespace: $ns
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    fsGroup: 65532
    seccompProfile: {type: RuntimeDefault}
  containers:
    - name: verifier
      image: $image
      args: ["govern", "-evidence", "/state/evidence", "-json"]
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities: {drop: ["ALL"]}
      volumeMounts:
        - {name: state, mountPath: /state, readOnly: true}
  volumes:
    - name: state
      persistentVolumeClaim: {claimName: $name-state, readOnly: true}
YAML
k -n "$ns" wait --for=jsonpath='{.status.phase}'=Succeeded pod/evidence-verifier --timeout=120s
cluster=$(k get namespace kube-system -o jsonpath='{.metadata.uid}')
k -n "$ns" logs evidence-verifier | jq -e --arg cluster "$cluster" '
    length >= 3 and all(.[]; .cluster == $cluster and .mutationOutcome == "skipped")
' >/dev/null
no_policy_writes
echo "Passed: persisted evidence chain verified; no managed policy or mutation Lease created"
