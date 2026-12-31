#!/usr/bin/env bash
# A cluster whose Kyverno was upgraded while it still had policies of the old kind. First they block, and after the
# upgrade nothing runs them. It needs an empty cluster, such as one that kind made.
set -euo pipefail
cd "$(dirname "$0")/.."

chart() { helm upgrade --install kyverno oci://ghcr.io/kyverno/charts/kyverno -n kyverno --create-namespace --wait --timeout 5m \
  --set features.policyExceptions.enabled=true --set features.policyExceptions.namespace=kyverno "$@"; }
# A pod that breaks the policy, but that nobody keeps
try() { kubectl run old-kind --image=registry.k8s.io/pause:latest --dry-run=server 2>&1; }

chart --version 3.9.2 # Kyverno 1.19.2, the last one that runs the old kind
# Its pod can be ready a moment before its address answers on every node.
for _ in $(seq 30); do kubectl apply --dry-run=server -f demo/old-policies.yaml 2>&1 | grep 'failed to call webhook' >/dev/null || break; sleep 2; done
kubectl apply -f demo/old-policies.yaml
kubectl wait --for=condition=Ready clusterpolicy --all --timeout=2m
for _ in $(seq 30); do
  if ! said=$(try); then break; fi
  said="" && sleep 2
done
grep -q "Use a fixed tag" <<<"$said" || { echo "The old policy should block here: $said" >&2; exit 1; }

chart --version 3.10.0 --set upgrade.acknowledgeLegacyPoliciesNotEnforced=true
for _ in $(seq 30); do
  if said=$(try); then echo "Now nothing blocks it: $said"; exit 0; fi
  sleep 2
done
echo "The old policy still blocks: $said" >&2
exit 1
