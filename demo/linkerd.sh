#!/usr/bin/env bash
# Installs the real Linkerd with its own command line tool, and puts the demo shop into the mesh.
set -euo pipefail
version=edge-26.12.5
# GitHub sometimes answers 503.
kubectl get crd gateways.gateway.networking.k8s.io >/dev/null 2>&1 ||
  curl -fsSL --retry 6 --retry-delay 5 https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml | kubectl apply --server-side -f -
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 6 --retry-delay 5 -o "$tmp/linkerd" "https://github.com/linkerd/linkerd2/releases/download/$version/linkerd2-cli-$version-linux-amd64"
echo "c140f9b376790810f72402cbdfdd36a1a4d44eebcb99ff05daf2477a62359838  $tmp/linkerd" | sha256sum -c - >/dev/null
chmod +x "$tmp/linkerd"
"$tmp/linkerd" install --crds | kubectl apply --server-side -f -
"$tmp/linkerd" install "$@" | kubectl apply --server-side -f -
for part in identity destination proxy-injector; do kubectl rollout status -n linkerd "deployment/linkerd-$part" --timeout=5m; done
for ns in payments frontend batch; do kubectl annotate namespace "$ns" linkerd.io/inject=enabled --overwrite; done
# If nobody answers yet, Kubernetes starts pods without a proxy, and says nothing.
adds_proxy() { kubectl run probe -n payments --image=probe --dry-run=server -o yaml | grep linkerd-proxy >/dev/null; }
for try in $(seq 45); do adds_proxy && break; [ "$try" -lt 45 ]; sleep 2; done
# A proxy only comes with a new pod.
kubectl rollout restart -n payments deployment/checkout-api
kubectl rollout restart -n frontend deployment/storefront
kubectl rollout restart -n batch statefulset/legacy-worker
kubectl rollout status -n payments deployment/checkout-api --timeout=3m
kubectl rollout status -n frontend deployment/storefront --timeout=3m
kubectl rollout status -n batch statefulset/legacy-worker --timeout=3m
