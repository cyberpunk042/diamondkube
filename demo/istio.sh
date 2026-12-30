#!/usr/bin/env bash
# Installs the real Istio with its own charts, and puts the demo shop into the mesh.
# Use: demo/istio.sh ambient, or demo/istio.sh sidecar
set -euo pipefail
mode=${1:-ambient} version=1.32.2
# GitHub sometimes answers 503. The gateway manifest goes through a checksum first.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
kubectl get crd gateways.gateway.networking.k8s.io >/dev/null 2>&1 || {
  curl -fsSL --retry 6 --retry-delay 5 -o "$tmp/gateway.yaml" https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml
  echo "4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1  $tmp/gateway.yaml" | sha256sum -c - >/dev/null
  kubectl apply --server-side -f "$tmp/gateway.yaml"
}
curl -fsSL --retry 6 --retry-delay 5 -o "$tmp/istio.tgz" "https://github.com/istio/istio/releases/download/$version/istio-$version-linux-amd64.tar.gz"
echo "a9aedb1cc3ba5fb70bad60cc18799711ef3d7f51ddd1ab4c89b7c15cc375ff11  $tmp/istio.tgz" | sha256sum -c - >/dev/null
tar -xzf "$tmp/istio.tgz" -C "$tmp"
charts=$tmp/istio-$version/manifests/charts
add() { helm upgrade --install "$1" "$charts/$2" -n istio-system --create-namespace --wait --timeout 5m "${@:3}"; }
add istio-base base
if [ "$mode" = ambient ]; then
  add istiod istio-control/istio-discovery --set profile=ambient
  add istio-cni istio-cni --set profile=ambient
  add ztunnel ztunnel
  label=istio.io/dataplane-mode=ambient
else
  add istiod istio-control/istio-discovery
  label=istio-injection=enabled
fi
for ns in payments frontend batch; do
  kubectl label namespace "$ns" istio.io/dataplane-mode- istio-injection- >/dev/null
  kubectl label namespace "$ns" "$label"
done
if [ "$mode" != ambient ]; then # a sidecar only comes with a new pod
  kubectl rollout restart -n payments deployment/checkout-api
  kubectl rollout restart -n frontend deployment/storefront
  kubectl rollout restart -n batch statefulset/legacy-worker
fi
kubectl rollout status -n payments deployment/checkout-api --timeout=3m
kubectl rollout status -n frontend deployment/storefront --timeout=3m
kubectl rollout status -n batch statefulset/legacy-worker --timeout=3m
