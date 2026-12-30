#!/usr/bin/env bash
# Installs something real that lets visitors in, for tests.
# Use: demo/doors.sh traefik, envoy, contour or kong, or after demo/istio.sh: demo/doors.sh istio
set -euo pipefail
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
get() { # name, url, sha256 — a manifest goes through a checksum before it reaches kubectl
  curl -fsSL --retry 6 --retry-delay 5 -o "$tmp/$1" "$2"
  echo "$3  $tmp/$1" | sha256sum -c - >/dev/null
}
case "${1:?usage: doors.sh traefik|envoy|contour|kong|istio}" in
traefik) # as an Ingress controller, and as a gateway
  get standard-install.yaml https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml 4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1
  kubectl apply --server-side -f "$tmp/standard-install.yaml"
  helm install traefik traefik --repo https://traefik.github.io/charts --version 43.4.0 -n traefik --create-namespace --wait --timeout 4m \
    --set service.spec.type=ClusterIP --set providers.kubernetesGateway.enabled=true --set gateway.listeners.web.namespacePolicy.from=All
  ;;
envoy) # Envoy Gateway, which keeps the pods of every gateway in its own namespace
  helm install eg oci://docker.io/envoyproxy/gateway-helm --version v1.10.1 -n envoy-gateway-system --create-namespace --wait --timeout 4m
  kubectl apply -f - <<'Y'
apiVersion: v1
kind: Namespace
metadata: {name: ways-door}
---
apiVersion: gateway.envoyproxy.io/v1alpha1
kind: EnvoyProxy
metadata: {name: door, namespace: envoy-gateway-system}
spec: {provider: {type: Kubernetes, kubernetes: {envoyService: {name: door, type: ClusterIP}}}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: GatewayClass
metadata: {name: eg}
spec:
  controllerName: gateway.envoyproxy.io/gatewayclass-controller
  parametersRef: {group: gateway.envoyproxy.io, kind: EnvoyProxy, name: door, namespace: envoy-gateway-system}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: door, namespace: ways-door}
spec: {gatewayClassName: eg, listeners: [{name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}]}
Y
  kubectl wait -n ways-door gateway/door --for=condition=Programmed --timeout=3m
  ;;
contour) # as an Ingress controller
  get contour.yaml https://raw.githubusercontent.com/projectcontour/contour/v1.34.0/examples/render/contour.yaml 7258085a960b429715cb328b9935fc91a9919908aa911357df32654bea0c5842
  kubectl apply --server-side -f "$tmp/contour.yaml"
  kubectl apply -f - <<'Y'
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata: {name: contour}
spec: {controller: projectcontour.io/ingress-controller}
Y
  kubectl rollout status -n projectcontour deployment/contour --timeout=3m
  kubectl rollout status -n projectcontour daemonset/envoy --timeout=3m
  ;;
kong) # as an Ingress controller
  get kong.yaml https://raw.githubusercontent.com/Kong/kubernetes-ingress-controller/v3.5.16/test/e2e/manifests/all-in-one-dbless.yaml 69348aef73ec25f6e025c10489c4832663f5bb02353d1ec136896ca1a072bb34
  kubectl apply --server-side -f "$tmp/kong.yaml"
  for d in ingress-kong proxy-kong; do kubectl rollout status -n kong deployment/$d --timeout=4m; done
  ;;
istio)
  kubectl apply -f - <<'Y'
apiVersion: v1
kind: Namespace
metadata: {name: ways-door}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: door, namespace: ways-door}
spec: {gatewayClassName: istio, listeners: [{name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}]}
Y
  until kubectl get -n ways-door deployment/door-istio >/dev/null 2>&1; do sleep 2; done
  kubectl rollout status -n ways-door deployment/door-istio --timeout=3m
  ;;
*) echo "usage: doors.sh traefik|envoy|contour|kong|istio" >&2; exit 2 ;;
esac
