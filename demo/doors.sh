#!/usr/bin/env bash
# Installs something real that lets visitors in, for tests.
# Use: demo/doors.sh traefik, or after demo/istio.sh: demo/doors.sh istio
set -euo pipefail
if [ "$1" = traefik ]; then # as an Ingress controller, and as a gateway
  curl -fsSL --retry 6 --retry-delay 5 https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml | kubectl apply --server-side -f -
  helm install traefik traefik --repo https://traefik.github.io/charts --version 43.4.0 -n traefik --create-namespace --wait --timeout 4m \
    --set service.spec.type=ClusterIP --set providers.kubernetesGateway.enabled=true --set gateway.listeners.web.namespacePolicy.from=All
else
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
fi
