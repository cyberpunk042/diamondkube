#!/usr/bin/env bash
# Installs something real that lets visitors in, for tests.
# Use: demo/doors.sh traefik, envoy, contour or kong, or after demo/istio.sh: demo/doors.sh istio
set -euo pipefail
if [ "$1" = traefik ]; then # as an Ingress controller, and as a gateway
  curl -fsSL --retry 6 --retry-delay 5 https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml | kubectl apply --server-side -f -
  helm install traefik traefik --repo https://traefik.github.io/charts --version 43.4.0 -n traefik --create-namespace --wait --timeout 4m \
    --set service.spec.type=ClusterIP --set providers.kubernetesGateway.enabled=true --set gateway.listeners.web.namespacePolicy.from=All
elif [ "$1" = envoy ]; then # Envoy Gateway, which keeps the pods of every gateway in its own namespace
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
elif [ "$1" = contour ]; then # as an Ingress controller
  curl -fsSL --retry 6 --retry-delay 5 https://raw.githubusercontent.com/projectcontour/contour/v1.34.0/examples/render/contour.yaml | kubectl apply --server-side -f -
  kubectl apply -f - <<'Y'
apiVersion: networking.k8s.io/v1
kind: IngressClass
metadata: {name: contour}
spec: {controller: projectcontour.io/ingress-controller}
Y
  kubectl rollout status -n projectcontour deployment/contour --timeout=3m
  kubectl rollout status -n projectcontour daemonset/envoy --timeout=3m
elif [ "$1" = kong ]; then # as an Ingress controller
  curl -fsSL --retry 6 --retry-delay 5 https://raw.githubusercontent.com/Kong/kubernetes-ingress-controller/v3.5.16/test/e2e/manifests/all-in-one-dbless.yaml | kubectl apply --server-side -f -
  for d in ingress-kong proxy-kong; do kubectl rollout status -n kong deployment/$d --timeout=4m; done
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
