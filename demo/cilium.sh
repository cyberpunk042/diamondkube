#!/usr/bin/env bash
# Gives a kind cluster without a network the real Cilium, installed as its own guide says.
# The cluster needs demo/cilium-kind.yaml.
set -euo pipefail
helm upgrade --install cilium cilium --repo https://helm.cilium.io --version 1.20.6 -n kube-system \
  --set image.pullPolicy=IfNotPresent --set ipam.mode=kubernetes --set hubble.relay.enabled=true --wait --timeout 6m
kubectl wait --for=condition=Ready --timeout=2m nodes --all
for _ in $(seq 40); do kubectl get crd ciliumnetworkpolicies.cilium.io ciliumclusterwidenetworkpolicies.cilium.io >/dev/null 2>&1 && break; sleep 3; done
kubectl wait --for=condition=Established --timeout=60s crd/ciliumnetworkpolicies.cilium.io crd/ciliumclusterwidenetworkpolicies.cilium.io
