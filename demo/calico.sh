#!/usr/bin/env bash
# Gives a kind cluster without a network the real Calico, installed as its own guide says.
# The cluster needs demo/calico-kind.yaml.
set -euo pipefail
at=https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests
# GitHub sometimes answers 503.
add() { curl -fsSL --retry 6 --retry-delay 5 "$at/$1" | kubectl create -f -; }
add v3_projectcalico_org.yaml
add tigera-operator.yaml
kubectl wait --for=condition=Established --timeout=60s crd/installations.operator.tigera.io 2>/dev/null ||
  { sleep 20; kubectl wait --for=condition=Established --timeout=60s crd/installations.operator.tigera.io; }
add custom-resources.yaml
for _ in $(seq 60); do kubectl get tigerastatus calico goldmane whisker >/dev/null 2>&1 && break; sleep 3; done
kubectl wait --for=condition=Available --timeout=6m tigerastatus --all
kubectl wait --for=condition=Ready --timeout=2m nodes --all
