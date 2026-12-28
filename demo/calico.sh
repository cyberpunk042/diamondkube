#!/usr/bin/env bash
# Gives a kind cluster without a network the real Calico, installed as its own guide says.
# The cluster needs demo/calico-kind.yaml.
set -euo pipefail
at=https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests
kubectl create -f "$at/v3_projectcalico_org.yaml"
kubectl create -f "$at/tigera-operator.yaml"
kubectl wait --for=condition=Established --timeout=60s crd/installations.operator.tigera.io 2>/dev/null ||
  { sleep 20; kubectl wait --for=condition=Established --timeout=60s crd/installations.operator.tigera.io; }
kubectl create -f "$at/custom-resources.yaml"
for _ in $(seq 60); do kubectl get tigerastatus calico goldmane whisker >/dev/null 2>&1 && break; sleep 3; done
kubectl wait --for=condition=Available --timeout=6m tigerastatus --all
kubectl wait --for=condition=Ready --timeout=2m nodes --all
