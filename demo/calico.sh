#!/usr/bin/env bash
# Gives a kind cluster without a network the real Calico, installed as its own guide says.
# The cluster needs demo/calico-kind.yaml.
set -euo pipefail
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
at=https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests
# GitHub sometimes answers 503. A manifest goes through a checksum before it reaches kubectl.
get() { # name, url, sha256
  curl -fsSL --retry 6 --retry-delay 5 -o "$tmp/$1" "$2"
  echo "$3  $tmp/$1" | sha256sum -c - >/dev/null
  kubectl create -f "$tmp/$1"
}
get v3_projectcalico_org.yaml "$at/v3_projectcalico_org.yaml" 1a9327071c6e7e4f3945ec65b7cc519bfff6e4fec5bbbebce3eb21e5073b5917
get tigera-operator.yaml "$at/tigera-operator.yaml" 45b60c303e2f00c94bf742fe198a83c435157cd7be3e064cae153afae6d54694
kubectl wait --for=condition=Established --timeout=60s crd/installations.operator.tigera.io 2>/dev/null ||
  { sleep 20; kubectl wait --for=condition=Established --timeout=60s crd/installations.operator.tigera.io; }
get custom-resources.yaml "$at/custom-resources.yaml" 4fb598a7fce1ad1f8bbfb9004f5efcdb835082e92e06323cb7b8ce60260ed891
for _ in $(seq 60); do kubectl get tigerastatus calico goldmane whisker >/dev/null 2>&1 && break; sleep 3; done
kubectl wait --for=condition=Available --timeout=6m tigerastatus --all
kubectl wait --for=condition=Ready --timeout=2m nodes --all
