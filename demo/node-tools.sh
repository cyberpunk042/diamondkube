#!/usr/bin/env bash
# Writes what the makers of tools like Longhorn and Calico publish into a folder. Nothing is
# installed. A test uses these files to see that no rule of ours stops them.
# usage: demo/node-tools.sh <folder> [charts]    (charts needs helm)
set -euo pipefail
mkdir -p "$1"; cd "$1"
get() { curl -fsSL --retry 5 --retry-delay 3 -o "$1.yaml" "https://raw.githubusercontent.com/$2"; }
get longhorn longhorn/longhorn/v1.13.1/deploy/longhorn.yaml
get metallb metallb/metallb/v0.16.2/config/manifests/metallb-native.yaml
get tigera-operator projectcalico/calico/v3.33.1/manifests/tigera-operator.yaml
get rook rook/rook/v1.21.5/deploy/examples/operator.yaml
# This one is made for kube-system, which our rules skip. Calico's operator puts the same in its own.
get calico projectcalico/calico/v3.33.1/manifests/calico.yaml
sed -i 's/namespace: kube-system/namespace: calico-system/' calico.yaml
get flannel flannel-io/flannel/v0.29.0/Documentation/kube-flannel.yml
curl -fsSL --retry 5 --retry-delay 3 -o antrea.yaml https://github.com/antrea-io/antrea/releases/download/v2.8.0/antrea.yml
sed -i 's/namespace: kube-system/namespace: antrea-system/' antrea.yaml
[ "${2:-}" = charts ] || exit 0
chart() { helm template "$1" "$2" --repo "$3" -n "$4" "${@:5}" > "$1.yaml"; }
chart falco falco https://falcosecurity.github.io/charts falco
chart node-exporter prometheus-node-exporter https://prometheus-community.github.io/helm-charts monitoring
chart fluent-bit fluent-bit https://fluent.github.io/helm-charts logging
chart velero velero https://vmware-tanzu.github.io/helm-charts velero --set deployNodeAgent=true --set configuration.backupStorageLocation[0].provider=aws --set configuration.backupStorageLocation[0].bucket=x --set initContainers=null
chart cilium cilium https://helm.cilium.io cilium
chart tetragon tetragon https://helm.cilium.io tetragon --version 1.8.0 --set rthooks.enabled=true --set rthooks.interface=nri-hook
chart tracee tracee https://aquasecurity.github.io/helm-charts tracee
chart neuvector core https://neuvector.github.io/neuvector-helm neuvector
# Istio's own release holds its charts.
istio=1.32.2
curl -fsSL --retry 5 --retry-delay 3 "https://github.com/istio/istio/releases/download/$istio/istio-$istio-linux-amd64.tar.gz" | tar xz
helm template istio-cni "istio-$istio/manifests/charts/istio-cni" -n istio-system > istio-cni.yaml
helm template ztunnel "istio-$istio/manifests/charts/ztunnel" -n istio-system > ztunnel.yaml
