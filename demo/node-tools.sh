#!/usr/bin/env bash
# Writes what the makers of tools like Longhorn and Calico publish into a folder. Nothing is
# installed. A test uses these files to see that no rule of ours stops them.
# usage: demo/node-tools.sh <folder> [charts]    (charts needs helm)
set -euo pipefail
mkdir -p "$1"; cd "$1"
get() { # name, url, sha256 — a manifest goes through a checksum before it lands in the folder
  curl -fsSL --retry 5 --retry-delay 3 -o "$1.yaml" "$2"
  echo "$3  $1.yaml" | sha256sum -c - >/dev/null
}
get longhorn https://raw.githubusercontent.com/longhorn/longhorn/v1.13.1/deploy/longhorn.yaml 6838d79cf6ceee1a075e821cd55f078bb55b22122519494760bb4e3b200e594d
get metallb https://raw.githubusercontent.com/metallb/metallb/v0.16.2/config/manifests/metallb-native.yaml e5f7c268f114c446dc60aaad71b7cabf861f637743e033e354d7d48592807c6d
get tigera-operator https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/tigera-operator.yaml 45b60c303e2f00c94bf742fe198a83c435157cd7be3e064cae153afae6d54694
get rook https://raw.githubusercontent.com/rook/rook/v1.21.5/deploy/examples/operator.yaml 3fd2fe4706665a80fea34f9e33448724ef6542bc3895b0da200aa5d0dd4776b6
# This one is made for kube-system, which our rules skip. Calico's operator puts the same in its own.
get calico https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/calico.yaml 3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495
sed -i 's/namespace: kube-system/namespace: calico-system/' calico.yaml
get flannel https://raw.githubusercontent.com/flannel-io/flannel/v0.29.0/Documentation/kube-flannel.yml ce6648c9361be12c2fd9e6fc0d9bdce1905bc73d619bc8e8ff426737c6b29415
curl -fsSL --retry 5 --retry-delay 3 -o antrea.yaml https://github.com/antrea-io/antrea/releases/download/v2.8.0/antrea.yml
echo "10a7923da366825ac9c7634bbe7756a9a91a1398ee2dbd013ca1d8a182165a1a  antrea.yaml" | sha256sum -c - >/dev/null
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
# Istio's own release holds its charts. Same hash as demo/istio.sh, for the same archive.
istio=1.32.2
curl -fsSL --retry 5 --retry-delay 3 -o istio.tgz "https://github.com/istio/istio/releases/download/$istio/istio-$istio-linux-amd64.tar.gz"
echo "a9aedb1cc3ba5fb70bad60cc18799711ef3d7f51ddd1ab4c89b7c15cc375ff11  istio.tgz" | sha256sum -c - >/dev/null
tar xz -f istio.tgz
helm template istio-cni "istio-$istio/manifests/charts/istio-cni" -n istio-system > istio-cni.yaml
helm template ztunnel "istio-$istio/manifests/charts/ztunnel" -n istio-system > ztunnel.yaml
