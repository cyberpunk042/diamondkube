#!/usr/bin/env bash
# Installs the real Agent Sandbox, and gVisor on the only node of a kind cluster. For tests.
set -euo pipefail
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 5 --retry-delay 3 -o "$tmp/sandbox.yaml" https://github.com/kubernetes-sigs/agent-sandbox/releases/download/v1.0.15/sandbox.yaml
echo "6a53e333b2215da7e80ae64e540b19186ce4fe077faa49588964b36742aa48ac  $tmp/sandbox.yaml" | sha256sum -c - >/dev/null
kubectl apply --server-side -f "$tmp/sandbox.yaml"
kubectl rollout status -n agent-sandbox-system deployment/agent-sandbox-controller --timeout=3m

curl -fsSL --retry 5 --retry-delay 3 -o "$tmp/gvisor.tar.bz2" https://storage.googleapis.com/gvisor/releases/release/20261230.0/x86_64/gvisor.tar.bz2
echo "6cf891ee9207a05b1ee5807924c2d61b78f55f5379fb21f73480da0a39d07bb0b32ae2236e2e918fdaf8d97411452934fe79bd4a0875c57fe8b75494d2f6e1d0  $tmp/gvisor.tar.bz2" | sha512sum -c - >/dev/null
mkdir "$tmp/gvisor" && tar -xjf "$tmp/gvisor.tar.bz2" -C "$tmp/gvisor"
node=${KIND_NODE:-diamondkube-control-plane}
docker cp "$tmp/gvisor/." "$node:/usr/local/bin/"
docker exec -i "$node" sh -eu <<'IN'
# containerd 2 has another name for this part of its settings than containerd 1.
part=io.containerd.grpc.v1.cri
grep -q 'io.containerd.cri.v1.runtime' /etc/containerd/config.toml && part=io.containerd.cri.v1.runtime
printf '\n[plugins."%s".containerd.runtimes.runsc]\n  runtime_type = "io.containerd.runsc.v1"\n' "$part" >> /etc/containerd/config.toml
systemctl restart containerd
IN
kubectl apply -f - <<'Y'
apiVersion: node.k8s.io/v1
kind: RuntimeClass
metadata: {name: gvisor}
handler: runsc
Y
kubectl wait --for=condition=Ready node --all --timeout=2m
