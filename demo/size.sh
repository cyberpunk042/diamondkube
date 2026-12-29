#!/usr/bin/env bash
# Adds a pretend company to a cluster: 200 nodes, and 100 teams with 20 apps of 3 copies each. Kwok plays
# the nodes, so nothing really runs there. Everything else is real. Use a cluster you can throw away.
set -euo pipefail
dir=$(mktemp -d)
from=https://github.com/kubernetes-sigs/kwok/releases/download/v0.8.0
curl -fsSL --retry 5 "$from/kwok-linux-amd64" -o "$dir/kwok"
curl -fsSL --retry 5 "$from/stage-fast.yaml" -o "$dir/stage.yaml"
sha256sum -c - <<S
f5a4385a2ae1b9dd7f8acae18e002a75c0ebba124ae9d7259aa8dadb50711f46  $dir/kwok
2f28d95564ec43056c0873f7a25ac7d2a5bba4c8496c72f8b3ee73fd4f54ee24  $dir/stage.yaml
S
chmod +x "$dir/kwok"
nohup "$dir/kwok" --kubeconfig "${KUBECONFIG:-$HOME/.kube/config}" --config "$dir/stage.yaml" --manage-all-nodes=false \
  --manage-nodes-with-label-selector type=kwok --cidr 10.99.0.0/16 >"$dir/kwok.log" 2>&1 &

python3 - "$dir" <<'P'
import json, sys
teams, apps, copies, nodes, files = 100, 20, 3, 200, 4
taint = {'key': 'kwok.x-k8s.io/node', 'value': 'fake', 'effect': 'NoSchedule'}
out = [open(f'{sys.argv[1]}/{i}.yaml', 'w') for i in range(files)]
def add(i, o): print('---\n' + json.dumps(o), file=out[i % files])
for i in range(nodes):
    room = {'cpu': '32', 'memory': '256Gi', 'pods': '110'}
    add(i, {'apiVersion': 'v1', 'kind': 'Node', 'metadata': {'name': f'pretend-{i:03}', 'labels': {'type': 'kwok', 'kubernetes.io/os': 'linux'}, 'annotations': {'kwok.x-k8s.io/node': 'fake'}},
            'spec': {'taints': [taint]}, 'status': {'allocatable': room, 'capacity': room}})
for n in range(teams):
    ns = f'team-{n:03}'
    add(n, {'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': ns}})
    for a in range(apps):
        name = f'app-{a:02}'
        labels = {'app': name}
        # Each app calls the next one, and some also call another team. Half of them say so in a config map.
        calls = [f'http://app-{(a + 1) % apps:02}:80'] + ([f'http://{name}.team-{(n + 1) % teams:03}.svc.cluster.local:80'] if a % 4 == 0 else [])
        c = {'name': 'c', 'image': f'registry.example.com/{ns}/{name}@sha256:{n * 100 + a:064x}', 'ports': [{'containerPort': 8080}]}
        if a % 2:
            add(n, {'apiVersion': 'v1', 'kind': 'ConfigMap', 'metadata': {'name': name, 'namespace': ns}, 'data': {f'CALL_{i}': x for i, x in enumerate(calls)} | {'more': 'x' * 4000}})
            c['envFrom'] = [{'configMapRef': {'name': name}}]
        else:
            c['env'] = [{'name': f'CALL_{i}', 'value': x} for i, x in enumerate(calls)]
        if a % 5: # the others break a few rules
            c['securityContext'] = {'runAsNonRoot': True, 'allowPrivilegeEscalation': False, 'capabilities': {'drop': ['ALL']}, 'seccompProfile': {'type': 'RuntimeDefault'}}
        add(n, {'apiVersion': 'v1', 'kind': 'Service', 'metadata': {'name': name, 'namespace': ns}, 'spec': {'selector': labels, 'ports': [{'port': 80, 'targetPort': 8080}]}})
        add(n, {'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': name, 'namespace': ns, 'labels': labels}, 'spec': {'replicas': copies, 'selector': {'matchLabels': labels},
                'template': {'metadata': {'labels': labels}, 'spec': {'containers': [c], 'nodeSelector': {'type': 'kwok'}, 'tolerations': [taint | {'operator': 'Equal'}]}}}})
P
all=()
for i in 0 1 2 3; do kubectl create -f "$dir/$i.yaml" >/dev/null & all+=($!); done
for p in "${all[@]}"; do wait "$p"; done
for _ in $(seq 200); do
  ready=$(kubectl get deployments -A --no-headers | awk '/^team-/ && $3 == "3/3"' | wc -l)
  echo "$ready of 2000 apps are ready"
  [ "$ready" = 2000 ] && exit 0
  sleep 5
done
tail -20 "$dir/kwok.log"
exit 1
