#!/usr/bin/env bash
# Installs the real Argo CD, as its makers publish it. For tests.
set -euo pipefail
manifest=$(curl -fsSL --retry 5 --retry-delay 3 https://raw.githubusercontent.com/argoproj/argo-cd/v3.6.7/manifests/install.yaml)
# These come from three registries. If one refuses for a moment, Kubernetes waits longer and longer before it asks again.
node=${KIND_NODE:-diamondkube-control-plane}
if docker inspect "$node" > /dev/null 2>&1; then
  for image in $(sed -n 's/^ *image: //p' <<< "$manifest" | sort -u); do
    for try in 1 2 3 4 5 6; do
      docker exec "$node" crictl pull "$image" && break
      if [ "$try" = 6 ]; then exit 1; fi
      sleep 10
    done
  done
fi
kubectl create namespace argocd
kubectl apply -n argocd --server-side --force-conflicts -f - <<< "$manifest"
for x in $(kubectl get deployments,statefulsets -n argocd -o name); do kubectl rollout status -n argocd "$x" --timeout=4m; done
