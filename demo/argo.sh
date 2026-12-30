#!/usr/bin/env bash
# Installs the real Argo CD, as its makers publish it. For tests.
set -euo pipefail
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
# A manifest goes through a checksum before it reaches kubectl.
curl -fsSL --retry 5 --retry-delay 3 -o "$tmp/install.yaml" https://raw.githubusercontent.com/argoproj/argo-cd/v3.6.7/manifests/install.yaml
echo "d66136c93d0bb5af563e5dc784dfdf1276e13a2e2dbcd559454c84ebebcfbb04  $tmp/install.yaml" | sha256sum -c - >/dev/null
manifest=$(cat "$tmp/install.yaml")
# These come from three registries. If one refuses for a moment, Kubernetes waits longer and longer before it asks again.
# Amazon's sometimes refuses for many minutes ("toomanyrequests"). What we need from there is a copy of an image from
# Docker Hub, which Google copies too. So we take that one, and give it the name that Argo CD asks for.
node=${KIND_NODE:-diamondkube-control-plane}
if docker inspect "$node" > /dev/null 2>&1; then
  images=$(sed -n 's/^ *image: //p' <<< "$manifest" | sort -u)
  while IFS= read -r image; do
    [ -n "$image" ] || continue
    for try in 1 2 3 4 5 6; do
      docker exec "$node" crictl pull "$image" && break
      copy=${image/#public.ecr.aws\/docker\//mirror.gcr.io/}
      [ "$copy" = "$image" ] || { docker exec "$node" crictl pull "$copy" && docker exec "$node" ctr -n k8s.io images tag "$copy" "$image"; } && break
      if [ "$try" = 6 ]; then exit 1; fi
      sleep 10
    done
  done <<< "$images"
  manifest=${manifest//imagePullPolicy: Always/imagePullPolicy: IfNotPresent} # they're here now, so it needn't ask again
fi
kubectl create namespace argocd
kubectl apply -n argocd --server-side --force-conflicts -f - <<< "$manifest"
for x in $(kubectl get deployments,statefulsets -n argocd -o name); do kubectl rollout status -n argocd "$x" --timeout=4m; done
