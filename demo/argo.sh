#!/usr/bin/env bash
# Installs the real Argo CD, as its makers publish it. For tests.
set -euo pipefail
kubectl create namespace argocd
kubectl apply -n argocd --server-side --force-conflicts -f https://raw.githubusercontent.com/argoproj/argo-cd/v3.6.7/manifests/install.yaml
for x in $(kubectl get deployments,statefulsets -n argocd -o name); do kubectl rollout status -n argocd "$x" --timeout=4m; done
