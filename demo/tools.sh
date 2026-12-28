#!/usr/bin/env bash
# Installs the real cert-manager and Vault, and an app that uses both. For tests: this Vault keeps
# nothing, and its password is public.
set -euo pipefail
helm install cert-manager cert-manager --repo https://charts.jetstack.io --version v1.22.0 -n cert-manager --create-namespace --set crds.enabled=true --wait --timeout 5m &
helm install vault vault --repo https://helm.releases.hashicorp.com --version 0.35.0 -n vault --create-namespace --set server.dev.enabled=true --wait --timeout 5m &
wait -n; wait -n

kubectl exec -i -n vault vault-0 -- sh -eu <<'IN'
export VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=root
vault auth enable kubernetes
vault write auth/kubernetes/config kubernetes_host=https://kubernetes.default.svc
vault kv put secret/wallet pin=opened-by-vault
vault secrets enable pki
vault write -field=certificate pki/root/generate/internal common_name=shop.test ttl=24h >/dev/null
vault write pki/roles/shop allowed_domains=shop.test allow_subdomains=true max_ttl=2h
vault policy write wallet - <<P
path "secret/data/wallet" { capabilities = ["read"] }
path "pki/sign/shop" { capabilities = ["update"] }
P
vault write auth/kubernetes/role/wallet bound_service_account_names=wallet bound_service_account_namespaces=wallet policies=wallet ttl=1h
IN

kubectl apply -f - <<'Y'
apiVersion: v1
kind: Namespace
metadata: {name: wallet}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: wallet, namespace: wallet}
---
# cert-manager signs in to Vault as the wallet
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: sign-in, namespace: wallet}
rules: [{apiGroups: [""], resources: [serviceaccounts/token], resourceNames: [wallet], verbs: [create]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: sign-in, namespace: wallet}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: sign-in}
subjects: [{kind: ServiceAccount, name: cert-manager, namespace: cert-manager}]
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: vault, namespace: wallet}
spec:
  vault:
    server: http://vault.vault.svc:8200
    path: pki/sign/shop
    auth: {kubernetes: {role: wallet, mountPath: /v1/auth/kubernetes, serviceAccountRef: {name: wallet, audiences: ["https://kubernetes.default.svc.cluster.local"]}}}
---
# Nobody answers at this address. It's here so that there is a certificate service in the settings.
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata: {name: web}
spec:
  acme:
    server: https://acme.example.invalid/directory
    privateKeySecretRef: {name: web}
    solvers: [{http01: {ingress: {ingressClassName: none}}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: wallet, namespace: wallet}
spec:
  selector: {matchLabels: {app: wallet}}
  template:
    metadata:
      labels: {app: wallet}
      annotations:
        vault.hashicorp.com/agent-inject: "true"
        vault.hashicorp.com/role: wallet
        vault.hashicorp.com/agent-inject-secret-pin: secret/data/wallet
    spec:
      serviceAccountName: wallet
      terminationGracePeriodSeconds: 1
      containers: [{name: wallet, image: "docker.io/library/busybox:1.38.0", command: [sleep, "100000"]}]
Y
kubectl wait -n wallet issuer/vault --for=condition=Ready --timeout=60s
kubectl rollout status -n wallet deployment/wallet --timeout=2m
