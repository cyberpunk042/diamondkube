#!/bin/sh
# Makes the audit policy, and a new key that encrypts the secrets, for demo/audited-kind.yaml.
set -eu
dir=${DIAMONDKUBE_AUDITED_DIR:-$(mktemp -d)}
mkdir -p "$dir" && chmod 700 "$dir"
cat > "$dir/policy.yaml" <<END
apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
- level: Metadata
  userGroups: ["system:serviceaccounts"]
- level: None
END
[ -f "$dir/encryption.yaml" ] || cat > "$dir/encryption.yaml" <<END
apiVersion: apiserver.config.k8s.io/v1
kind: EncryptionConfiguration
resources:
- resources: [secrets]
  providers:
  - secretbox: {keys: [{name: one, secret: $(head -c 32 /dev/urandom | base64)}]}
  - identity: {}
END
