#!/usr/bin/env bash
# Fills a test registry with images that are signed, unsigned, and signed by someone else.
# Usage: demo/sign.sh REGISTRY FOLDER. The keys are written to FOLDER. Needs crane, cosign and notation.
# With VAULT_ADDR and VAULT_TOKEN, it also signs with a key that never leaves that Vault.
set -euo pipefail
registry=$1 out=$2 image=docker.io/library/busybox:1.38.0
mkdir -p "$out"
export COSIGN_PASSWORD=""
for who in you stranger; do
  [ -f "$out/$who.key" ] || cosign generate-key-pair --output-key-prefix "$out/$who"
done
for name in signed unsigned stranger moved built half notary notary-stranger large vault; do
  # Different content, so a signature for one can't fit another
  crane mutate "$image" --platform linux/amd64 --label "test=$name" --tag "$registry/shop/$name:1.0"
done
# The transparency log is public, so test signatures stay out of it.
sign() { cosign sign --yes --key "$out/$1.key" --tlog-upload=false --use-signing-config=false "$registry/shop/$2@$(crane digest "$registry/shop/$2:1.0")"; }
sign you signed
sign stranger stranger
# "moved" was signed, and then someone replaced the image behind the same version tag
sign you moved
crane copy "$registry/shop/unsigned:1.0" "$registry/shop/moved:1.0"

# "built" also proves how it was built, and lists what's inside. "half" only does the first.
cat > "$out/provenance.json" <<'JSON'
{"buildDefinition": {"buildType": "https://actions.github.io/buildtypes/workflow/v1",
  "externalParameters": {"workflow": {"repository": "https://github.com/acme/shop", "ref": "refs/heads/main", "path": ".github/workflows/release.yml"}},
  "resolvedDependencies": [{"uri": "git+https://github.com/acme/shop@refs/heads/main", "digest": {"gitCommit": "0123456789abcdef0123456789abcdef01234567"}}]},
 "runDetails": {"builder": {"id": "https://github.com/acme/shop/.github/workflows/release.yml@refs/heads/main"}}}
JSON
cat > "$out/sbom.json" <<'JSON'
{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"type": "application", "name": "busybox", "version": "1.38.0"}, {"type": "library", "name": "musl", "version": "1.2.5"}]}
JSON
exact() { echo "$registry/shop/$1@$(crane digest "$registry/shop/$1:1.0")"; }
state() { cosign attest --yes --key "$1" --tlog-upload=false --use-signing-config=false --type "$2" --predicate "$out/$3" "$(exact "$4")"; }
sign you built
state "$out/you.key" slsaprovenance1 provenance.json built
state "$out/you.key" cyclonedx sbom.json built
sign you half
state "$out/you.key" slsaprovenance1 provenance.json half
# Someone else's statement about it doesn't count
state "$out/stranger.key" cyclonedx sbom.json half

# A longer key, as some clouds make them, needs another way to hash
if [ ! -f "$out/large.key" ]; then
  openssl ecparam -name secp384r1 -genkey -noout -out "$out/large.pem"
  cosign import-key-pair --yes --key "$out/large.pem" --output-key-prefix "$out/large"
fi
sign large large

# Notary's own signatures, with a certificate
export XDG_CONFIG_HOME=$out/notation
for who in you stranger; do
  [ -f "$out/$who.crt" ] || { notation cert generate-test "$who.test" && cp "$XDG_CONFIG_HOME/notation/localkeys/$who.test.crt" "$out/$who.crt"; }
done
notation sign --insecure-registry --key you.test "$(exact notary)"
notation sign --insecure-registry --key stranger.test "$(exact notary-stranger)"

if [ -n "${VAULT_ADDR:-}" ]; then
  ask() { curl -fsS -H "X-Vault-Token: $VAULT_TOKEN" "$@"; }
  ask "$VAULT_ADDR/v1/sys/mounts/transit" >/dev/null 2>&1 || ask -d '{"type": "transit"}' "$VAULT_ADDR/v1/sys/mounts/transit"
  ask -d '{"type": "ecdsa-p256"}' "$VAULT_ADDR/v1/transit/keys/images" >/dev/null
  cosign sign --yes --key hashivault://images --tlog-upload=false --use-signing-config=false "$(exact vault)"
  cosign public-key --key hashivault://images > "$out/vault.pub"
fi
