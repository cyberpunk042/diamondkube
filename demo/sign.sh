#!/usr/bin/env bash
# Fills a test registry with images that are signed, unsigned, and signed by someone else.
# Usage: demo/sign.sh REGISTRY FOLDER. The keys are written to FOLDER. Needs crane and cosign.
set -euo pipefail
registry=$1 out=$2 image=docker.io/library/busybox:1.38.0
mkdir -p "$out"
export COSIGN_PASSWORD=""
for who in you stranger; do
  [ -f "$out/$who.key" ] || cosign generate-key-pair --output-key-prefix "$out/$who"
done
for name in signed unsigned stranger moved; do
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
