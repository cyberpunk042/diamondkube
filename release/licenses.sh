#!/bin/bash
# Writes the licenses of everything that ends up in the program, for all systems and the browser demo.
# usage: release/licenses.sh FILE
set -euo pipefail
out=$(realpath -m "${1:?say which file to write}")
cd "$(dirname "$0")/.."
list() { GOOS=$1 GOARCH=$2 go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}	{{.Dir}}	{{$.Dir}}{{end}}{{end}}' "$3"; }
{ list linux amd64 .; list darwin arm64 .; list windows amd64 .; list js wasm ./cmd/demo; } | sort -u > "$out.list"
{
  echo "DiamondKube is under the Apache License 2.0. It contains the work of others, under these licenses."
  section() { printf '\n%s\n%s\n%s\n\n' "$(printf '=%.0s' {1..100})" "$1" "$(printf '=%.0s' {1..100})"; }
  section "The Go programming language: the standard library"
  cat "$(go env GOROOT)/LICENSE"
  section "The font Inter"
  cat internal/web/static/inter-LICENSE.txt
  section "The font JetBrains Mono"
  cat internal/web/static/jetbrains-mono-LICENSE.txt
  # A package can have a license of its own, below its module's. So look in every folder on the way to it.
  for module in $(cut -f1 "$out.list" | uniq); do
    files=$(awk -F'\t' -v m="$module" '$1 == m { d = $3; while (length(d) >= length($2)) { print d; sub("/[^/]*$", "", d) } }' "$out.list" | sort -u |
      while read -r d; do find "$d" -maxdepth 1 -type f \( -iname 'license*' -o -iname 'licence*' -o -iname 'copying*' -o -iname 'notice*' \) ! -name '*.go' | sort; done)
    [ -n "$files" ] || { echo "no license found for $module" >&2; exit 1; }
    while read -r f; do section "$module: $(basename "$f")"; cat "$f"; done <<< "$files"
  done
} > "$out"
rm "$out.list"
