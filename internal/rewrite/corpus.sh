#!/usr/bin/env bash
# Compares hundreds of old policies with what this package makes of them. Kyverno itself is the judge.
# usage: internal/rewrite/corpus.sh [FOLDER], where the downloads stay for the next time. It takes about a minute.
set -euo pipefail
cd "$(dirname "$0")"
work=${1:-$(mktemp -d)}
mkdir -p "$work"
work=$(cd "$work" && pwd)
[[ $(uname -sm) == "Linux x86_64" ]] || { echo "This needs Linux on x86_64: the checksums are for those programs." >&2; exit 1; }

get() { # version, sha256: Kyverno's command line
  [[ -x $work/$1/kyverno ]] && return
  mkdir -p "$work/$1"
  curl -sfL --retry 3 -o "$work/$1.tar.gz" "https://github.com/kyverno/kyverno/releases/download/v$1/kyverno-cli_v$1_linux_x86_64.tar.gz"
  echo "$2  $work/$1.tar.gz" | sha256sum -c - >/dev/null
  tar -xzf "$work/$1.tar.gz" -C "$work/$1" kyverno
}
get 1.19.2 357eaf1df8bc24ddd5a73979fadeaae6a032e8710f11af264229756e4956bf4a # the last one that runs the old kind
get 1.20.0 06b8f3ca7b5626473be8fb4d343ad54ab84e317142766f72420e7d44b80942e2

# Git checks by itself that this is really that commit, the end of release-1.16.
commit=1d6975a0f9d2dd69c9066cf417e98e2e0674da68
if [[ ! -d $work/policies/.git ]]; then
  git init -q "$work/policies"
  git -C "$work/policies" fetch -q --depth 1 https://github.com/kyverno/policies "$commit"
  git -C "$work/policies" checkout -q FETCH_HEAD
fi

CORPUS=$work/policies KYVERNO_OLD=$work/1.19.2/kyverno KYVERNO_NEW=$work/1.20.0/kyverno go test -tags corpus -count=1 -v -run 'TestCorpus|TestBothVersions' .
