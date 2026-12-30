#!/bin/bash
# Tries a built program on this system, with the pretend cluster of the browser demo. On Windows, Git's Bash runs it.
# usage: release/try.sh PROGRAM [VERSION]
set -euo pipefail
program=$(cd "$(dirname "${1:?say which program}")" && pwd)/$(basename "$1") version=${2:-}
cd "$(dirname "$0")/.."
work=$(mktemp -d)
exe=$(go env GOEXE)
go build -o "$work/demo$exe" ./cmd/demo
cd "$work"
running=()
trap 'kill "${running[@]}" 2>/dev/null || true' EXIT
fail() { echo "FAIL  $1"; cat ./*.txt; exit 1; }
soon() { for _ in $(seq 100); do "$@" && return; sleep 0.2; done; return 1; }

"$program" version | tee version.txt
[ -z "$version" ] || grep -q "^DiamondKube $version " version.txt || fail "it should be $version"
./demo"$exe" -kubeconfig config > demo.txt 2>&1 &
running+=($!)
soon test -s config || fail "the pretend cluster didn't start"

# It ends with 1 if a cluster is below the level that you ask for, and with 2 if it couldn't look.
code=0; "$program" clusters -kubeconfig config -least baseline > clusters.txt 2>&1 || code=$?
[ $code = 1 ] || fail "it should find a weak cluster"
"$program" report -kubeconfig config > report.txt 2>&1 || fail "the report"
ls diamondkube-report* > /dev/null || fail "the report wasn't written"

"$program" -kubeconfig config > page.txt 2>&1 &
running+=($!)
soon grep -q '#' page.txt || fail "the page didn't start"
link=$(grep -o 'http://[^ ]*' page.txt | tr -d '\r') url=${link%#*} secret=${link#*#}
curl -fsS "$url" | grep -q '<title>DiamondKube' || fail "no page"
curl -fsS -H "X-DiamondKube-Token: $secret" "${url}api/diamond" | grep -q '"facets"' || fail "no diamond"
! curl -fsS "${url}api/diamond" > /dev/null 2>&1 || fail "it answers without the secret"
echo "It works on $(go env GOOS)/$(go env GOARCH)"
