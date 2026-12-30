#!/bin/bash
# Runs the tests for real clusters against the pretend one of the browser demo. Each gets a cluster of its own, and
# several run at once. So we know that it behaves like a real one wherever these tests look.
# usage: demo/pretend.sh [TEST…], such as TestProve or e2e-apps. The ones in a browser need "npm --prefix ui ci" first.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# With Go's race detector: these tests do much at once, in our code and in the pretend cluster.
go build -race -o "$work/demo" ./cmd/demo
go build -race -o diamondkube .
go test -race -c -tags cluster -o "$work/guard.test" ./internal/guard
# Not here: what needs a tool that the pretend cluster doesn't have, such as a service mesh, or pods that write logs.
[ $# -gt 0 ] || set -- TestAppByAppOnTheCluster TestBrief TestDenyByDefaultOnTheCluster TestDenyPutsEverythingBack TestDiamond \
  TestExportRebuildsEverything TestFixes TestMeshIsLeftAlone TestMoveOnTheCluster TestNetwork TestPreviewMatchesCluster TestProve TestReachIsTrue TestRefusalsAreFound \
  TestReportOnTheCluster TestReview TestRunningJobFinishes TestUndoAndSafety TestUndoWithoutANamespace TestWatch TestWatcherIsAccepted \
  e2e e2e-apps e2e-ask
one() {
  "$work/demo" -apps demo/shop.yaml -kubeconfig "$work/$1.config" > /dev/null 2> "$work/$1.cluster" &
  local cluster=$! ok=yes began=$SECONDS
  for _ in $(seq 100); do [ -s "$work/$1.config" ] && break; sleep 0.1; done
  if [[ $1 == e2e* ]]; then
    KUBECONFIG="$work/$1.config" node "ui/$1.js" > "$work/$1.log" 2>&1 || ok=
  else
    (cd internal/guard && DIAMONDKUBE_TEST_KUBECONFIG="$work/$1.config" "$work/guard.test" -test.run "^$1\$" -test.v -test.timeout 8m) > "$work/$1.log" 2>&1 || ok=
    grep -q -- "^--- PASS: $1 " "$work/$1.log" || ok= # one that was skipped proves nothing
  fi
  kill "$cluster" 2>/dev/null || true # it may already have ended on its own
  ! grep -q "DATA RACE" "$work/$1.log" "$work/$1.cluster" || ok=
  if [ $ok ]; then echo "ok    $1 ($((SECONDS - began)) s)"; else echo "FAIL  $1"; cat "$work/$1.log" "$work/$1.cluster"; return 1; fi
}
export -f one
export work
printf '%s\n' "$@" | xargs -P 12 -I{} bash -c 'one {} 2>/dev/null'
