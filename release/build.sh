#!/bin/bash
# Builds the downloads of a release: one archive for each system, and their checksums.
# usage: release/build.sh VERSION FOLDER, on a commit with the tag VERSION and without other changes
set -euo pipefail
version=${1:?say which version, such as v0.1.0}
out=$(realpath -m "${2:?say which folder to write to}")
cd "$(dirname "$0")/.."
mkdir -p "$out"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
release/licenses.sh "$work/LICENSES.txt"
cp LICENSE "$work/"
when=$(git log -1 --format=%cI) # the same commit gives the same archives, whenever it's built
for system in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os=${system%/*} arch=${system#*/} program=diamondkube
  [ "$os" != windows ] || program=diamondkube.exe
  CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -ldflags='-s -w' -o "$work/$program" .
  # Go takes the version from the tag. If that's wrong, the program couldn't say which one it is.
  go version -m "$work/$program" | grep -qP "^\tmod\tgithub.com/cyberpunk042/diamondkube\t\Q$version\E(\t|$)" || { echo "the program doesn't say that it's $version" >&2; exit 1; }
  touch -d "$when" "$work"/*
  name="diamondkube_${version#v}_${os}_$arch"
  if [ "$os" = windows ]; then (cd "$work" && TZ=UTC zip -qX "$out/$name.zip" "$program" LICENSE LICENSES.txt)
  else tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner -cf - "$program" LICENSE LICENSES.txt | gzip -9n > "$out/$name.tar.gz"; fi
  rm "$work/$program"
done
(cd "$out" && sha256sum diamondkube_* > checksums.txt && cat checksums.txt)
