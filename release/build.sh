#!/bin/bash
# Builds the downloads of a release: one archive for each system, and their checksums.
# usage: release/build.sh VERSION FOLDER, on a commit with the tag VERSION and without other changes
# Needs GNU grep (grep -qP) and a clean tree: it refuses to build from changed code.
set -euo pipefail
version=${1:?say which version, such as v0.1.0}
out=$(realpath -m "${2:?say which folder to write to}")
cd "$(dirname "$0")/.."
[ -z "$(git status --porcelain)" ] || { echo "the working tree has other changes. Commit or stash them first." >&2; exit 1; }
mkdir -p "$out"
built=()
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
  if [ "$os" = windows ]; then file="$name.zip"; else file="$name.tar.gz"; fi
  built+=("$file")
  if [ "$os" = windows ]; then (cd "$work" && TZ=UTC zip -qX "$out/$file" "$program" LICENSE LICENSES.txt)
  else tar -C "$work" --sort=name --owner=0 --group=0 --numeric-owner -cf - "$program" LICENSE LICENSES.txt | gzip -9n > "$out/$file"; fi
  rm "$work/$program"
done
# Only the archives built here, in a stable order — never a stray file left in the folder.
(cd "$out" && sha256sum "${built[@]}" | sort > checksums.txt && cat checksums.txt)
