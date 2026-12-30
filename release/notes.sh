#!/bin/bash
# Prints what a release says about itself: its part of CHANGELOG.md, and how to install and check it.
# usage: release/notes.sh VERSION
set -euo pipefail
version=${1:?say which version}
cd "$(dirname "$0")/.."
part=$(awk -v v="$version" '/^## /{on = ($2 == v); next} on' CHANGELOG.md)
[ -n "${part//[[:space:]]/}" ] || { echo "CHANGELOG.md has no part about $version" >&2; exit 1; }
# Links in the changelog are relative, but a release is read elsewhere.
sed "s#](\([^)h][^)]*\))#](https://github.com/cyberpunk042/diamondkube/blob/$version/\1)#g" <<< "$part"
cat <<END

## Get it

**[How to install it, and how to check the download](https://github.com/cyberpunk042/diamondkube/blob/$version/docs/install.md)**, or without installing anything: [the demo in your browser](https://cyberpunk042.github.io/diamondkube/).

| Your computer | File |
|---|---|
| Linux, Intel or AMD | \`diamondkube_${version#v}_linux_amd64.tar.gz\` |
| Linux, ARM | \`diamondkube_${version#v}_linux_arm64.tar.gz\` |
| Mac with Apple's processor | \`diamondkube_${version#v}_darwin_arm64.tar.gz\` |
| Mac with Intel's processor | \`diamondkube_${version#v}_darwin_amd64.tar.gz\` |
| Windows, Intel or AMD | \`diamondkube_${version#v}_windows_amd64.zip\` |
| Windows, ARM | \`diamondkube_${version#v}_windows_arm64.zip\` |

The checksums are in \`checksums.txt\`, which GitHub's servers signed for this repository.
END
