#!/bin/bash
# Prints what a release says about itself: its part of CHANGELOG.md, and how to install and check it.
# usage: release/notes.sh VERSION
set -euo pipefail
version=${1:?say which version}
cd "$(dirname "$0")/.."
part=$(awk -v v="$version" '/^## /{on = ($2 == v); next} on' CHANGELOG.md)
[ -n "${part//[[:space:]]/}" ] || { echo "CHANGELOG.md has no part about $version" >&2; exit 1; }
# Links in the changelog are relative, but a release is read elsewhere.
# Only http(s) links are already absolute: `[^)h]` used to spare every
# link starting with h, so docs/how-it-works.md stayed relative and 404ed.
# Rewrite each `](...)` one at a time: an awk loop, not one sed, so a
# link that starts with h is told apart from one that is absolute.
awk -v base="https://github.com/cyberpunk042/diamondkube/blob/$version/" '
{
  out = ""; rest = $0
  while (match(rest, /\]\([^)]*\)/)) {
    out = out substr(rest, 1, RSTART - 1)
    link = substr(rest, RSTART + 2, RLENGTH - 3)
    if (link ~ /^https?:\/\//) out = out "](" link ")"
    else out = out "](" base link ")"
    rest = substr(rest, RSTART + RLENGTH)
  }
  print out rest
}' <<< "$part"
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
