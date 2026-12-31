#!/bin/bash
# Installs a release with Homebrew and with Krew on this computer, from files that aren't published yet.
# usage: release/try-packages.sh VERSION [FOLDER], with the archives and the checksums.txt of release/build.sh
# Without a folder, it builds the program for this computer only, on a commit with the tag VERSION.
# Needs brew and git. It takes the installed program away again.
set -euo pipefail
version=${1:?say which version, such as v0.1.0}
dist=${2:+$(realpath "$2")}
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if [ -z "$dist" ]; then
  dist="$work/dist"
  mkdir "$dist"
  CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o "$work/diamondkube" .
  # The other systems get the same archive. Nothing opens those here
  for name in darwin_arm64.tar.gz darwin_amd64.tar.gz linux_arm64.tar.gz linux_amd64.tar.gz windows_arm64.zip windows_amd64.zip; do
    tar -czf "$dist/diamondkube_${version#v}_$name" -C "$work" diamondkube
  done
  (cd "$dist" && { sha256sum diamondkube_* 2>/dev/null || shasum -a 256 diamondkube_*; } > checksums.txt)
fi
# A runner may have no kubectl. That only finds the plugin and starts it, so then we do
plugin() { if command -v kubectl > /dev/null; then kubectl diamondkube "$@"; else kubectl-diamondkube "$@"; fi; }
says() { "$@" version | tee /dev/stderr | grep -q "^DiamondKube $version "; }

# Homebrew only takes formulas from a repository, which can be a folder
release/packages.sh "$version" "$dist/checksums.txt" "$work/tap" "file://$dist"
git -C "$work/tap" init -q -b main
git -C "$work/tap" add -A
git -C "$work/tap" -c user.name=test -c user.email=test@example.com commit -qm test
tap=diamondkube-test/try
trap 'brew uninstall --force "$tap/diamondkube" >/dev/null 2>&1 || true; brew untap --force "$tap" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1
brew tap "$tap" "$work/tap"
brew install "$tap/diamondkube"
brew test "$tap/diamondkube"
says "$(brew --prefix)/bin/diamondkube"
PATH="$(brew --prefix)/bin:$PATH" says plugin
brew style "$tap/diamondkube"
brew uninstall "$tap/diamondkube"

# Krew
os=$(uname -s | tr '[:upper:]' '[:lower:]') arch=$(uname -m)
case $arch in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
krew=v0.5.0
curl -fsSL "https://github.com/kubernetes-sigs/krew/releases/download/$krew/krew-${os}_$arch.tar.gz" -o "$work/krew.tar.gz"
tar -xzf "$work/krew.tar.gz" -C "$work" "./krew-${os}_$arch"
export KREW_ROOT="$work/krew"
"$work/krew-${os}_$arch" install --manifest="$work/tap/plugins/diamondkube.yaml" --archive="$dist/diamondkube_${version#v}_${os}_$arch.tar.gz" < /dev/null
PATH="$KREW_ROOT/bin:$PATH" says plugin
echo "Homebrew and Krew install $version"
