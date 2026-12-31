#!/bin/bash
# Writes what Homebrew and Krew need to install a release: where each archive is, and its checksum.
# usage: release/packages.sh VERSION CHECKSUMS FOLDER [ADDRESS]
# CHECKSUMS is the checksums.txt of release/build.sh. ADDRESS is where the archives are, if not on GitHub.
set -euo pipefail
version=${1:?say which version, such as v0.1.0}
sums=$(realpath "${2:?say which checksums.txt}")
out=${3:?say which folder to write to}
home=https://github.com/cyberpunk042/diamondkube
at=${4:-$home/releases/download/$version}
mkdir -p "$out/Formula" "$out/plugins"
out=$(cd "$out" && pwd)
file() { echo "diamondkube_${version#v}_$1_$2.$3"; }
sum() { awk -v f="$(file "$@")" '$2 == f && length($1) == 64 { print $1; n++ } END { exit n != 1 }' "$sums" || { echo "there's no checksum of $(file "$@")" >&2; exit 1; }; }

brew() { # one system, for one kind of processor
  cat <<END
    on_$1 do
      url "$at/$(file "$2" "$3" tar.gz)"
      sha256 "$4"
    end
END
}
# One a line: bash only notices a failure in the last one of a line
mac_arm=$(sum darwin arm64 tar.gz)
mac_intel=$(sum darwin amd64 tar.gz)
linux_arm=$(sum linux arm64 tar.gz)
linux_intel=$(sum linux amd64 tar.gz)
cat > "$out/Formula/diamondkube.rb" <<END
# Written by release/packages.sh for each release. Changes here would be lost.
class Diamondkube < Formula
  desc "Assistant for Kubernetes security, from the baseline to zero trust"
  homepage "$home"
  version "${version#v}"
  license "Apache-2.0"

  on_macos do
$(brew arm darwin arm64 "$mac_arm")
$(brew intel darwin amd64 "$mac_intel")
  end

  on_linux do
$(brew arm linux arm64 "$linux_arm")
$(brew intel linux amd64 "$linux_intel")
  end

  def install
    bin.install "diamondkube"
    bin.install_symlink "diamondkube" => "kubectl-diamondkube"
  end

  test do
    assert_match "DiamondKube v#{version} ", shell_output("#{bin}/diamondkube version")
  end
end
END

{
  cat <<END
# Written by release/packages.sh for each release. Changes here would be lost.
apiVersion: krew.googlecontainertools.github.com/v1alpha2
kind: Plugin
metadata:
  name: diamondkube
spec:
  version: $version
  homepage: $home
  shortDescription: Assistant for Kubernetes security
  description: |
    Judges eight sides of your cluster's protection, and helps you get from
    the baseline to zero trust with Kyverno, KubeArmor, network policies and
    more. It previews every change on your own apps, and tests that it works.
  caveats: |
    This opens it in your browser:
      kubectl diamondkube
    Where the guides say diamondkube, write kubectl diamondkube.
    It needs Kyverno in your cluster, and helps you install it.
  platforms:
END
  for system in darwin/arm64/tar.gz darwin/amd64/tar.gz linux/arm64/tar.gz linux/amd64/tar.gz windows/arm64/zip windows/amd64/zip; do
    IFS=/ read -r os arch kind <<<"$system"
    program=diamondkube; [ "$os" != windows ] || program=diamondkube.exe
    checksum=$(sum "$os" "$arch" "$kind")
    cat <<END
    - selector:
        matchLabels: {os: $os, arch: $arch}
      uri: $at/$(file "$os" "$arch" "$kind")
      sha256: $checksum
      bin: $program
END
  done
} > "$out/plugins/diamondkube.yaml"
echo "Written to $out: Formula/diamondkube.rb and plugins/diamondkube.yaml"
