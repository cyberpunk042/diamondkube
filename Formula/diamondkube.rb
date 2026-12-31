# Written by release/packages.sh for each release. Changes here would be lost.
class Diamondkube < Formula
  desc "Assistant for Kubernetes security, from the baseline to zero trust"
  homepage "https://github.com/cyberpunk042/diamondkube"
  version "0.3.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/cyberpunk042/diamondkube/releases/download/v0.3.0/diamondkube_0.3.0_darwin_arm64.tar.gz"
      sha256 "20f1d283af591d7e6ab9702332697842f6b894b1461ddc3d487b4cb79c5efd4a"
    end
    on_intel do
      url "https://github.com/cyberpunk042/diamondkube/releases/download/v0.3.0/diamondkube_0.3.0_darwin_amd64.tar.gz"
      sha256 "2295af87b78756f276f69472705a583f8a7654faf6e6f3595a974eed85ca1b7f"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/cyberpunk042/diamondkube/releases/download/v0.3.0/diamondkube_0.3.0_linux_arm64.tar.gz"
      sha256 "a24c1ea4dbd22b9acb9878a59bfd01755d768bd25a0c05a477b694862389d04f"
    end
    on_intel do
      url "https://github.com/cyberpunk042/diamondkube/releases/download/v0.3.0/diamondkube_0.3.0_linux_amd64.tar.gz"
      sha256 "0560343bfef2e247c329e65215ae3981e9d9b0d8a63f6d08f1c3173e912b073b"
    end
  end

  def install
    bin.install "diamondkube"
    bin.install_symlink "diamondkube" => "kubectl-diamondkube"
  end

  test do
    assert_match "DiamondKube v#{version} ", shell_output("#{bin}/diamondkube version")
  end
end
