# Written by release/packages.sh for each release. Changes here would be lost.
class Diamondkube < Formula
  desc "Assistant for Kubernetes security, from the baseline to zero trust"
  homepage "https://github.com/cyberpunk042/diamondkube"
  version "0.4.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/cyberpunk042/diamondkube/releases/download/v0.4.0/diamondkube_0.4.0_darwin_arm64.tar.gz"
      sha256 "0c9756cd4a999c2399a85bda4772debf6c03b31705dd53f62fb1c3a4ce565570"
    end
    on_intel do
      url "https://github.com/cyberpunk042/diamondkube/releases/download/v0.4.0/diamondkube_0.4.0_darwin_amd64.tar.gz"
      sha256 "d9e0eea8e8388300441e6baec71ff1024ee6b12699a427e9c2342d32c3035575"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/cyberpunk042/diamondkube/releases/download/v0.4.0/diamondkube_0.4.0_linux_arm64.tar.gz"
      sha256 "6e0bf057091bf34468e2c9cceeace8fe8194be7f8ed3b8f43766c6f9322f15d0"
    end
    on_intel do
      url "https://github.com/cyberpunk042/diamondkube/releases/download/v0.4.0/diamondkube_0.4.0_linux_amd64.tar.gz"
      sha256 "a8e64f649683d7e7f1dbd6888dd331a15127eddb71209243a376f45260d7bced"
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
