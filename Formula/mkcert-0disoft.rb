class Mkcert0disoft < Formula
  desc "Local development TLS certificates with project and CA lifecycle tools"
  homepage "https://github.com/0disoft/mkcert"
  version "2.9.1"
  license "BSD-3-Clause"

  depends_on :macos

  on_arm do
    url "https://github.com/0disoft/mkcert/releases/download/v2.9.1/mkcert-v2.9.1-darwin-arm64"
    sha256 "15755dad243df244f4d6187b1d14b98edf0ef155591921d09c4d5fea212a6c8f"
  end

  on_intel do
    url "https://github.com/0disoft/mkcert/releases/download/v2.9.1/mkcert-v2.9.1-darwin-amd64"
    sha256 "e18d479343ed32c460661572a9bebd2bb8368082ec411ab1422a0d03cabfe8da"
  end

  def install
    arch = Hardware::CPU.arm? ? "arm64" : "amd64"
    bin.install "mkcert-v#{version}-darwin-#{arch}" => "mkcert-0disoft"
  end

  test do
    assert_equal "v#{version}", shell_output("#{bin}/mkcert-0disoft -version").strip
  end
end
