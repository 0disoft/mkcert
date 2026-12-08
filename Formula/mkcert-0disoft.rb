class Mkcert0disoft < Formula
  desc "Local development TLS certificates with project and CA lifecycle tools"
  homepage "https://github.com/0disoft/mkcert"
  version "2.2.1"
  license "BSD-3-Clause"

  depends_on :macos

  on_arm do
    url "https://github.com/0disoft/mkcert/releases/download/v2.2.1/mkcert-v2.2.1-darwin-arm64"
    sha256 "2383ecd885291d54ce6b94cac4afb090e96c294ef409d3bd98cbb58910951319"
  end

  on_intel do
    url "https://github.com/0disoft/mkcert/releases/download/v2.2.1/mkcert-v2.2.1-darwin-amd64"
    sha256 "a002830e25d0e58f4e19917bf42034e536213c2fa06250abd34da5b39db74972"
  end

  def install
    arch = Hardware::CPU.arm? ? "arm64" : "amd64"
    bin.install "mkcert-v#{version}-darwin-#{arch}" => "mkcert-0disoft"
  end

  test do
    assert_equal "v#{version}", shell_output("#{bin}/mkcert-0disoft -version").strip
  end
end
