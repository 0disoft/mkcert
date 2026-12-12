class Mkcert0disoft < Formula
  desc "Local development TLS certificates with project and CA lifecycle tools"
  homepage "https://github.com/0disoft/mkcert"
  version "3.13.1"
  license "BSD-3-Clause"

  depends_on :macos

  on_arm do
    url "https://github.com/0disoft/mkcert/releases/download/v3.13.1/mkcert-v3.13.1-darwin-arm64"
    sha256 "f3b589ffc310323aeb63c72f81ae18c1ee7042df791f25cad3487120b85aae35"
  end

  on_intel do
    url "https://github.com/0disoft/mkcert/releases/download/v3.13.1/mkcert-v3.13.1-darwin-amd64"
    sha256 "54464dcfe13f2404f583184f372b02bf02c8e56d1badad2eb5526c72bf944355"
  end

  def install
    arch = Hardware::CPU.arm? ? "arm64" : "amd64"
    bin.install "mkcert-v#{version}-darwin-#{arch}" => "mkcert-0disoft"
  end

  test do
    assert_equal "v#{version}", shell_output("#{bin}/mkcert-0disoft -version").strip
  end
end
