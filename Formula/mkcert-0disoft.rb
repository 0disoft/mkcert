class Mkcert0disoft < Formula
  desc "Local development TLS certificates with project and CA lifecycle tools"
  homepage "https://github.com/0disoft/mkcert"
  version "3.13.2"
  license "BSD-3-Clause"

  depends_on :macos

  on_arm do
    url "https://github.com/0disoft/mkcert/releases/download/v3.13.2/mkcert-v3.13.2-darwin-arm64"
    sha256 "e99c3b958156fcd41ad3ebfe89912918e8ab1f7e6bc3d97e282805e0d826568a"
  end

  on_intel do
    url "https://github.com/0disoft/mkcert/releases/download/v3.13.2/mkcert-v3.13.2-darwin-amd64"
    sha256 "c443663b6daf4573618751eb4140f45be5914601ab9a49920700fcf98ef505b1"
  end

  def install
    arch = Hardware::CPU.arm? ? "arm64" : "amd64"
    bin.install "mkcert-v#{version}-darwin-#{arch}" => "mkcert-0disoft"
  end

  test do
    assert_equal "v#{version}", shell_output("#{bin}/mkcert-0disoft -version").strip
  end
end
