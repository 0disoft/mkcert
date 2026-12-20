class Mkcert0disoft < Formula
  desc "Local development TLS certificates with project and CA lifecycle tools"
  homepage "https://github.com/0disoft/mkcert"
  version "3.13.3"
  license "BSD-3-Clause"

  depends_on :macos

  on_arm do
    url "https://github.com/0disoft/mkcert/releases/download/v3.13.3/mkcert-v3.13.3-darwin-arm64"
    sha256 "5ccc278497a7ae775f6e8fcd61cf35e10e92a8e3cc838123fdf1306bb0e5d17d"
  end

  on_intel do
    url "https://github.com/0disoft/mkcert/releases/download/v3.13.3/mkcert-v3.13.3-darwin-amd64"
    sha256 "fc42f831fef646a635eb3ee680f887495d4fd019843cbb0c69153d7c31ea7d95"
  end

  def install
    arch = Hardware::CPU.arm? ? "arm64" : "amd64"
    bin.install "mkcert-v#{version}-darwin-#{arch}" => "mkcert-0disoft"
  end

  test do
    assert_equal "v#{version}", shell_output("#{bin}/mkcert-0disoft -version").strip
  end
end
