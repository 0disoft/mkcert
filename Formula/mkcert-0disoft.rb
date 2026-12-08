class Mkcert0disoft < Formula
  desc "Local development TLS certificates with project and CA lifecycle tools"
  homepage "https://github.com/0disoft/mkcert"
  version "0.14.0"
  license "BSD-3-Clause"

  depends_on :macos

  on_arm do
    url "https://github.com/0disoft/mkcert/releases/download/v0.14.0/mkcert-v0.14.0-darwin-arm64"
    sha256 "fa6230967c91a5148c1dc6c14386d21842fedf0ed62197c54b9248b8af4e30e5"
  end

  on_intel do
    url "https://github.com/0disoft/mkcert/releases/download/v0.14.0/mkcert-v0.14.0-darwin-amd64"
    sha256 "0b0b812559485b4d71e1aa9fcd580ba0b9dc217d12591d396adedd1c33291788"
  end

  def install
    arch = Hardware::CPU.arm? ? "arm64" : "amd64"
    bin.install "mkcert-v#{version}-darwin-#{arch}" => "mkcert-0disoft"
  end

  test do
    assert_equal "v#{version}", shell_output("#{bin}/mkcert-0disoft -version").strip
  end
end
