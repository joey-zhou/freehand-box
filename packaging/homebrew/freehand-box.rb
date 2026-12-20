class FreehandBox < Formula
  desc "Cross-platform <5MB Rust sandboxed runtime for Microsoft FreeHand"
  homepage "https://github.com/joey-zhou/freehand-box"
  version "0.2.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.2.0/freehand-box-v0.2.0-aarch64-apple-darwin.tar.gz"
      sha256 "c3fcdbe610e67b3281ff20ed9aa20f30e43cb0d84b0042b7764a061a366fee48"
    else
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.2.0/freehand-box-v0.2.0-x86_64-apple-darwin.tar.gz"
      sha256 "f26a6791ee066c5a44087f85d51233d22b3974444dd4a1e6317a3d1bb1449ff8"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.2.0/freehand-box-v0.2.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "ff49bdc6f8f30585603534d0214f192c7154eae440a32b461df4b67bc458a5fd"
    else
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.2.0/freehand-box-v0.2.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "1a132994787216212ecb53672e28425d84ee5133f05dd21db2c5a40d4139d277"
    end
  end

  def install
    bin.install "freehand-box"
  end

  test do
    assert_match "freehand-box", shell_output("#{bin}/freehand-box --version")
  end
end
