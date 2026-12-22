class FreehandBox < Formula
  desc "Cross-platform <5MB Rust sandboxed runtime for Microsoft FreeHand"
  homepage "https://github.com/joey-zhou/freehand-box"
  version "0.4.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.4.0/freehand-box-v0.4.0-aarch64-apple-darwin.tar.gz"
      sha256 "d82a71f50ce98655a8f05e0e0b07c5bf12d070f70bc0e02e4cdc366325516838"
    else
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.4.0/freehand-box-v0.4.0-x86_64-apple-darwin.tar.gz"
      sha256 "ee384793bf2ba22ab044d77572244807ac099f9a37df9e6a3bb2a75e04495cd9"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.4.0/freehand-box-v0.4.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "ecfdf12076ab2715396071db2b1de453635d4156ef4dcb877a1604316fd9b11f"
    else
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.4.0/freehand-box-v0.4.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "55008eb0bcceaba6118a951943e9e6ee99234b2249879fcf72c36afacbdd0f35"
    end
  end

  def install
    bin.install "freehand-box"
  end

  test do
    assert_match "freehand-box", shell_output("#{bin}/freehand-box --version")
  end
end
