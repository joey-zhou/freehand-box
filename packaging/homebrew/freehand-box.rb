class FreehandBox < Formula
  desc "Cross-platform <5MB Rust sandboxed runtime for Microsoft FreeHand"
  homepage "https://github.com/joey-zhou/freehand-box"
  version "0.5.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.5.0/freehand-box-v0.5.0-aarch64-apple-darwin.tar.gz"
      sha256 "7633f33765f71ede6c69b5f30c23d15879b9e5ab4f47bf5c83dec1db1d528d1f"
    else
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.5.0/freehand-box-v0.5.0-x86_64-apple-darwin.tar.gz"
      sha256 "75e32519ba48c13d4fb755c69595f4e1044ad1ebf4902a35eb6f894de5a241e8"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.5.0/freehand-box-v0.5.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "d3bec510902b0347ac10c35c6589a2bee6ece590022c387fdc183f1cdd33e108"
    else
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.5.0/freehand-box-v0.5.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "67782e03c2368c9623b5d1b8d09f25e3ebf9ea46e6d3ffaa89461ebc0f60ab35"
    end
  end

  def install
    bin.install "freehand-box"
  end

  test do
    assert_match "freehand-box", shell_output("#{bin}/freehand-box --version")
  end
end
