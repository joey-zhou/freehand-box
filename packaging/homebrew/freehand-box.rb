class FreehandBox < Formula
  desc "Cross-platform <5MB Rust sandboxed runtime for Microsoft FreeHand"
  homepage "https://github.com/joey-zhou/freehand-box"
  version "0.1.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.1.0/freehand-box-v0.1.0-aarch64-apple-darwin.tar.gz"
      sha256 "e83dc9e200aa012401cc41c39bbbe4441ab569e7093da30bb835e14b1b0062fa"
    else
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.1.0/freehand-box-v0.1.0-x86_64-apple-darwin.tar.gz"
      sha256 "db87c10939232f61d0c41afac363d254f17d1d1d6554278be6e04e7c12be6991"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.1.0/freehand-box-v0.1.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "2cbc97664bdba91d9bb72eac4af76dabadef4609f125d917d8ba66f15ad12d91"
    else
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.1.0/freehand-box-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "1910aa5ee55cddb9e4960150d71cc517e11851c92c74f3bf41a68c477ae10397"
    end
  end

  def install
    bin.install "freehand-box"
  end

  test do
    assert_match "freehand-box", shell_output("#{bin}/freehand-box --version")
  end
end
