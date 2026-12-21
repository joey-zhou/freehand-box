class FreehandBox < Formula
  desc "Cross-platform <5MB Rust sandboxed runtime for Microsoft FreeHand"
  homepage "https://github.com/joey-zhou/freehand-box"
  version "0.3.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.3.0/freehand-box-v0.3.0-aarch64-apple-darwin.tar.gz"
      sha256 "f689fd9176837c54f12b781784aa5b05592656d39e127ecf60c3558b5c82a971"
    else
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.3.0/freehand-box-v0.3.0-x86_64-apple-darwin.tar.gz"
      sha256 "9bffa8d2360a796c5bbfc4fa1a9e4bb73a79d1c9e09973212752b4160b38e097"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.3.0/freehand-box-v0.3.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "2f0271c609ae58d80535363040d64d1db2cadd1f38eff4878a770758259d2d0f"
    else
      url "https://github.com/joey-zhou/freehand-box/releases/download/v0.3.0/freehand-box-v0.3.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "72d60a48adb09715ac93cd66b9a99e6283a11fe73f3ca5d26ed38c88ddf66a25"
    end
  end

  def install
    bin.install "freehand-box"
  end

  test do
    assert_match "freehand-box", shell_output("#{bin}/freehand-box --version")
  end
end
