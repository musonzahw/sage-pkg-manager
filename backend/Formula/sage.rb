class Sage < Formula
  desc "Fast, content-addressable JavaScript/npm package manager written in Rust"
  homepage "https://github.com/musonzahw/sage"
  license "MIT"
  version "0.1.0"
  head "https://github.com/musonzahw/sage.git", branch: "main"

  depends_on "rust" => :build if build.head?

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/musonzahw/sage/releases/download/v0.1.0/sage-darwin-aarch64.tar.gz"
    else
      url "https://github.com/musonzahw/sage/releases/download/v0.1.0/sage-darwin-x86_64.tar.gz"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/musonzahw/sage/releases/download/v0.1.0/sage-linux-aarch64.tar.gz"
    else
      url "https://github.com/musonzahw/sage/releases/download/v0.1.0/sage-linux-x86_64.tar.gz"
    end
  end

  def install
    if build.head?
      system "cargo", "install", *std_cargo_args(path: "backend/sage-rust")
    else
      bin.install "sage"
    end
    generate_completions_from_executable(bin/"sage", "completions")
  end

  test do
    assert_match "sage", shell_output("#{bin}/sage --version")
  end
end
