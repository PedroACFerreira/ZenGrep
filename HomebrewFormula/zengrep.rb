class Zengrep < Formula
  desc "Drop-in ripgrep that indexes your repo and works with coding agents"
  homepage "https://github.com/PedroACFerreira/ZenGrep"
  license any_of: ["MIT", "Unlicense"]
  head "https://github.com/PedroACFerreira/ZenGrep.git", branch: "main"

  # Uncomment and stamp `sha256` when publishing the v16.0.0 release tag (see .github/RELEASE-CHECKLIST.md):
  # url "https://github.com/PedroACFerreira/ZenGrep/archive/refs/tags/v16.0.0.tar.gz"
  # sha256 "<64-hex-sha256-of-release-tarball>"
  # version "16.0.0"

  depends_on "pkgconf" => :build
  depends_on "rust" => :build
  depends_on "pcre2"

  def install
    cargo_args = std_cargo_args.reject { |a| a == "--profile=release" }
    shim_args = std_cargo_args(path: "crates/grep-shim").reject { |a| a == "--profile=release" }
    system "cargo", "install", "--profile", "release-lto", "--features", "pcre2", *cargo_args
    system "cargo", "install", "--profile", "release-lto", *shim_args

    generate_completions_from_executable(
      bin/"zrg", "--generate",
      base_name: "zrg",
      shells: [:bash, :zsh, :fish],
      shell_parameter_format: "complete-"
    )
    (man1/"zrg.1").write Utils.safe_popen_read(bin/"zrg", "--generate", "man")
  end

  test do
    proj = testpath/"sample-repo"
    proj.mkpath
    (proj/"hello.txt").write("ZenGrep instant trigram search\n")
    assert_match "trigram", shell_output("#{bin}/zrg trigram #{proj}")
    assert_match "ZenGrep", shell_output("#{bin}/zrg --version")
  end
end
