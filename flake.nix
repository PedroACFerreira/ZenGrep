{
  description = "ZenGrep (zrg) - SIMD-accelerated, zero-copy trigram-indexed ripgrep evolution + loop-safe grep shim";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin" ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
    in {
      packages = forAllSystems (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in {
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "zengrep";
            version = "16.0.0";
            src = pkgs.lib.cleanSource ./.;
            cargoLock.lockFile = ./Cargo.lock;
            nativeBuildInputs = [ pkgs.pkg-config pkgs.installShellFiles ];
            buildInputs = [ pkgs.pcre2 ];
            cargoBuildFlags = [ "--workspace" "--bins" ];
            buildFeatures = [ "pcre2" ];
            env = {
              CARGO_PROFILE_RELEASE_LTO = "fat";
              CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "1";
              CARGO_PROFILE_RELEASE_DEBUG = "0";
              CARGO_PROFILE_RELEASE_STRIP = "symbols";
            };
            doCheck = false;
            postInstall = ''
              $out/bin/zrg --generate man > zrg.1
              installManPage zrg.1
              installShellCompletion --cmd zrg \
                --bash <($out/bin/zrg --generate complete-bash) \
                --fish <($out/bin/zrg --generate complete-fish) \
                --zsh <($out/bin/zrg --generate complete-zsh)
              install -Dm644 <($out/bin/zrg --generate complete-nushell) $out/share/nushell/vendor/autoload/zrg.nu
            '';
            meta = with pkgs.lib; {
              description = "Hardware-probed SIMD regex acceleration, zero-copy trigram indexing, and loop-safe grep adapter built on ripgrep 16.0.0";
              homepage = "https://github.com/PedroACFerreira/ZenGrep";
              license = with licenses; [ mit unlicense ];
              mainProgram = "zrg";
            };
          };
        });
    };
}
