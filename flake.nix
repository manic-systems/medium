{
  inputs.nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.zst";

  outputs = {
    self,
    nixpkgs,
  }: let
    systems = ["x86_64-linux" "aarch64-linux" "aarch64-darwin"];
    forEachSystem = nixpkgs.lib.genAttrs systems;
    pkgsFor = system: nixpkgs.legacyPackages.${system};
    cargoCheck = pkgs: name: buildPhase:
      pkgs.stdenv.mkDerivation {
        name = "medium-${name}";
        src = self;
        cargoDeps = pkgs.rustPlatform.importCargoLock {lockFile = ./Cargo.lock;};
        nativeBuildInputs = with pkgs; [
          rustPlatform.cargoSetupHook
          cargo
          rustc
          clippy
        ];
        inherit buildPhase;
        installPhase = "touch $out";
      };
  in {
    packages = forEachSystem (system: let
      pkgs = pkgsFor system;
    in {
      medium = pkgs.callPackage ./nix/package.nix {};
      default = self.packages.${system}.medium;
    });

    checks = forEachSystem (system: let
      pkgs = pkgsFor system;
    in {
      fmt =
        pkgs.runCommand "medium-fmt" {
          nativeBuildInputs = [
            pkgs.cargo
            (pkgs.rustfmt.override {asNightly = true;})
            pkgs.tombi
            pkgs.alejandra
          ];
        } ''
          export HOME=$TMPDIR
          cd ${self}
          cargo fmt --all --check
          tombi format --offline --check Cargo.toml .rustfmt.toml .tombi.toml
          alejandra --check .
          touch $out
        '';

      clippy = cargoCheck pkgs "clippy" ''
        cargo clippy --offline --locked --workspace --all-targets --all-features -- -D warnings
      '';

      test = cargoCheck pkgs "test" ''
        cargo test --offline --locked --workspace --all-features
      '';
    });

    releaseChecks = forEachSystem (system: {
      package = cargoCheck (pkgsFor system) "package" ''
        cargo package --offline --locked
      '';
    });

    devShells = forEachSystem (system: let
      pkgs = pkgsFor system;
    in {
      default = pkgs.callPackage ./nix/shell.nix {};
    });

    formatter = forEachSystem (system: (pkgsFor system).alejandra);
  };
}
