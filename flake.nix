{
  inputs.nixpkgs.url = "https://channels.nixos.org/nixos-unstable/nixexprs.tar.zst";

  outputs = {
    self,
    nixpkgs,
  }: let
    systems = ["x86_64-linux" "aarch64-linux" "aarch64-darwin"];
    forEachSystem = nixpkgs.lib.genAttrs systems;
    pkgsFor = system: nixpkgs.legacyPackages.${system};
  in {
    packages = forEachSystem (system: let
      pkgs = pkgsFor system;
    in {
      medium = pkgs.callPackage ./nix/package.nix {};
      default = self.packages.${system}.medium;
    });

    checks = forEachSystem (system: let
      pkgs = pkgsFor system;
      cargoCheck = name: buildPhase:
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

      clippy = cargoCheck "clippy" ''
        cargo clippy --offline --locked --workspace --all-targets --all-features -- -D warnings
      '';

      test = cargoCheck "test" ''
        cargo test --offline --locked --workspace --all-features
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
