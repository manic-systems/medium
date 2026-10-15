{
  description = "Pure-Rust async Nix worker (daemon) protocol: server and client";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs?ref=nixos-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    systems = ["x86_64-linux" "aarch64-linux"];
    forEachSystem = nixpkgs.lib.genAttrs systems;
    pkgsForEach = system: nixpkgs.legacyPackages.${system};

    mediumFor = system: let
      pkgs = pkgsForEach system;
    in
      pkgs.rustPlatform.buildRustPackage {
        pname = "medium";
        version = "0.1.0";
        src = self;
        cargoLock.lockFile = ./Cargo.lock;
      };
  in {
    packages = forEachSystem (system: {
      medium = mediumFor system;
      default = self.packages.${system}.medium;
    });

    devShells = forEachSystem (system: let
      pkgs = pkgsForEach system;
    in {
      default = pkgs.mkShell {
        strictDeps = true;
        nativeBuildInputs = [pkgs.cargo pkgs.rustc pkgs.gcc];
        packages = [pkgs.rustfmt pkgs.clippy pkgs.rust-analyzer pkgs.taplo];
      };
    });

    checks = forEachSystem (system: {
      package = self.packages.${system}.medium;
      test =
        (mediumFor system).overrideAttrs (_: {
          pname = "medium-tests";
          doCheck = true;
        });
    });

    formatter = forEachSystem (system: (pkgsForEach system).alejandra);
  };
}
