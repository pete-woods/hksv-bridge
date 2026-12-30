{
  description = "Bridges ONVIF/RTSP cameras to HomeKit, with HomeKit Secure Video";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-25.11";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAll (pkgs: rec {
        hksv-bridge = pkgs.callPackage ./nix/package.nix { };
        default = hksv-bridge;
      });

      nixosModules = rec {
        hksv-bridge = import ./nix/module.nix self;
        default = hksv-bridge;
      };

      devShells = forAll (pkgs: {
        default = pkgs.mkShell {
          inputsFrom = [ self.packages.${pkgs.stdenv.hostPlatform.system}.default ];
          packages = [
            pkgs.clippy
            pkgs.rustfmt
            pkgs.ffmpeg
          ];
        };
      });
    };
}
