{
  description = "maglia -- estate PQ fleet VPN: Rust coordination plane (STUDY.md SS2.3, SS6)";

  inputs = {
    # Same nixpkgs pin as the T1/T2 seat flake: one pin for the whole
    # programme until a deliberate bump re-gates both trees.
    nixpkgs.url = "github:NixOS/nixpkgs/b6018f87da91d19d0ab4cf979885689b469cdd41";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
    in
    {
      devShells.${system}.default = pkgs.mkShell {
        packages = [
          pkgs.cargo
          pkgs.rustc
          pkgs.rustfmt
          pkgs.clippy
          # Runtime neighbours the coordination plane is developed
          # against: the coordination state store and the seat's
          # signing tooling.
          pkgs.valkey
          pkgs.openssl
          pkgs.git
        ];
      };
    };
}
