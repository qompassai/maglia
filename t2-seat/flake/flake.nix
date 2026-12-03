{
  description = "shroudmesh T2 proof seat — T1 pair + coordination host: Unbound in-tunnel DNS, Valkey coordination state, minimal coordination plane (pq-vpn-design-20261203/PLAN.md T2)";

  inputs = {
    # Same nixpkgs pin as T1 (Rosenpass 0.2.2, the version of record).
    nixpkgs.url = "github:NixOS/nixpkgs/b6018f87da91d19d0ab4cf979885689b469cdd41";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
      lib = pkgs.lib;

      trim = s: lib.removeSuffix "\n" s;
      aWgPub = trim (builtins.readFile ./pubkeys/a.wg.pub);
      bWgPub = trim (builtins.readFile ./pubkeys/b.wg.pub);
      cWgPub = trim (builtins.readFile ./pubkeys/coord.wg.pub);

      # Underlay ("internet" fiction): one /24, L2-bridged in the holder.
      under = {
        a = "10.99.1.1"; b = "10.99.1.2"; coord = "10.99.1.3";
        auth = "10.99.1.53"; plant = "10.99.1.99";
        wgPort = "51820"; rpPort = "9999";
      };
      # Overlay (STUDY 2.3 ranges, T1 assignments kept; coord takes .3).
      over = {
        a4 = "100.64.250.1"; b4 = "100.64.250.2"; c4 = "100.64.250.3";
        a6 = "fd42:5d00:1::1"; b6 = "fd42:5d00:1::2"; c6 = "fd42:5d00:1::3";
      };

      peer = pub: ep: p4: p6: ''
        [Peer]
        PublicKey = ${pub}
        Endpoint = ${ep}
        AllowedIPs = ${p4}/32, ${p6}/128
        PersistentKeepalive = 25
      '';

      wgConfA = pkgs.writeText "wg-a.conf" (''
        [Interface]
        ListenPort = ${under.wgPort}
      '' + peer bWgPub "${under.b}:${under.wgPort}" over.b4 over.b6
         + peer cWgPub "${under.coord}:${under.wgPort}" over.c4 over.c6);

      wgConfB = pkgs.writeText "wg-b.conf" (''
        [Interface]
        ListenPort = ${under.wgPort}
      '' + peer aWgPub "${under.a}:${under.wgPort}" over.a4 over.a6
         + peer cWgPub "${under.coord}:${under.wgPort}" over.c4 over.c6);

      wgConfC = pkgs.writeText "wg-coord.conf" (''
        [Interface]
        ListenPort = ${under.wgPort}
      '' + peer aWgPub "${under.a}:${under.wgPort}" over.a4 over.a6
         + peer bWgPub "${under.b}:${under.wgPort}" over.b4 over.b6);

      # Rosenpass: every daemon listens on its own underlay address AND
      # initiates to both peers (continuous exchange protocol; simultaneous
      # initiation is normal). PSKs only via the native wireguard integration.
      rpArgs = name: selfAddr: selfKey: peers: pkgs.writeText name (
        "exchange public-key $SEAT/keys/${selfKey}.pk secret-key $SEAT/keys/${selfKey}.sk listen ${selfAddr}:${under.rpPort} verbose"
        + lib.concatMapStrings (p:
            " peer public-key $SEAT/keys/${p.key}.pk endpoint ${p.addr}:${under.rpPort} wireguard wg0 ${p.wgPub}") peers
        + "\n");

      rpArgsA = rpArgs "rp-a.args" under.a "a.rp" [
        { key = "b.rp"; addr = under.b; wgPub = bWgPub; }
        { key = "coord.rp"; addr = under.coord; wgPub = cWgPub; }
      ];
      rpArgsB = rpArgs "rp-b.args" under.b "b.rp" [
        { key = "a.rp"; addr = under.a; wgPub = aWgPub; }
        { key = "coord.rp"; addr = under.coord; wgPub = cWgPub; }
      ];
      rpArgsC = rpArgs "rp-coord.args" under.coord "coord.rp" [
        { key = "a.rp"; addr = under.a; wgPub = aWgPub; }
        { key = "b.rp"; addr = under.b; wgPub = bWgPub; }
      ];

      tools = [
        pkgs.rosenpass
        pkgs.wireguard-tools
        pkgs.iproute2
        pkgs.tcpdump
        pkgs.tshark
        pkgs.iperf3
        pkgs.openssh
        pkgs.unbound
        pkgs.valkey
        pkgs.bind          # named + dig + dnssec-keygen/signzone (test hierarchy fixtures)
        pkgs.nftables
        pkgs.python3
        pkgs.openssl
        pkgs.jq
        pkgs.git
        pkgs.coreutils
        pkgs.bash
        pkgs.procps
        pkgs.gnugrep
        pkgs.gawk
        pkgs.util-linux    # nsenter/setpriv
        pkgs.iputils       # ping
      ];
    in
    {
      packages.${system} = {
        seat-tools = pkgs.buildEnv {
          name = "shroudmesh-t2-tools";
          paths = tools;
        };
        configs = pkgs.runCommand "shroudmesh-t2-configs" { } ''
          mkdir -p $out
          cp ${wgConfA} $out/wg-a.conf
          cp ${wgConfB} $out/wg-b.conf
          cp ${wgConfC} $out/wg-coord.conf
          cp ${rpArgsA} $out/rp-a.args
          cp ${rpArgsB} $out/rp-b.args
          cp ${rpArgsC} $out/rp-coord.args
        '';
        default = self.packages.${system}.configs;
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = tools;
      };
    };
}
