# PQ Fleet VPN — Design Study

**Commissioned:** 2026-12-03 (Owner). **Status:** study + plan only; no code, no repo. *(Superseded 2026-12-03: repo founded as qompassai/maglia — see RECORD.md, "Provenance note — the rename".)*
**Name of record:** **maglia** (Owner ruling 2026-12-03 13:54 PT). Working title was "PQ fleet VPN"; name candidates were checked in §7 (each against crates.io and the estate GitHub orgs before being listed there); the §7 recommendation is superseded by the ruling — see the §7 note and RECORD.md's provenance note.

**Hard requirements (Owner):** post-quantum key establishment; ephemeral, rotating keys; self-hosted end to end (no hosted control plane); Nix-first deployment, with the IaC question *evaluated*, not assumed (§5).

**Hard line (§6):** we never reimplement Noise, WireGuard, or a KEM. Rosenpass and WireGuard are adopted as-is. The estate's original work is the coordination plane, the key-rotation orchestration, the Unbound/Valkey integration, and the Nix deployment.

---

## 1. Census — ArchWiki Category:Virtual Private Network

### 1.1 Method and an honesty note

The canonical page, https://wiki.archlinux.org/title/Category:Virtual_Private_Network , defines the category as: *"A Virtual Private Network (VPN) is a security concept to create a secure communication channel between hosts over another (public) network connection. This category contains general VPN software; provider-specific software belongs to Category:VPN providers."* (Retrieved 2026-12-03 via the ArchWiki static mirror at archwiki.karmanyaah.malhotra.cc — wiki.archlinux.org itself refuses automated fetches behind an Anubis proof-of-work wall; the mirror's category snapshot carries the category text and its single subcategory, *VPN providers*, but not the dynamically generated member list.)

The member census below is therefore reconstructed from three corroborating sources, all retrieved 2026-12-03:

1. The mirror snapshot of the category page (definition + subcategory, above).
2. ArchWiki's own *List of applications § VPN clients* (wiki.archlinux.org/title/List_of_applications/Internet), which enumerates the wiki's VPN software coverage: Forticlient, GlobalProtect-openconnect, Libreswan, Mullvad, Nebula, OpenConnect, Openswan, Rosenpass, strongSwan, tinc — plus the category's headliners WireGuard, OpenVPN, ZeroTier, Tailscale.
3. Per-page category declarations visible in search indices (e.g. OpenVPN and its OpenVPN Checklist Guide subpage carry `[[Category:Virtual Private Network]]`).

Entries whose category membership could not be independently corroborated are marked **[adjacent]** — documented on the wiki and relevant to the brief (Tor, I2P live in the wiki's anonymizing-networks coverage, not provably in this category). This distinction is kept because the brief says "whatever is actually listed": where I could not verify listing, I say so rather than launder a guess into a census.

### 1.2 The census

| # | Entry | What it provably does better than anything else | Licence | Failure modes |
|---|-------|--------------------------------------------------|---------|---------------|
| 1 | **WireGuard** | The data plane. Noise_IK-based handshake (1-RTT), ChaCha20-Poly1305, cryptokey routing (the peer's public key *is* its allowed-IP set — routing and identity are one table), ~4k-line kernel implementation, and *silence*: a WireGuard endpoint sends nothing to unauthenticated packets, so it is invisible to port scans. Rekeys every ~120 s of traffic; handshake rate-limiting via mac1/mac2 + cookie replies under load. (WireGuard whitepaper, Donenfeld.) | Kernel: GPL-2.0; wireguard-tools / wireguard-go: MIT/GPL-2.0 per component | No built-in peer discovery, key distribution, or NAT traversal signalling — it is a tunnel primitive, not a system. Static identity keys are long-term; Curve25519 falls to a future CRQC (hence §2.2). Userspace Go implementation (boringtun/wireguard-go) is slower than kernel. |
| 2 | **Rosenpass** | The PQ layer, and the only production design that adds PQ security to WireGuard *without modifying WireGuard*: a separate PQ key exchange (static Classic McEliece + ephemeral ML-KEM-768) whose output is injected into WireGuard's PSK slot and refreshed every 2 minutes. Hybrid by construction — session keys depend on both the Noise handshake and the PQ exchange, so breaking either alone gains nothing. Protocol has a ProVerif symbolic analysis. Written in Rust. (rosenpass.eu; Rosenpass whitepaper.) | Apache-2.0 OR MIT | Young (v0.2.x); depends on liboqs for KEMs. McEliece static public keys are ~512 KB (exchanged out of band, never per-handshake). Rosenpass handshakes run *continuously* (every 2 min regardless of traffic) — the endpoint is no longer silent, a real fingerprinting/DoS-surface cost. Adds ~2.6 KB and up to 2 RTT to session establishment. BSI (Sept 2026) advised against Classic McEliece for *new* designs; Rosenpass's hybrid ML-KEM leg means recorded traffic stays protected, but this is a live cryptopolitical risk to track. |
| 3 | **OpenVPN** | Ubiquity and traversal: TLS-based, runs over TCP/443, passes through proxies and hostile firewalls that eat UDP; X.509 PKI with CRLs; the largest deployment base of any open VPN. | GPL-2.0 (community) | Userspace, single-threaded data path — throughput an order of magnitude under kernel WireGuard on the same hardware. Large C codebase with a long CVE history. TLS handshake is chatty and fingerprintable (mitigated only by tls-crypt wrapping). Config complexity is itself a failure mode. |
| 4 | **strongSwan (IPsec/IKEv2)** | Standards interop: IKEv2 (RFC 7296) talks to every enterprise gateway, router, and OS-native client on earth; MOBIKE handles address changes; EAP methods integrate with enterprise identity. | GPL-2.0 | Complexity is the vulnerability class: IKE/IPsec's option space has produced decades of interop and downgrade bugs. Kernel XFRM policy management is operationally heavy. No mesh story — it is point-to-point/site-to-site by design. |
| 5 | **Libreswan (IPsec/IKE)** | Same IPsec interop as strongSwan with a Red Hat/Fedora centre of gravity; opportunistic IPsec (encrypt-by-default between hosts that discover each other via DNS/IPSECKEY) is a genuinely unique mechanism nobody else shipped. | GPL-2.0/3.0 | Same IPsec complexity class as strongSwan; opportunistic mode never achieved deployment traction (depends on DNSSEC-published keys nobody publishes). |
| 6 | **Openswan** | Historical Libreswan fork; of record in the census because the wiki still lists it. | GPL | Effectively superseded by Libreswan. Lesson: forks of security daemons die quietly; pin to the maintained line. |
| 7 | **OpenConnect (+ ocserv)** | Protocol mimicry as a feature: implements Cisco AnyConnect / Juniper / GlobalProtect SSL-VPN protocols, so it works where an institution *mandates* that shape; DTLS data plane over UDP with TLS fallback. ocserv is the matching open server. | LGPL-2.1 (client) / GPL-2.0 (ocserv) | Its reason to exist is compatibility with proprietary ecosystems — worthless for a green-field fleet. TLS-based fingerprinting applies. |
| 8 | **tinc** | True self-organising mesh, decades before "mesh VPN" was a product category: nodes exchange topology and route around failures automatically; a node that can reach *any* peer can reach the network. | GPL-2.0 | tinc 1.0's bespoke crypto protocol predates modern AEAD discipline (1.1's SPTPS fixed much, never fully displaced 1.0). Small maintainer base; performance and audit attention are not in WireGuard's class. |
| 9 | **ZeroTier** | Layer-2 emulation: a virtual Ethernet switch planet-wide — broadcast, multicast, non-IP protocols all work; root servers + moons give a two-tier discovery hierarchy. | Source-available: core MPL-2.0 with a `nonfree/` directory under a separate licence; **controller requires a paid licence for commercial use** | The licence is the failure mode: the network controller — the part you must self-host to own your network — is the encumbered part. Root infrastructure defaults to ZeroTier's planets. Custom VL1 protocol, far less public cryptanalysis than Noise. |
| 10 | **Nebula** (Defined Networking, ex-Slack) | Certificate-based mesh with the cleanest identity story in the census after WireGuard: every host carries a CA-signed certificate encoding its IPs and groups; *lighthouses* do discovery only and hold no traffic keys; the firewall is in the certificate. Noise-based handshake. Scales to very large fleets at Slack. | MIT | Discovery without a lighthouse is nothing — lighthouse availability is load-bearing. No NAT-traversal relay fallback comparable to DERP (UDP hole punching or nothing). Certificate revocation is coarse (blocklists). No PQ story. |
| 11 | **SoftEther** | Protocol polyglot: one daemon speaks SSL-VPN, OpenVPN, IPsec, L2TP, MS-SSTP, L2TPv3, EtherIP; Ethernet bridging (L2) built in; NAT traversal via its relay (VPN Azure). | Apache-2.0 | A very large C codebase implementing *everyone's* protocols inherits everyone's attack surface. The polyglot ability is interop value we don't need. |
| 12 | **Tailscale** | The coordination-plane *model*: a control server that distributes keys and policy but never sees traffic; disco keys + STUN + DERP relays for NAT traversal; MagicDNS; tag-based ACLs; identity tied to SSO. This model — not its code — is what §2.3 adopts. | Clients: BSD-3-Clause (tailscale repo); **coordination server: closed, hosted only** | The control plane is a hosted SaaS: your fleet's membership, keys, and topology metadata live in Tailscale's database, and there is no official self-hosted edition. That is disqualifying under this brief's self-hosting requirement, and is precisely the gap Headscale fills. |
| 13 | **Headscale** | A self-hosted, open reimplementation of the Tailscale coordination server that works with the stock Tailscale clients: netmap distribution, ACL policy files, MagicDNS, embedded DERP server, OIDC or pre-auth-key enrolment. Proves the Tailscale model runs fine without Tailscale Inc. | BSD-3-Clause | Single-maintainer-origin community project tracking a moving proprietary protocol — client/server version skew is a recurring operational tax. SQLite default; HA is not a design centre. It is a *compatibility* implementation: its ceiling is whatever the Tailscale client protocol exposes. |
| 14 | **Algo** | Deployment-as-code minimalism: Ansible playbooks that stand up a disposable WireGuard/IPsec server with sane defaults and *no daemon left behind* — the server has no management agent to attack. | MIT | Point-to-point only, no mesh, no ongoing fleet management. Its lesson (§5) is about IaC shape, not VPN mechanics. |
| 15 | **PPTP / pptpclient** | Nothing. Included because the wiki documents it and the census must be complete. | — | **Broken**: MS-CHAPv2 is cryptographically dead (recoverable to a single DES key). Census lesson: a category listing is documentation, not endorsement. PPTP is rejected on sight in any design. |
| 16 | **VPN over SSH / sshuttle** | Zero-infrastructure tunnelling: if you have SSH you have a tunnel; sshuttle's transparent-proxy-over-SSH needs no root on the server. | LGPL-2.1 (sshuttle) | Performance and TCP-over-TCP meltdown; an emergency tool, not a data plane. |
| 17 | **Tor** **[adjacent]** | Anonymity by *traffic separation*: three-relay onion routing with layered encryption means no single relay knows both source and destination; onion services give rendezvous with **no public endpoint at all** — both ends dial out. Pluggable transports (obfs4, Snowflake, WebTunnel) make the *fact* of Tor use hard to detect on hostile networks. (Tor design paper, Dingledine et al. 2004.) | BSD-style (Tor) | Throughput/latency are structurally poor (see §2.4 for numbers); exit-relay trust; global passive adversary correlation is explicitly out of Tor's threat model. It is an anonymity network, not a VPN. |
| 18 | **I2P / i2pd** **[adjacent]** | Garlic routing + a fully distributed netDb (floodfill) — peer discovery with *no* directory authorities of Tor's kind; every participant routes for others by default. | Multiple (BSD/MIT/GPL per component) | Same throughput class as Tor, smaller network, mostly in-network services. Its distributed-discovery idea is noted; nothing else transfers to a fleet VPN. |

### 1.3 What the census settles

- The data plane is not a contest: **WireGuard** wins on mechanism (cryptokey routing, silence, kernel path) and nothing else is close.
- The PQ problem has exactly one production-shaped answer: **Rosenpass's** sidecar-PSK design, which exists precisely because WireGuard's PSK slot was designed for it.
- The control plane is a *model* contest: Tailscale's model wins, Tailscale's hosted server is disqualified, **Headscale** is the existence proof that the model self-hosts.
- **Nebula** contributes one mechanism the Tailscale model does worse: certificates that carry authorisation (groups/IPs) *in the credential itself*, so policy survives control-plane absence.
- Everything else in the category is either interop tooling (OpenVPN/strongSwan/OpenConnect/SoftEther), a licence trap (ZeroTier), a dead protocol (PPTP), or an anonymity system whose transferable parts are narrow (Tor/I2P — §2.4).

---

## 2. Architecture synthesis

Five planes. Each takes its mechanism from the census winner for that job; each adoption names its reason.

```
┌────────────────────────────────────────────────────────────────┐
│ 5. Deployment plane — Nix flakes (§5)                          │
│    NixOS modules for servers; Nix-agent config for the rest    │
├────────────────────────────────────────────────────────────────┤
│ 4. DNS plane — Unbound inside the tunnel (§2.6)                │
│    validating, caching, QNAME-minimising; nothing leaks out    │
├────────────────────────────────────────────────────────────────┤
│ 3. Coordination plane — estate-built, Tailscale-model (§2.3)   │
│    peer registry + ACLs + rendezvous; state in Valkey (§2.7)   │
│    reachable as an onion-style hidden endpoint (§2.4)          │
├────────────────────────────────────────────────────────────────┤
│ 2. PQ key plane — Rosenpass, adopted as-is (§2.2)              │
│    ML-KEM-768 + Classic McEliece → fresh WG PSK every 2 min    │
├────────────────────────────────────────────────────────────────┤
│ 1. Data plane — WireGuard kernel, adopted as-is (§2.1)         │
│    Noise_IK + PSK, cryptokey routing, silent by default        │
└────────────────────────────────────────────────────────────────┘
```

### 2.1 Data plane — WireGuard (kernel), boringtun where the kernel can't go

- Linux hosts: kernel WireGuard. Non-Linux or restricted environments: a userspace implementation (wireguard-go / boringtun), accepting the throughput cost where it applies.
- Cryptokey routing is the authorisation primitive: a peer's AllowedIPs *is* the ACL at the data plane. The coordination plane's only data-plane job is keeping peer tables correct.
- Silence is a security property we keep: WireGuard endpoints emit nothing unauthenticated. (Rosenpass erodes this — see §2.2 cost accounting.)
- WireGuard's own ephemeral session keys already rotate (~120 s under traffic, REJECT_AFTER_TIME discipline, zeroised). The long-term exposure is the *static identity key* and the *handshake's* vulnerability to harvest-now-decrypt-later — which is what the next plane fixes.

### 2.2 PQ key establishment — Rosenpass, adopted as-is, on a specified lifecycle

Rosenpass's actual design (not a reinterpretation): each peer pair runs a continuous PQ key exchange. The static leg is Classic McEliece (chosen because its ciphertexts are tiny — 188 B — while its huge ~512 KB public keys are exchanged once, out of band, at enrolment); each exchange adds an ephemeral ML-KEM-768 encapsulation. Both KEM outputs feed one 256-bit key, which Rosenpass writes into the WireGuard peer's PSK slot via the kernel interface. WireGuard's next handshake mixes that PSK into its key schedule, so every session key depends on (a) Curve25519 ECDH, (b) the McEliece static leg, (c) the ephemeral ML-KEM leg. An attacker must break all applicable legs: a CRQC breaks (a) but not (b)/(c) — recorded traffic stays sealed; a hypothetical ML-KEM break still leaves (a) and (b).

**Rotation cadence (specified, not "Rosenpass default, whatever it is"):**

| Key | Cadence | Lifecycle |
|-----|---------|-----------|
| Rosenpass output → WG PSK | New exchange every **120 s** per peer pair (Rosenpass's design cadence) | Written to kernel PSK slot; previous PSK retained only until the peer's next successful WG handshake, then unrecoverable. Never written to disk by our orchestration; never enters Valkey (§2.7). |
| ML-KEM ephemeral keypair | **Per exchange** (every 120 s) | Generated in memory, used for one encapsulation round, zeroised. Compromise of an endpoint at time *t* exposes no exchange before *t* (forward secrecy on the PQ leg) and none after the next exchange. |
| WireGuard session keys | WireGuard-native (~120 s under traffic) | Kernel-managed, zeroised per WireGuard's own discipline. |
| WireGuard static identity key | Long-term; rotated on suspicion or at enrolment anniversaries (Owner act, like a CA re-key) | The one long-term secret per host. Stored only on the host (agenix-delivered, §5.4). Its compromise impersonates the host but decrypts nothing recorded (sessions are ephemeral + PQ-PSK'd). |
| McEliece static keypair | Long-term, same discipline as WG identity | Public half (~512 KB) distributed at enrolment by the coordination plane as *public* data. |
| Coordination-plane enrolment credential | One-shot, ≤1 h TTL (Headscale's pre-auth-key lesson) | Minted per enrolment, dies on use or expiry. |

**Cost accounting (honest):** Rosenpass peers exchange handshake traffic every 2 minutes *even when idle* — the endpoint answers a new class of UDP traffic continuously, weakening WireGuard's silence and adding a DoS surface Rosenpass mitigates with its own cookie/retransmission discipline but does not eliminate. Handshake establishment grows ~2.6 KB and up to 2 RTT (measured, ELCA Security 2026 lab figures). We accept both costs because HNDL (§3) is the threat the whole design exists to answer; the coordination plane (§2.3) additionally never exposes Rosenpass endpoints by DNS name, and fleet firewall policy rate-limits the Rosenpass port to known peer addresses where the topology allows.

**BSI/McEliece watch item:** Germany's BSI advised against Classic McEliece for new developments (Sept 2026, following improved attacks that are not yet practical). Rosenpass's hybrid construction confines the damage: a McEliece break degrades peer *authentication* assurance, not the confidentiality of recorded sessions (ML-KEM leg). The design therefore (a) treats Rosenpass's KEM agility as a monitored dependency — if upstream swaps the static leg, we follow; (b) never relies on the McEliece leg alone for anything.

### 2.3 Coordination / control plane — Tailscale's model, estate-built, Headscale's lessons

**Adopted model** (from Tailscale, via Headscale's reimplementation experience — not Tailscale's service, not Headscale's code as the foundation; see §6 for the build/adopt line and the kill criteria in PLAN.md that would reverse this):

- A coordination server that **distributes** — peer public keys (WireGuard + McEliece), endpoints, ACL policy, DNS configuration — and **never proxies or can read traffic**. Data flows peer-to-peer; the server is a rendezvous and registry, not a router.
- **Enrolment:** one-shot pre-auth credentials (≤1 h) or an interactive approval queue (Bacchetta's device-registry flow, §2.8). On enrolment the host presents its WG + McEliece public keys; the server assigns its overlay addresses from the estate ranges (100.64.0.0/10-style CGNAT space for v4, a ULA /48 for v6 — Tailscale's addressing lesson, avoiding collisions with every RFC1918 network the fleet will ever sit behind).
- **ACLs:** tag-based, default-deny, policy as a version-controlled file (Headscale's `policy.mode: file` lesson — policy lives in git, reviewed like code, never mutated through a UI into a database).
- **Nebula's correction to the model:** Tailscale's netmap is server-pushed and server-dependent. We borrow Nebula's certificate idea in reduced form: the coordination server *signs* each host's key-to-tags binding into a short-lived (24 h) enrolment certificate that peers can verify offline. If the coordination server is down or compromised, existing peers keep operating on the last signed netmap + certificates; a compromised server can *withhold* updates but cannot silently rewrite authorisations already countersigned into certificates without detection at audit (§3).
- **Relays (DERP's lesson):** when direct UDP fails, peers relay through estate DERP-style relays — HTTPS/443-encapsulated, relaying only WireGuard ciphertext, holding no keys. Relays are dumb, plural, and disposable; any fleet host with a public address can be one. Relay selection by measured latency (netcheck's lesson).
- **What the server stores:** peer registry and policy — in Valkey (§2.7) with the persistence discipline specified there. The server is *rebuildable from git + re-enrolment*: its loss is an availability event, not a confidentiality event.

### 2.4 What transfers from Tor — and what provably does not

**Transfers:**

1. **Rendezvous without a public endpoint (onion-service pattern).** The coordination server — the fleet's highest-value target — need not listen on a public address at all. Peers and the server meet by rendezvous: the server publishes a descriptor to a small set of estate introduction points (which can be ordinary fleet relays), and enrolment/sync sessions are built through them. Practical estate form: the coordination endpoint is reachable *only inside the overlay itself* (bootstrap problem solved by one public, minimal, key-only bootstrap relay that hands out introduction data and nothing else). A scanned internet finds no coordination server to attack.
2. **Pluggable-transport obfuscation for hostile networks.** Where a fleet host sits behind a censoring or DPI-ing network, the WireGuard/Rosenpass UDP flows can be wrapped in an obfs4/WebTunnel-style transport so the traffic does not present as "WireGuard + a PQ handshake every 120 s" — a fingerprint §2.2 honestly creates. This is a per-host option, not a default: obfuscation costs throughput and adds a dependency.
3. **Guard-node thinking.** Tor's guard design (stick to a small set of first hops so an adversary running relays sees you rarely) transfers to relay selection: peers pin a primary relay and rotate slowly, rather than spraying connections across all relays per session — limiting how many relay operators ever observe a given peer's metadata.

**Does not transfer:**

1. **Multi-hop onion routing for bulk traffic.** Tor's published performance reality: volunteer relays, three-hop circuits, and congestion control tuned for web traffic yield per-circuit throughput in the low single-digit Mbps and added latency in the hundreds of milliseconds (Tor Metrics' long-run medians; the design paper itself scopes Tor to interactive traffic). A fleet VPN exists to move Bacchetta sessions, builds, and backups at line rate. Onion routing would tax every flow ~3× bandwidth and an order of magnitude of latency to buy *anonymity against the fleet's own infrastructure* — a threat that does not exist inside one Owner's fleet (§3). Rejected on evidence, not taste.
2. **Exit-node anything.** The fleet has no "exit to the public internet anonymously" requirement; hosts use their local egress or an explicitly designated egress peer over plain WireGuard.
3. **Anonymity-set reasoning.** Tor's security scales with its crowd. A ~dozens-of-hosts private overlay has no crowd; pretending otherwise is theatre. Our metadata defences are minimisation (relays see ciphertext + endpoints only) and rendezvous-hiding the control plane — not anonymity.

### 2.5 Peer discovery & NAT traversal

- **Signalling:** peers learn candidate endpoints from the coordination plane (last-seen public endpoint per peer, DERP-style) and from STUN against estate relays (each relay doubles as a STUN server, Headscale's embedded-DERP lesson).
- **Traversal:** simultaneous UDP hole punching (birthday-paradox port spraying for symmetric NATs, per Tailscale's published NAT-traversal work), falling back to relay in order: direct → peer-relayed (a fleet host with a public address relays for a NAT'd sibling) → estate relay.
- **Endpoint roaming:** WireGuard roams natively (any authenticated packet from a new source re-points the endpoint) — retained; the coordination plane treats endpoint data as hints, never truth.
- **Discovery without the server:** mDNS on LANs for same-segment peers (Bacchetta's discovery problem is the same shape) and the last-known netmap cached on disk — a peer must be able to reach yesterday's fleet with the coordination server down.

### 2.6 DNS — Unbound inside the tunnel

- Every fleet host runs (or points at, per-host) **Unbound** as its resolver, bound to the overlay: recursive, **validating** (DNSSEC), **QNAME-minimising**, with aggressive negative caching and prefetch.
- **Leak discipline (the gate in PLAN.md):** the overlay is the *only* path for DNS. Host firewall policy (nftables, Nix-declared) drops UDP/TCP 53 and 853 egress on every non-overlay interface; applications' own DoH is the known bypass — countered by policy (browser DoH disabled via managed config where we manage the browser) and by accepting that a host deliberately running its own resolver config is out of policy scope, named here rather than pretended away.
- **Upstream policy:** Unbound recurses from the roots itself (no third-party resolver sees the fleet's query stream); where the local network blocks direct recursion, fallback is DoT to a designated estate egress host's Unbound — never to a public resolver. Split-horizon: fleet names (`*.fleet` internal zone, served from coordination-plane data) resolve inside; everything else recurses.
- **Why Unbound and not a forwarder (dnsmasq/systemd-resolved):** validation must happen on the host that asks; a forwarder moves trust to whoever runs the upstream. Unbound is the only entry in its class that is a full validating recursive resolver designed to be run per-host/per-site. (Valkey is *not* a DNS cache here — see §2.7; Unbound's own cache is the DNS cache.)

### 2.7 Coordination state — Valkey, with a hard never-list

Valkey (the BSD-licensed Redis fork — licence audited in §6; plain Redis's post-2024 licence change is why the brief names Valkey first) holds **coordination state only**:

**Valkey holds:**
- Peer registry: host id → {WG pubkey, McEliece pubkey, overlay addresses, tags, last-seen endpoint candidates, enrolment-certificate expiry}. All *public* or *metadata* values.
- Rotation schedule state: per-peer-pair *next-rotation timestamps and exchange counters* — the schedule, not the keys.
- Session/presence state: which peers are currently reachable via which relay; short-lived rendezvous tokens (TTL ≤ their session).
- Rate-limit and audit counters (append-only audit digests, hashed, no payloads).

**Valkey must NEVER hold:**
- WireGuard private keys, Rosenpass output PSKs, ML-KEM/McEliece private keys, session keys — *no key material of any kind, at any TTL*. The PSK path is Rosenpass-daemon → kernel, in memory, and never transits the coordination plane at all (§2.2's table). This is the load-bearing separation: **compromising Valkey or the coordination server yields the fleet's phone book, not its keys.**
- Payload traffic, DNS query logs (Unbound logs stay on-host, and default to off), or anything whose loss would be a confidentiality event rather than an availability event.

**Persistence discipline:** persistence OFF by default (state is reconstructible: registry from re-registration + git-held policy; presence from liveness). Where an AOF is wanted for warm restarts, it is encrypted at rest and its loss is rehearsed, not feared. Every key in Valkey carries a TTL consistent with the ephemeral design: presence ≤ 5 min, rendezvous tokens ≤ session, schedule state ≤ 2× rotation interval. A Valkey instance found holding a value without a TTL is a lint failure in review, the same class as a static PSK in a config file.

### 2.8 Bacchetta integration (T3, PLAN.md)

Bacchetta (the estate's device-provisioning MCP) is this VPN's first customer and its enrolment front-end: Bacchetta's registry flow mints the one-shot enrolment credential (§2.3), and once a host is on the overlay, Bacchetta reaches it at its overlay address for provisioning and package management — replacing today's per-host SSH-over-tailnet reachability with an estate-owned transport whose keys Bacchetta's registry already vouches for. The VPN does not absorb Bacchetta: registry *of devices* stays Bacchetta's; registry *of peers* is the coordination plane's; they cross-check (§3, endpoint compromise).

---

## 3. Threat model

Adversary classes: (A) a state-level passive collector with a quantum roadmap; (B) an active network attacker on paths between fleet hosts; (C) a hostile local network (hotel/café/ISP DPI); (D) a thief of a single fleet endpoint; (E) an attacker who compromises estate infrastructure (coordination server, a relay, Valkey).

| # | Threat | Mechanism | Design's answer | Residual / honest status |
|---|--------|-----------|-----------------|--------------------------|
| T1 | **Harvest-now-decrypt-later** | (A) records WireGuard handshakes + ciphertext today; a CRQC later breaks Curve25519 and unwraps sessions. | Rosenpass hybrid (§2.2): every session key also depends on McEliece + ephemeral ML-KEM legs. Recorded traffic needs *all* legs broken. Ephemeral ML-KEM gives the PQ leg forward secrecy, so even later endpoint seizure doesn't reopen old sessions. | **Answered** for confidentiality. Caveat: the *authentication* leg (McEliece static) has the BSI watch item (§2.2); a future McEliece break + active MITM at that future time is a different, lesser exposure than retro-decryption. |
| T2 | **Coordination-server compromise** | (E) owns the registry/policy writer: enrols a rogue peer, retags a host, withholds updates. | Server holds no key material (§2.7 never-list) → no traffic decryption. Rogue enrolment is bounded by: enrolment credentials are one-shot and minted out-of-band (Bacchetta/Owner act); tag bindings are countersigned into 24 h certificates (§2.3) so silent retagging is detectable at audit; policy is a git file — a server pushing policy that doesn't match git HEAD is a pageable event. Full audit log digests anchored outside the server. | **Partially answered.** A compromised server can deny service and can attempt rogue enrolment during its window; detection is audit-based (minutes–hours), not preventive. Named, not solved. |
| T3 | **Relay compromise** | (E)/(B) runs or owns a DERP-style relay. | Relays forward WireGuard ciphertext only; they hold no keys and cannot decrypt or inject (WireGuard authentication rejects garbage silently). What a relay *learns*: which overlay identities talk, when, and how much. Guard-pinning (§2.4) limits spread. | **Answered for content; open for metadata.** Traffic-volume correlation by a relay operator who also observes elsewhere is T5. |
| T4 | **Endpoint compromise** | (D) owns one fleet host: its WG + McEliece private keys, live session keys. | Blast radius is that host: it can impersonate itself and decrypt its own live sessions. It cannot decrypt other pairs (per-pair PSKs, peer-to-peer data plane), cannot mint enrolments (one-shot credentials live elsewhere), and recorded traffic stays sealed (ephemerals zeroised; PSK history unrecoverable). Revocation = coordination-plane peer removal + ACL retag; propagates on next netmap push. | **Answered as containment.** Detection of the compromise itself is an endpoint-EDR problem, out of scope and stated so. |
| T5 | **Traffic correlation** | (A)/(E) observes multiple points (relays, ISP taps) and correlates timing/volume to map who-talks-to-whom inside the fleet. | Minimisation only: no public coordination endpoint to watch (§2.4 rendezvous), relays see ciphertext, guard pinning reduces vantage points. No padding, no cover traffic, no multi-hop — by the §2.4 evidence argument. | **Not solved.** A global passive adversary can correlate a small fleet's flows. Stated plainly: this design does not buy anonymity, and any future requirement for it is a different system (Tor-class), not a feature flag here. |
| T6 | **DNS leakage** | (C)/(B) host queries escape the tunnel (pre-tunnel boot window, split-brain resolver config, app DoH), revealing fleet intent and internal names. | Unbound-only resolution + egress firewall drops on ports 53/853 off-overlay (§2.6); fleet zone exists only inside; boot-window policy: overlay-up precedes general egress in the Nix network unit ordering, and the drop rules are interface-based, not tunnel-state-based, so "tunnel down" fails closed. External-resolver leak test is a T2 gate (PLAN.md). | **Answered**, with the named exception of applications that deliberately bypass system DNS (managed-browser policy covers the managed fleet; unmanaged apps are out of scope by declaration). |
| T7 | **Key-rotation window attacks** | (B) races the 120 s PSK rotation: blocks Rosenpass traffic to freeze peers on an old PSK, or floods the Rosenpass port to exhaust the daemon. | Freezing gains the attacker little: the frozen PSK is itself a PQ-derived secret they don't hold — rotation staleness degrades forward-secrecy *freshness*, not confidentiality, and WireGuard session rekeying continues independently. Rosenpass's cookie mechanism + per-peer rate limiting bound the flood; orchestration alerts when a pair's rotation lag exceeds 3 intervals (360 s) — a stalled rotation is a pageable signal, not a silent state. Firewall policy restricts the Rosenpass port to known peer endpoints where topology allows. | **Answered** (degradation is graceful and alarmed). |
| T8 | **Downgrade / algorithm-agility attack** | (B)/(E) convinces a peer to run without Rosenpass ("plain WireGuard mode") or with a weaker KEM set. | There is **no plain mode**: orchestration treats a peer with no live Rosenpass exchange as *down*, not as classical-only (fail-closed, the estate's standard posture). KEM set is pinned in signed config; a change is a config commit, not a negotiation. | **Answered** by refusal to negotiate. |
| T9 | **Time attacks** | (B) shifts a host's clock to stretch key lifetimes / certificate validity. | Rotation cadence is interval-based (monotonic clocks), not wall-clock; certificate expiry uses wall clock but at 24 h granularity where minute-scale shifts are noise; fleet hosts run authenticated NTP inside the overlay. | **Answered** at this design's granularity. |
| T10 | **Supply-chain compromise of adopted crypto** | Malicious or buggy liboqs/Rosenpass/WireGuard release. | Nix flakes pin every input by hash (§5); upgrades are deliberate commits with the estate's standard review; Rosenpass/WireGuard are adopted *because* reimplementation is worse (§6). | **Partially answered** — pinning controls *when* we take a bad release, not whether one exists. Accepted, as the alternative (hand-rolled crypto) is strictly worse. |

---

## 4. (Reserved — folded into §2/§3 by reference.)

---

## 5. IaC evaluation — Nix vs Ansible vs Terraform, per layer, on evidence

The Owner's gut: *"Nix makes Ansible/Terraform unnecessary — but don't assume it."* Evaluated per layer. Estate doctrine is Nix-flakes-first (Owner ruling 2026-12-03), so any verdict for Ansible/Terraform below names the concrete gap Nix leaves, per the commission.

### 5.1 Host configuration — NixOS hosts → **Nix, unambiguously**

For any host that *is* NixOS, a NixOS module is strictly stronger than Ansible on every axis that matters here: the configuration is the system (declarative, atomic rollback via generations — which is also the VPN's update story for NixOS Bacchetta targets), evaluation is reproducible from a flake lock, and there is no agent, no Python runtime, and no imperative drift to audit. Ansible's model (push imperative tasks over SSH, idempotence by convention) is weaker *on NixOS hosts specifically* because it fights the system's own declarative core. Algo (§1, #14) is the limiting case that proves the appeal of "no daemon left behind" — NixOS achieves the same property structurally.

**Verdict: Nix. Flip condition:** none for NixOS hosts.

### 5.2 Non-Nix hosts (Windows 11, Mint, Arch, Android/iOS in the Bacchetta fleet) → **Ansible earns a scoped place — here is the concrete gap**

This is where the gut feeling fails on evidence, in two different ways:

- **Nix-the-package-manager on foreign Linux (Mint, Arch):** Nix installs and runs fine on both, and home-manager/nix-darwin-style user-level configuration genuinely covers *userland*: packages, dotfiles, user services. **The gap:** the VPN's load-bearing host configuration is *system* level — kernel WireGuard interfaces, nftables egress policy (§2.6's leak gate lives or dies here), systemd unit ordering (overlay-before-egress), Unbound as the system resolver. On a non-NixOS host, Nix does not own systemd, the kernel, or the network stack; expressing those through Nix means generating files that something else must still apply with root, in order, and verify — at which point the "something else" is a configuration-management tool wearing a Nix costume. Arch compounds it: Nix-on-Arch duplicates the system package manager's role for the exact packages (wireguard-tools, unbound) that pacman already manages natively.
- **Windows 11:** Nix does not target Windows at all (WSL is a guest, not the host). home-manager has no Windows story. The concrete gap is total: Windows fleet hosts need their WireGuard service, firewall policy, and resolver configuration managed by *something* — Ansible's WinRM modules, or Bacchetta's own actuators (§2.8), but not Nix.

**Verdict: Ansible for system-level configuration of non-NixOS Linux hosts and for Windows, scoped to exactly the VPN's host contract (packages, units, firewall, resolver); Nix (home-manager) may still own userland on those hosts where the Owner wants it.** This is a *scoped* Ansible: one role per OS family implementing the same host contract the NixOS module implements, with the same read-back verification. **Flip condition:** if the non-NixOS fleet shrinks to zero (all hosts NixOS or Bacchetta-actuator-managed), Ansible retires.

Note what this does *not* concede: Ansible never touches NixOS hosts, never holds the design's centre, and its inventories are generated from the same fleet registry (Bacchetta/coordination data), not hand-maintained.

### 5.3 Cloud / resource provisioning → **Terraform's niche is real but, for this system, empty**

Terraform's actual competence is one thing: creating and mutating resources through cloud APIs (VMs, VPCs, security groups, DNS records at a registrar) with a state graph. Nix does not do this and does not pretend to; nixops-style successors never achieved Terraform's provider ecosystem.

Evidence for *this* VPN: the infrastructure is (a) fleet hosts the Owner already owns (primo + Bacchetta fleet — bare metal and existing machines), (b) relays that are ordinary fleet hosts with a public address, (c) at most a small number of cheap VPSs as public relays/introduction points. For (c), the provisioning act is "create one VPS, run the NixOS/Ansible host contract on it" — a one-command provider CLI call or a web console act, after which all *configuration* is §5.1/§5.2. Terraform earns its complexity when resource *graphs* churn (autoscaling fleets, multi-service cloud topologies); a static handful of relay VPSs is not that. **Terraform state is also a liability this design refuses by default:** state files concentrate exactly the infrastructure map (and, in real deployments, secrets) that §3 works to minimise, in a file that must then itself be protected, locked, and backed up.

**Verdict: no Terraform.** VPS creation, if any, is a documented manual/provider-CLI step whose output (an IP and an SSH key) feeds §5.1/§5.2. **Flip condition:** if the relay/introduction tier ever becomes elastic cloud infrastructure (autoscaling, multi-region resource graphs), Terraform — or its OpenTofu fork, licence §6 — is re-evaluated for that tier only.

### 5.4 Secrets → **agenix/sops-nix inside the Nix world; Ansible Vault only inside Ansible's scope; Terraform state holds nothing**

- The VPN's secrets are few and sharp: per-host WireGuard private key, McEliece private key, coordination enrolment credentials. On NixOS: **agenix** (age-encrypted secrets decrypted at activation, keyed to host SSH keys) or sops-nix — both keep ciphertext in git and plaintext only in tmpfs on the target host. agenix is the simpler fit (fewer moving parts, no SOPS key-service assumptions).
- On Ansible-managed hosts: Ansible Vault-encrypted values in the same repo, decrypted at apply time; parity of discipline, not of mechanism.
- Terraform: holds no secrets because Terraform manages nothing (§5.3). Stated explicitly because "just use TF for everything" is how state files become secret stores.
- Rotation interplay: secrets delivered by agenix/Vault are the *long-term identity* secrets only. Everything ephemeral (§2.2's table) is generated on-host and never transits any IaC tool — a property worth stating, because it means IaC compromise ≠ session compromise, mirroring §2.7's Valkey rule.

### 5.5 IaC summary

| Layer | Verdict | The gap that decides it |
|-------|---------|------------------------|
| NixOS host config | **Nix** (flake + NixOS module) | None — Nix is strictly stronger here |
| Non-NixOS Linux system config (Mint, Arch) | **Ansible**, one scoped role per family | Nix doesn't own systemd/kernel/network on foreign distros |
| Windows 11 host config | **Ansible** (WinRM) or Bacchetta actuators | Nix has no Windows target at all |
| Userland on foreign hosts | Nix (home-manager), optional | — |
| Cloud resource creation | **Neither** (manual/CLI, documented) | TF's niche (resource graphs) is empty at this scale; its state is a liability |
| Secrets | agenix (Nix) / Vault (Ansible scope) | TF state excluded by design |

The Owner's gut is therefore **right about the centre and wrong at the edges**: Nix does make Ansible/Terraform unnecessary *for the NixOS core and for provisioning*, and Ansible survives only as a scoped adapter for hosts Nix cannot own. That is a smaller Ansible than habit suggests — and it is evidence, not assumption, either way.

---

## 6. Build vs adopt, and the licence audit

**Hard line:** Noise, WireGuard, and all KEMs are adopted, never reimplemented. Hand-rolled crypto is how fleets die; the estate's originality budget is spent where the census shows no adequate existing thing: the coordination plane's estate specifics, the rotation *orchestration* (scheduling, lag alerting, enrolment glue — Rosenpass itself does the cryptography), the Unbound/Valkey integration, and deployment.

| Component | Adopt / Build | Source & licence | Notes |
|-----------|---------------|------------------|-------|
| WireGuard (kernel) | **Adopt** | GPL-2.0 (kernel module) | Unmodified. GPL is at arm's length: we ship configuration, not derivative code. |
| wireguard-go / boringtun (non-kernel hosts) | **Adopt** | MIT / BSD-3-Clause (boringtun) | Only where kernel WG is unavailable. |
| Rosenpass | **Adopt** | Apache-2.0 OR MIT (Rust) | Unmodified daemon. liboqs dependency (MIT) is its crypto provider — pinned via our flake, tracked for the BSI/McEliece item (§2.2). |
| ML-KEM / Classic McEliece | **Adopt via Rosenpass/liboqs only** | liboqs: MIT | Never called directly by estate code. |
| Coordination plane | **Build** (estate-original) | Estate code, Rust | The Tailscale *model*; informed by Headscale's lessons. Not a Headscale fork: Headscale's purpose is protocol-compatibility with Tailscale clients, which constrains it in ways an estate-native plane is not (we control both ends). PLAN.md's kill criteria name the evidence that would reverse this and adopt Headscale instead. |
| DERP-style relay | **Build thin** (or adopt Headscale's standalone derper as a stopgap in T1) | Estate code / derper is BSD-3-Clause | A relay is a deliberately dumb ciphertext forwarder; thin enough to build, and building it keeps the rendezvous design (§2.4) in our hands. |
| Unbound | **Adopt** | BSD-3-Clause (NLnet Labs) | Unmodified daemon; estate work is configuration + the leak-gate harness. |
| Valkey | **Adopt** | BSD-3-Clause (Valkey fork) | Chosen over Redis proper: Redis's 2024 licence change (RSALv2/SSPL dual) makes stock Redis a poor foundation for estate infrastructure; Valkey is the community fork under the original BSD terms. Estate work: schema, TTL linting, never-list enforcement (§2.7). |
| Tor pluggable transports (obfs4 / WebTunnel) | **Adopt, optional per-host** | obfs4: BSD-2-Clause; lyrebird BSD-3-Clause | Only the transport layer, only on hosts that need it (§2.4). Tor itself is not a dependency. |
| Nix / NixOS / agenix | **Adopt** | Nix: LGPL-2.1; agenix: MIT | Deployment plane (§5). |
| Ansible (scoped) | **Adopt** | GPL-3.0 | Tooling run by us, not linked into shipped code (§5.2). |

**Licence posture:** everything in the data/PQ path is permissive or kernel-GPL at arm's length; the two copyleft exposures (kernel WireGuard, Ansible) are both *use*, not *linkage*. ZeroTier was excluded in part on licence (§1). Nothing adopted requires a hosted account with anyone.

---

## 7. Name candidates

Checked 2026-12-03: crates.io API (404 = unregistered) and GitHub (repo existence under the estate orgs `qompassai` and `NTRanch`, plus top-level user/org name collision). A candidate is listed only if the crates.io name is free **and** neither estate org has the repo. (Top-level GitHub *user/org* collisions are noted where they exist — they don't block an estate-org repo, but they do block ever taking the bare github.com/\<name\> identity.)

| Candidate | crates.io | github.com/qompassai | github.com/NTRanch | Bare github.com/\<name\> | Character |
|-----------|-----------|----------------------|--------------------|--------------------------|-----------|
| **shroudmesh** | free | free | free | free | ~~Recommended.~~ **Superseded** — Owner ruling 2026-12-03 13:54 PT: the name of record is **maglia** (verified free on crates.io and as qompassai/maglia, 2026-12-03); see RECORD.md's provenance note. "Shroud" = the silence + HNDL posture; "mesh" = the topology. No collisions anywhere checked. |
| **rosenveil** | free | free | free | free | Names the Rosenpass lineage honestly; "veil" for the overlay. |
| **veilkeeper** | free | free | free | free | Coordination-plane flavour (the keeper of the registry). |
| **rosenward** | free | free | free | free | "Ward" = guard duty; fits the sheepdog register. |
| veilmesh | free | free | free | **taken** (a GitHub user/org named `veilmesh` exists) | Good name, bare-identity blocked; usable only as an org repo. |
| veiltail | free | free | free | **taken** | Also too derivative of Tailscale; listed for completeness, not recommended. |
| pqmesh | free | free | free | **taken** | Descriptive but bare-identity blocked and generic. |
| veilnet | **taken** on crates.io | — | — | — | Excluded by the name-availability rule. |

~~**Recommendation: `shroudmesh`** — fully clear on every surface checked, pronounceable, and it describes the two properties the design actually sells (silence, mesh) without borrowing another project's name (Rosenpass/Tailscale) or promising anonymity it doesn't provide (no "dark-"/"ghost-" names — §3 T5 is honest that this is not an anonymity system, and the name shouldn't claim otherwise).~~

**Superseded (Owner ruling, 2026-12-03 13:54 PT):** the project is renamed **maglia** and the repo founded as qompassai/maglia in the same motion. The Owner's reason: the estate naming convention — a single lowercase Italian word, as with vongola and bacchetta ("maglia" = a mesh, a link). `maglia` was verified free on crates.io and as github.com/qompassai/maglia before the ruling. The census above stands as the availability evidence for the candidates it checked; the name of record is maglia. See RECORD.md, "Provenance note — the rename".

---

## 8. Sources

Primary, for load-bearing claims:

- Donenfeld, *WireGuard: Next Generation Kernel Network Tunnel* (whitepaper) — Noise_IK construction, cryptokey routing, silence, rekey discipline, the PSK slot's stated purpose as PQ defence-in-depth.
- Rosenpass project (rosenpass.eu) + *Rosenpass Whitepaper* — hybrid McEliece/ML-KEM design, 2-minute PSK refresh, ProVerif analysis; ELCA Security, *The cost of a quantum-safe VPN* (2026) for measured handshake overhead (+2.6 KB, ≤2 RTT) and the BSI Classic McEliece advisory.
- Dingledine, Mathewson, Syverson, *Tor: The Second-Generation Onion Router* (2004) + Tor Metrics — what onion routing buys and its throughput/latency class.
- Tailscale documentation & *How Tailscale works*; Headscale documentation (headscale.net) — coordination-server model, DERP, ACL policy files, pre-auth enrolment; Headscale's existence and limits as the self-hosted lesson.
- Nebula documentation (nebula.defined.net) — certificate-carried authorisation, lighthouse discovery.
- ArchWiki, *Category:Virtual Private Network* and *List of applications § VPN clients* (retrieved 2026-12-03, mirror + index corroboration per §1.1).
- NIST FIPS 203 (ML-KEM) — the standardised KEM leg.
- Valkey project (BSD-3-Clause fork) and Redis's 2024 licence change — the §6 licence call.
