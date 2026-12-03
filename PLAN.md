# PQ Fleet VPN — Tranche Plan

Companion to STUDY.md. Each tranche is gated; a gate is evidence, not a vibe. Kill criteria are stated up front (§4) so that stopping is a decision we pre-made, not a failure we improvise.

**Naming:** **maglia** — Owner ruling 2026-12-03 13:54 PT (formerly the working title; STUDY.md §7's recommendation superseded by the ruling — see RECORD.md, "Provenance note — the rename"). Repo: https://github.com/qompassai/maglia.

---

## T1 — Data plane + PQ key plane, two hosts

**Scope:** primo ↔ one other fleet host (the second host is any always-on estate machine; the pair is the proving ground).

- Kernel WireGuard both ends, static config, cryptokey routing, one /32 (v4) + one /128 (v6) per host from the estate overlay ranges.
- Rosenpass (stock, unmodified) running per the STUDY §2.2 lifecycle: 120 s PSK rotation, ephemeral ML-KEM per exchange, PSKs never on disk, never in any coordination store.
- Orchestration (the estate-original sliver of T1): a small supervisor that (a) starts Rosenpass + WireGuard in the right order, (b) watches rotation lag per pair and alerts past 3 missed intervals, (c) enforces fail-closed — a peer with no live Rosenpass exchange is treated as down (STUDY T8).
- Deployment: Nix flake — NixOS module if both hosts are NixOS; otherwise the §5.2 split (Nix where it owns the system, scoped Ansible role where it doesn't). The flake pins Rosenpass and wireguard-tools by hash.
- **No coordination server in T1.** Two hosts, static peer files, enrolment by hand. T1 proves the tunnel and the rotation; the control plane is T3's problem and must not be allowed to block T1's evidence.

**Gates (all must pass):**
1. **Rotation proof by packet capture:** capture on the underlay during live traffic shows Rosenpass exchanges on their 120 s cadence, and WireGuard re-handshakes consuming fresh PSKs — with **zero session drops** across ≥10 consecutive rotations under load (iperf3 + an interactive SSH session held open across the window; the SSH session surviving is the human-meaningful form of the evidence).
2. **HNDL spot-check:** with Rosenpass stopped (control run), the same capture shows plain WireGuard — demonstrating the difference is the PQ leg and nothing else; then Rosenpass restored and the fail-closed supervisor treats the control window as an outage, as designed.
3. **Throughput/latency baseline:** kernel-WG-only vs WG+Rosenpass on the same path; Rosenpass's steady-state data-plane cost must be ≈0 (it is not in the data path — if measurement shows otherwise, that is a finding, not a rounding error). Handshake-establishment overhead recorded against the STUDY's cited figures.
4. **Twin-run determinism:** the flake builds the identical closure on both hosts (`nix build` twice, hash-equal), and the generated peer configs are byte-identical across two evaluations of the flake.
5. **Silence audit:** an external port scan of both hosts shows no unexpected responders; the Rosenpass port's exposure is exactly as designed and documented.

## T2 — DNS + coordination state

**Scope:** Unbound and Valkey join the stack, still on the T1 pair (plus optionally a third host as the first relay).

- Unbound per STUDY §2.6: validating, QNAME-minimising, fleet-internal zone, recursion from the roots; nftables egress policy (53/853 off-overlay dropped) delivered by the same IaC path as T1.
- Valkey per STUDY §2.7: peer registry + rotation-schedule state + presence, persistence off, TTL lint in CI (a key spec without a TTL fails the build), and a **never-list test**: an automated check that no key matching key-material patterns can be written through the coordination API (the API has no verb that accepts key material at all — the test proves the negative).
- Coordination plane, minimal viable: netmap distribution to the (now 2–3) peers from git-held policy; enrolment by one-shot credential; the 24 h countersigned enrolment certificates (STUDY §2.3). Reachable only inside the overlay + via the bootstrap relay for first enrolment.
- First DERP-style relay on a public-address fleet host; guard-pinned relay selection.

**Gates:**
1. **DNS leak gate (external):** from a tunnel host, an external resolver test (a query-canary: unique names under a test zone whose authoritative server we control/log) proves (a) canary queries arrive via the tunnel path only, (b) with the tunnel forced down, queries *fail* rather than leak (fail-closed), (c) no queries for fleet-zone names ever reach the external authoritative log.
2. **DNSSEC validation proof:** a deliberately bogus-signed test domain returns SERVFAIL; a valid signed domain resolves. (Planted-control discipline: the gate must be able to fail.)
3. **Valkey never-list proof:** the automated negative test above, plus a manual audit of a running instance's full keyspace showing only registry/schedule/presence classes, all with TTLs.
4. **Coordination-compromise drill:** with the coordination server's Valkey wiped mid-run, existing peers keep passing traffic on the last netmap (availability claim), and a server pushing policy ≠ git HEAD raises the audit alert (T2 threat, STUDY §3).
5. **Relay blindness check:** packet capture *on the relay* during a peer-to-peer session shows ciphertext only, and the relay's process state holds no key material to seize.

## T3 — Fleet rollout + Bacchetta integration

**Scope:** every Bacchetta-managed host class joins: NixOS (Nix module), Mint/Arch (scoped Ansible role), Windows 11 (Ansible/WinRM or Bacchetta actuators), phones as overlay *clients* only where the platform allows (Android/iOS use a stock WireGuard client config issued by enrolment — no Rosenpass on phones in T3; the phone's PQ posture is recorded as a known gap, not papered over: a phone↔server pair's PSK is rotated server-side only where Rosenpass has a mobile story, else that pair is flagged classical-only in the registry and the Owner sees it in the fleet report).

- Bacchetta integration per STUDY §2.8: Bacchetta mints enrolment credentials; post-enrolment, Bacchetta reaches hosts at overlay addresses; the Bacchetta device registry and the coordination peer registry cross-check on a schedule, and a mismatch (a peer with no device, a device with no peer) is a report, not a silent state.
- Pluggable-transport wrapping (STUDY §2.4) available per-host for hostile networks; off by default.
- Fleet report: per-pair PQ status (rotating / classical-only / down), rotation-lag summary, DNS-gate status per host — the operator's single page.

**Gates:**
1. **Per-host-class bring-up proof:** one host of each class (NixOS, Mint, Arch, Windows) enrols from scratch using only the documented flow and passes the T1 rotation evidence + T2 DNS gate in its class's own way (Windows DNS-gate via its resolver configuration read-back).
2. **Revocation drill:** a host is revoked; within one netmap cycle it cannot handshake with any peer (capture-proven), and Bacchetta's registry shows the revocation consistently.
3. **Kill-switch drill:** coordination server down for 24 h (simulated) — fleet keeps operating on cached netmaps; new enrolments queue visibly rather than failing silently.
4. **Read-back verification (Bacchetta discipline):** for every host, the *re-read* configuration (peer table, resolver, firewall) matches desired state — the update is "done" when the inventory says so, not when the apply command exited 0.

---

## 4. Kill criteria — when we stop and run stock Headscale + Rosenpass instead

Any **one** of these, evidenced, triggers the pre-made decision: abandon the estate coordination plane, adopt **Headscale (BSD-3-Clause) + stock Tailscale clients + Rosenpass**, keep Unbound/Valkey/Nix work (none of it depends on who wrote the coordination server), and record the reversal in the study per rule 13.

1. **Rotation instability:** in T1, Rosenpass rotation causes session drops or handshake failures that persist across a Rosenpass point release — i.e. the adopted PQ leg is not production-stable on our hosts, and no config change fixes it. (If the *data plane itself* is the problem, the fallback is Headscale+Rosenpass on the same evidence — the kill targets our orchestration/coordination work, not the adopted components.)
2. **Coordination-plane cost blowout:** the estate coordination plane's T2 scope cannot reach its gates with the effort of roughly one focused programme — operationalised as: if, at T2's midpoint review, netmap distribution + enrolment + certificates are not demonstrably working on the 3-host proving ground, the build-vs-adopt call was wrong and Headscale's working implementation wins by default.
3. **Client reality:** if a fleet host class that matters cannot run our stack (e.g. a Rosenpass or WireGuard constraint on a platform we must support) but *can* run stock Tailscale clients against Headscale — coverage beats purity.
4. **Upstream convergence:** if Headscale (or Tailscale protocol evolution) ships first-class PQ key rotation (Rosenpass integration or native ML-KEM PSK distribution), our coordination plane's reason to exist narrows to the certificate twist (§2.3) — re-evaluate then; if the twist alone doesn't justify a private control plane, kill.
5. **Security finding:** any design-level flaw found in our coordination plane that Headscale's simpler, more-reviewed codebase does not share (e.g. our certificate scheme admits a forgery or downgrade path) — stop, disclose in the record, fall back.

What is **not** a kill criterion: Rosenpass upstream swapping its static KEM leg (BSI item) — that's a dependency to follow, not a design failure; and raw performance, since Rosenpass is out of the data path by construction.

---

## 5. Sequencing note

T1 is deliberately small enough to be wrong cheaply: two hosts, no server, packet captures as the gate. T2 adds the two stateful services only after the tunnel's core claim (rotation without drops) is proven. T3 is rollout, and its per-class gates exist because §5 of the study says the fleet is heterogeneous — the plan respects the same evidence.
