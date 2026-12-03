# PQ Fleet VPN — Design Study Record

**Date:** 2026-12-03. **Commission:** Owner, 2026-12-03 07:26 PT — design study for an estate-owned VPN adapting the optimal aspects of Rosenpass, WireGuard, Tor, Tailscale, the rest of the ArchWiki VPN category, plus Valkey/Redis and Unbound; PQ cryptography and ephemeral rotating keys as hard requirements; the Nix-vs-Ansible/Terraform IaC question to be *evaluated*, not assumed (Owner: "my gut says nix would make ansible/terraform unnecessary — but I don't want to assume").

**Deliverables:** `STUDY.md` (census, architecture, threat model, IaC evaluation, build-vs-adopt + licence audit, name candidates), `PLAN.md` (T1–T3 tranches with gates and pre-made kill criteria). No code written, no repo created — per commission.

## What was done

1. **Census.** wiki.archlinux.org refuses automated fetches (Anubis proof-of-work wall — both the category page and the MediaWiki API endpoint returned the Anubis denial on 2026-12-03). The census was therefore built from: (a) the ArchWiki static mirror (archwiki.karmanyaah.malhotra.cc), which returned the category's definition text and its single subcategory (VPN providers) but not the dynamically generated member list; (b) ArchWiki's own *List of applications § VPN clients*, retrieved via search index; (c) per-page `[[Category:Virtual Private Network]]` declarations visible in search indices. Entries whose membership could not be corroborated are marked **[adjacent]** in the study (Tor, I2P) rather than silently included — the study states this method and its limits in §1.1.
2. **Primary sources** for load-bearing claims: Rosenpass design (hybrid Classic McEliece + ephemeral ML-KEM-768 → WireGuard PSK, 120 s refresh, ProVerif analysis), including the ELCA Security 2026 measurements (handshake +2.6 KB, ≤2 RTT; BSI's Sept 2026 advisory against Classic McEliece for new designs — folded into the study as a watch item with the hybrid-containment argument); WireGuard whitepaper positions; Headscale's self-hosted control-plane lessons (file-mode ACL policy, embedded DERP, pre-auth enrolment); Tor's transferable/non-transferable split argued on throughput evidence.
3. **IaC evaluation** done per layer with flip conditions (STUDY §5). Headline: Nix wins the NixOS core and provisioning is nobody's (Terraform's resource-graph niche is empty at this scale; its state file is a refused liability); **Ansible survives scoped** — the concrete gap: Nix does not own systemd/kernel/network on foreign distros (Mint/Arch system-level host contract) and has no Windows target at all. Secrets: agenix/Vault; Terraform holds nothing.
4. **Name availability** checked per the standing rule before any candidate was listed: crates.io API queried with a proper User-Agent (bare requests 403; with UA, 404 = free). `veilnet` was **taken** on crates.io and is excluded in the study. GitHub checked for repo existence under both estate orgs (qompassai, NTRanch) and for bare-name user/org collisions (veilmesh, veiltail, pqmesh have bare-name collisions — noted in the table, not hidden). Recommendation: ~~**shroudmesh** — clear on every surface checked~~ — **superseded by Owner ruling 2026-12-03 13:54 PT: the name of record is maglia** (see "Provenance note — the rename" below).

## Verdicts of record (study § references)

- Data plane: WireGuard kernel, adopted. PQ: Rosenpass, adopted as-is, 120 s rotation lifecycle specified. **Hard line: no reimplementation of Noise/WireGuard/KEMs.**
- Coordination: Tailscale's *model*, estate-built, with Nebula's countersigned-certificate correction and Headscale's lessons; Valkey for coordination state under an explicit never-hold-key-material rule; Unbound in-tunnel with a fail-closed leak discipline.
- Tor: rendezvous-hiding of the coordination plane + optional pluggable transports transfer; multi-hop bulk routing rejected on throughput evidence; traffic correlation declared **not solved** (STUDY §3 T5) rather than theatre'd.
- Kill criteria pre-made (PLAN §4): five evidenced triggers that reverse the coordination build decision in favour of stock Headscale + Rosenpass.

## Flags / follow-ons for the parent agent

- The census's one soft spot is named in STUDY §1.1: exact category membership for the [adjacent] entries (Tor, I2P) could not be verified against the live category page because of the Anubis wall; if the Owner wants a byte-exact member list, a human browser visit to the category page settles it in one look.
- No tranche is commissioned by this study. T1 (PLAN.md) is the first actionable item when the Owner rules: two hosts, rotation proven by packet capture.
- The Bacchetta design write-up (the commission's sibling item) and this study cross-reference: Bacchetta is this VPN's enrolment front-end and first transport customer (STUDY §2.8).

## Provenance note — the rename (2026-12-03)

This record is seeded as part of the founding commit of **qompassai/maglia**.

- **Former name:** shroudmesh — the STUDY.md §7 recommendation, and the name in force while T1 and T2 were executed.
- **Ruling:** Owner, 2026-12-03 13:54 PT — the project is renamed **maglia**, and the repo is founded under that name as a single motion. The same ruling resolves the repo-creation decision the Owner tabled at 12:24 PT the same day: the fold-in census of record found no existing estate home for this project (bacchetta is its first customer, not its parent — STUDY §2.8; vongola is an L7 reverse proxy, a different layer), so a new repo it is.
- **Why:** the estate naming convention — a single lowercase Italian word, as with vongola and bacchetta. "Maglia" is Italian for a mesh / a link of a net: the thing this network is. "Shroudmesh" broke the convention twice (English, and a compound).
- **Availability:** `maglia` verified free on crates.io and as github.com/qompassai/maglia on 2026-12-03 (checked 13:50 PT, before the ruling).
- **Exactly what changed in the seeded copies** (rule 13 — no silent rewrites; each change is dated and points here):
  1. `STUDY.md` — Status and Working-title lines updated to the name of record; §7 table's "Recommended" verdict struck and superseded in place; §7 recommendation paragraph struck through in full, with a dated supersession note beneath it.
  2. `PLAN.md` — the Naming line replaced with the ruling.
  3. `RECORD.md` — item 4's recommendation struck and superseded in place; this note added.
  4. `T1-RECORD.md` — title `# shroudmesh T1` → `# maglia T1`; the commission line's "name: shroudmesh, STUDY §7" annotated with the rename and its ruling; the hand-off checklist item "shroudmesh repo decision" marked resolved by this founding.
  5. `T2-RECORD.md` — title `# shroudmesh T2` → `# maglia T2`.
- **Everything else is byte-identical to the pre-founding records.** All gate evidence and run narratives keep their wording — including every remaining occurrence of "shroudmesh" in the T1/T2 bodies — and historical paths keep the names they actually had when the evidence was produced: the primo seats `~/.local/share/pax/shroudmesh-t1-20261203/`, `~/.local/share/pax/shroudmesh-t2-src/`, `~/.local/share/pax/shroudmesh-t2-20261203/`, and the nix store paths (`…-shroudmesh-t2-configs`). The `t2-seat/` fixture tree is seeded byte-identical, including its internal `shroudmesh-t2-*` identifiers (the flake's package names are part of the store paths the T2 record quotes) — renaming inside the evidence would falsify it.
