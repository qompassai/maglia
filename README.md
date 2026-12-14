# maglia

The Qompass AI estate's own multi-node post-quantum VPN — one mesh across the
fleet's remote nodes, self-hosted end to end, with no hosted control plane.

- **Data plane:** kernel WireGuard, adopted as-is.
- **PQ key plane:** Rosenpass, adopted as-is — hybrid Classic McEliece +
  ML-KEM-768 key exchange feeding WireGuard's PSK slot, rotating on a
  ~2-minute lifecycle (measured cadence of record: 130.10 s).
- **Coordination plane:** estate-built, on Tailscale's *model* (a control
  server that distributes keys and policy but never sees traffic), with
  Nebula's countersigned-certificate correction and Headscale's lessons.
  Valkey holds coordination state only — never key material, enforced by a
  never-list. Unbound provides in-tunnel DNS under a fail-closed leak
  discipline.
- **Deployment:** Nix-first (NixOS module for NixOS hosts; a scoped Ansible
  role for the host contract on non-Nix hosts — the IaC question is evaluated
  per layer in STUDY.md §5, not assumed).

Hard line: we never reimplement Noise, WireGuard, or a KEM. The estate's
original work is the coordination plane, the key-rotation orchestration, the
Unbound/Valkey integration, and the Nix deployment.

## Tranche state

| Tranche | State |
|---------|-------|
| T1 — data plane + PQ key plane, two hosts | **Complete** (2026-12-03; all gates PASS) |
| T2 — Unbound in-tunnel DNS + Valkey coordination state | **Gated programme finished** (2026-12-03; final run 43 PASS / 1 FAIL of 44 — the one FAIL is a proven environmental host stall, RC-11, not a design defect; PLAN Gates 1–4 PASS in gated form; Gate 5 not run — it needs a real second host, an evidence class the netns seat cannot supply) |
| T3 — fleet rollout + Bacchetta integration | Next |

## MCP wrapper

The coordination plane's agent surface is an MCP stdio server
(Rust, rmcp, modern protocol era **2026-07-28** only): the
`maglia-mcp` binary, built from the `maglia` crate
(`crates/maglia-mcp`, over the framework-free `maglia-mcp-core`).
It wraps maglia-coord's HTTP API and never holds the CA key.
**6 tools:**

| Tool | Contract |
|---|---|
| `maglia_enrol` | Enrol a device. GATED: executes only against a live, single-use Owner approval artefact naming the exact device identity (host id + the SHA-256 fingerprints of the presented WireGuard and Rosenpass public keys); the artefact is consumed before the one-shot credential is minted, and refusals are written to the wrapper audit log. The device must already be pinned in the git-held policy. |
| `maglia_netmap` | Read the current CA-signed netmap (peer registry, policy commit + policy hash) from the data listener. Read-only; fails `COORD_UNREACHABLE` rather than serving a cached map. |
| `maglia_presence` | Record a peer's presence (endpoint candidates; entries live five minutes). |
| `maglia_schedule` | Record Rosenpass rotation-schedule state for a pair (epochs and counters only — never key material). |
| `maglia_audit_alert` | Append a peer audit alert to the coordination service's audit digest chain (hashed digests, no payloads). |
| `maglia_audit_dump` | Read back the audit digest chain exactly as served. Read-only. |

Install: `cargo install maglia` — the installed binary is named
`maglia-mcp` (deployed at `/opt/maglia/bin/maglia-mcp` beside
`maglia-coord`). Configuration is by environment:
`MAGLIA_ENROL_ADDR`, `MAGLIA_DATA_ADDR`, `MAGLIA_VALKEY_ADDR`,
`MAGLIA_MCP_STATE_DIR` (the state dir holds the approval artefacts
and the wrapper audit log).

## Bacchetta

Bacchetta (the estate's device-provisioning MCP) is maglia's **first customer
and its enrolment front-end** (STUDY.md §2.8): Bacchetta's registry flow mints
the one-shot enrolment credentials, and once a host is on the overlay,
Bacchetta reaches it at its overlay address. The VPN does **not** absorb
Bacchetta: the registry *of devices* stays Bacchetta's, the registry *of
peers* is the coordination plane's, and the two cross-check on a schedule — a
peer with no device, or a device with no peer, is a report, not a silent
state.

## Records

- `STUDY.md` — census, architecture, threat model, IaC evaluation,
  build-vs-adopt and licence audit, name census.
- `PLAN.md` — T1–T3 tranches, gates, and pre-made kill criteria.
- `RECORD.md` — the design-study record, incl. the rename provenance note.
- `T1-RECORD.md`, `T2-RECORD.md` — the tranche gate evidence of record.
- `t2-seat/` — the T2 proof-seat fixture tree (flake, coordination-plane seat
  code, configs), seeded byte-identical to the tree the T2 gates ran against.

## Provenance — the name

This project was renamed **maglia** by Owner ruling on 2026-12-03 (13:54 PT),
in the same motion that founded this repo. Its former name, *shroudmesh*, was
the design study's recommendation; the Owner replaced it under the estate
naming convention — a single lowercase Italian word, as with vongola and
bacchetta ("maglia" = a mesh, a link of a net). The full provenance note,
including the exact list of name-of-record lines changed in the seeded
records, is in `RECORD.md`. Historical evidence (primo seat paths, nix store
paths, run narratives) keeps the name in force when it was produced.

## Licence

Apache-2.0 — see `LICENSE`.
