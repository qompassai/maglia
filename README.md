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
