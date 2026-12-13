# AGENTS.md — maglia

## What this repo is

Maglia is the Qompass AI estate's own multi-node post-quantum VPN — one
mesh across the fleet's remote nodes, self-hosted end to end, with no
hosted control plane.

- Data plane: kernel WireGuard, adopted as-is.
- PQ key plane: Rosenpass, adopted as-is — hybrid Classic McEliece +
  ML-KEM-768 key exchange feeding WireGuard's PSK slot, rotating on a
  ~2-minute lifecycle (measured cadence of record: 130.10 s).
- Coordination plane: estate-built, on Tailscale's model (a control
  server that distributes keys and policy but never sees traffic), with
  Nebula's countersigned-certificate correction and Headscale's lessons.
  Valkey holds coordination state only — never key material, enforced by
  a never-list. Unbound provides in-tunnel DNS under a fail-closed leak
  discipline.
- Deployment: Nix-first (NixOS module for NixOS hosts; a scoped Ansible
  role for the host contract on non-Nix hosts).

Hard line: never reimplement Noise, WireGuard, or a KEM. The estate's
original work is the coordination plane, the key-rotation orchestration,
the Unbound/Valkey integration, and the Nix deployment.

## Layout

- `crates/` — Rust workspace: `maglia-core` (wire types + signing),
  `maglia-agent` (peer-side netmap law), `maglia-coord` (coordination
  service).
- `STUDY.md` — census, architecture, threat model, IaC evaluation,
  build-vs-adopt and licence audit, name census.
- `PLAN.md` — T1–T3 tranches, gates, and pre-made kill criteria.
- `RECORD.md`, `T1-RECORD.md`, `T2-RECORD.md`, `T3-RECORD.md` — design
  and tranche gate evidence of record.
- `t2-seat/` — the T2 proof-seat fixture tree.
- `flake.nix` / `flake.lock`, `justfile`, `server.json`,
  `.well-known/agent-card.json`, `.mcp.json`.

## Tranche state (per README.md)

- T1 — data plane + PQ key plane, two hosts: complete (2026-12-03).
- T2 — Unbound in-tunnel DNS + Valkey coordination state: gated
  programme finished (2026-12-03); see `T2-RECORD.md` for gate detail.
- T3 — fleet rollout + Bacchetta integration: next.

## Build and development

- Rust workspace (`Cargo.toml`, resolver 2, edition 2021); the
  coordination plane is the Rust code in this repo.
- `flake.nix` provides a dev shell (`nix develop`) with cargo, rustc,
  rustfmt, clippy, and valkey among its packages.
- `justfile` is present; check it for the current targets before use.

## Conventions

- Bacchetta is maglia's first customer and enrolment front-end; the VPN
  does not absorb it — the registry of devices stays Bacchetta's, the
  registry of peers is the coordination plane's, and the two cross-check
  on a schedule.
- Valkey holds coordination state only, never key material.
- maglia-coord is a coordination server, not an MCP server (per
  `server.json` / agent card).

## Pointers

- Project memory, where present, lives under `.agents/memory/`.
- Skills, where present, live in the repo's skills slots — see
  `CLAUDE.md` for the Claude Code discovery path.
