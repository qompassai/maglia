# CLAUDE.md — maglia

Read `AGENTS.md` first: it is the primary instruction file for this repo.
Do not assume another instruction file was auto-loaded. If anything here
conflicts with `AGENTS.md`, surface the conflict instead of silently
weakening the repo's rules.

## Claude Code notes

- Skills discovery: `.claude/skills/` is the Claude Code skills slot for
  this repo, where skills are present.
- Project memory, where present, lives under `.agents/memory/`.
- Before proposing design changes, read `STUDY.md` (architecture and
  threat model) and `PLAN.md` (tranches and kill criteria); gate
  evidence lives in `RECORD.md` and the `T*-RECORD.md` files.
- Respect the hard line in `AGENTS.md`: never reimplement Noise,
  WireGuard, or a KEM.
