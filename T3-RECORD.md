# T3 record — rollout preparation: the empty-netmap hole closed, the Rust coordination scaffold, RC-6/9/11 design notes

Date: 2026-12-03. Programme: maglia (github.com/qompassai/maglia),
design of record STUDY.md, plan of record PLAN.md. This tranche is
T3 *preparation* only, per the commissioning brief: (1) close the
empty-netmap verification hole banked at T2, with a real gate;
(2) scope and scaffold the estate-owned Rust coordination server
(the T2 seat's Python server was always an interim proof); (3) write
the RC-6 / RC-9 / RC-11 lessons into the T3 design. Fleet rollout
itself — enrolling real nodes — is **not** in this tranche; PLAN
T3's gates 1–4 are rollout gates and are **NOT RUN** here, stated
plainly in §8. No real node was enrolled, no Owner act was needed or
taken.

## 1. The empty-netmap hole: reproduced, then closed

**Mechanism (confirmed from source).** The T2 peer agent's `netmap()`
verifies, in order: server signature → `generated_from_commit` ==
git HEAD → `policy_hash` → a per-peer certificate loop. With
`peers: []` every check passes *vacuously* — the loop iterates zero
times — and the empty document overwrites the applied netmap. After
a coordination-store wipe (Valkey `FLUSHALL`, a bad restore, a
compromised store) the *genuine* server, holding no other state,
signs exactly that empty netmap. T2 never exercised the case: its
P10 drill always re-enrolled before any agent fetched, so the
empty-store fetch path was dead code in five gated runs.

**Reproduction (investigate-and-reproduce first).** A reduced seat
session (Valkey + supervisor + coordination only; gate script
`t2-seat/bin/run-t3-emptynetmap.sh`, sha256 `18a5a02f…`) enrolled
three hosts, applied the genuine 3-peer netmap, then flushed the
store and fetched again against the **unpatched** agent. Result:
every gate PASS including the planted control, and
`EMPTYNETMAP_HOLE_REPRODUCED` — the fetch printed
`NETMAP_APPLIED a peers=0 commit=c3841130`
(2026-12-03T14:24:18-08:00, seat `logs/phases3.log`) and
`applied-netmap-a.json` read back with `peers: []`. The hole is
real, against the genuine server's validly signed empty netmap.

**The law.** *A peer agent never applies an empty netmap* —
refusal is total, at genesis and over a live netmap alike
(alert `NETMAP_EMPTY_REFUSED`). The stronger alternative,
refusal-to-shrink, was rejected: revocation (PLAN T3 gate 3) works
precisely by peers applying a netmap *without* the revoked host,
so shrink is legitimate — shrink **to zero** is the only shrink
that never is. A legitimate full-fleet decommission is an Owner act
by hand, never a netmap push. Placement: peer-side, after the
policy-hash check and before the certificate loop (the loop is the
vacuous part). Server-side cannot distinguish genesis from a wipe,
so the peer-side law is load-bearing; the Rust service adds
defence in depth — serving an empty netmap writes a
`netmap_empty_served` audit event, so the event is visible even
when every peer refuses.

**Cure + gate.** `t2-seat/coord/peer-agent.py` patched (sha256
`362df1aa…` → `d14aa47e…`; docstring carries the law). Gated run,
same session shape, `EXPECT=refuse` — **11/11 PASS**:

```
T3_VALKEY_UP  T3_READINESS_GATE  T3_OVERLAY_MESH  T3_ENROLMENT
T3_CONTROL_NONEMPTY_APPLIES        (planted control: the genuine
                                    3-peer netmap applies in-session)
EMPTYNETMAP_REFUSED                (fetch prints AUDIT_ALERT
                                    NETMAP_EMPTY_REFUSED, 14:25:41-08:00)
EMPTYNETMAP_APPLIED_UNCHANGED      (applied file sha256 identical
                                    before/after the refused fetch)
EMPTYNETMAP_ALERT_LOGGED
EMPTYNETMAP_GENESIS_REFUSED        (host b: refused, no applied file
                                    is created)
EMPTYNETMAP_DATAPLANE_SURVIVES     (overlay ping still answers on
                                    the last good netmap)
EMPTYNETMAP_RECOVERY_APPLIES       (re-enrolment with fresh one-shot
                                    credentials → genuine netmap
                                    applies again, peers=3)
```

Evidence: seat `evidence/gate-results-t3-apply.saved` and
`gate-results-t3-refuse.saved` (primo seat tree), `logs/phases3.log`.
The Rust agent (§2) carries the same law as `Refusal::EmptyNetmap`,
tested at genesis and over an applied netmap.

## 2. The Rust coordination obligation: scoped and scaffolded

STUDY §2.3/§6 and PLAN T2's close-out oblige an estate-owned Rust
coordination server; the Python seat server was the interim proof.
This tranche delivers the scaffold: a workspace at the repo root
(`Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `flake.nix`,
`flake.lock`, `crates/…`), Tiger Style Rust (`#![forbid(unsafe_code)]`
in every crate, typed errors, bounded constants, no `unwrap` on
external data):

| Crate | Contents |
|---|---|
| `maglia-core` | Wire types (Certificate, SignedCertificate, PeerEntry, Netmap, SignedNetmap) mirroring the seat JSON exactly; canonical form; Ed25519 sign/verify; SHA-256 hex. |
| `maglia-agent` | Peer-side verification + apply law (`verify_and_apply`, seat check order + the empty-netmap law), `AppliedStore` trait, atomic file store (temp + rename). |
| `maglia-coord` | `CoordService` (enrol / netmap / presence / schedule / audit-alert / audit chain), `StateStore` trait, `InMemoryStore` (tests + TTL lint), minimal bounded Valkey RESP client, closed request schemas; `main.rs` = thin std-only HTTP shell with the seat's listener separation (enrol verbs only on the enrol listener; `WRONG_LISTENER` 404s). |

Design decisions of record:

- **Canonical-form parity.** Rust `canonical_bytes` must byte-match
  the seat's Python `canon()` or cross-implementation verification
  breaks. `serde_json::Value`'s map is key-sorted (the workspace
  leaves `preserve_order` off); a unit test pins the exact expected
  byte string for a sample certificate. **PASS.**
- **RC-3 carried into the API.** Ed25519 signs an owned, sized
  `&[u8]` (dalek one-shot) — there is no stream-shaped signing path
  to repeat the seat's pipe bug with.
- **TTL by construction.** `StateStore::set(key, value, ttl_s)` has
  no TTL-less form; PLAN T2's "no key spec without a TTL" lint is
  structural in Rust. The census-lint's role survives as
  `InMemoryStore::ttl_lint` over the §2.7 class bounds, with a
  planted over-TTL key as its control (trips, exactly 1 violation).
- **Never-list, mechanically.** Request schemas use
  `#[serde(deny_unknown_fields)]`: an extra field — including a
  smuggled `wg_priv` — is a schema refusal before any field is read;
  a private key placed in `wg_pub` fails the policy pin (it cannot
  equal the pinned public key). Both are unit tests. Enrolment keeps
  the seat's order: credential (stored only as its SHA-256) → policy
  host → pinned-key equality → tag vocabulary → issue → consume
  credential.
- **Scaffold posture, named.** `main.rs` serves connections
  sequentially on one thread (the seat used a threading server) and
  the Valkey client is one synchronous stream. Concurrency is a
  follow-on tranche item; the service logic is store-generic and
  does not change when the shell does. `maglia-agent` is the
  verification library; the agent *binary* (fetch loop, `wg`
  application) is rollout-tranche work, as is the Rust supervisor
  (§3 requirements are written for it).

**Build evidence.** Dependencies resolved from primo's registry
cache, offline; `Cargo.lock` carries 44 packages. Two toolchains:
primo system cargo/rustc 1.100.1 — `cargo test --workspace` **12/12
PASS, 0 failed** (core 2, agent 4, coord 6), `RUSTFLAGS="-D warnings"`
clean, clippy 0 warnings; and the flake devshell (nixpkgs pin
`b6018f87…`, the seat flake's pin — `flake.lock` locks exactly that
rev; shell provides cargo 1.91.0 / rustc 1.91.1) — **12/12 PASS**.
`cargo fmt` applied. Per the Nix flakes doctrine the devshell is
the environment of record; the system-cargo run is the second
witness, not a deviation.

## 3. RC-6 — supervisor design requirements (for the Rust supervisor)

T2's supervisor declared pairs UP from Rosenpass feed freshness
alone; during the P8 kill-9 drill the restore's `wg setconf`
re-application zeroed the live PSKs and the "restored" link carried
a dead key. Requirements, binding on the Rust supervisor/agent:

1. Pair-UP is keyed on **data-plane key presence** — a non-`(none)`
   PSK verified at *both* ends — never on feed freshness alone.
2. Any `wg setconf` re-application must **preserve live PSKs**:
   capture before, re-apply after, verify presence before the pair
   may be called UP.
3. Link restores prefer a **routes-only restore path** that never
   touches key material.
4. The **RESTORING** transition is a named state with exit criteria
   (key presence verified), not a log line. It stands
   **HELD-UNTESTED**: unexercised across all five T2 runs and this
   tranche; the first rollout seat run must exercise it with a
   planted control before it may be called verified.

## 4. RC-9 — leaf DNS cache during a tunnel outage (recommendation)

T2 evidence: run 4's kill-window gate FAILed on a cache answer with
zero egress (the capture gates PASSed — cache service leaks
nothing); run 5's gated PASS was achieved by a 2 s wildcard TTL —
by TTL accident, not by policy. PLAN gate 1(b)'s letter is "queries
fail rather than leak".

**Recommendation (lane's, for Owner ratification at rollout): flush
the leaf cache on tunnel-down.** Fail-closed, consistent with the
gate's letter and with the never-list's spirit (state that outlives
its authorisation is the enemy in this design). The cost is named
honestly: a tunnel outage becomes a total DNS outage, including
for names the cache could have served. Mitigation: supervisor
alerting (§3) makes the outage pageable within one rotation
interval. The alternative — serve-stale with a hard staleness bound
— is a policy change to gate 1(b), not an implementation detail,
and is not adopted here.

## 5. RC-11 — seat-design note (stall tolerance)

T2 run 5's RC-11 FAIL stands as gated (a ~62 s host-level stall;
mechanically proven environmental; **not laundered by this
tranche**). Design rule for T3 seats: a seat that produces
timing-sensitive loop evidence must either **CPU-shield** the seat
(cpuset isolation from host load) or **timestamp-and-tolerate**
explicitly — a monotonic heartbeat witness runs alongside the
loop; iterations overlapping a detected stall are classified
environmental *with the stall evidence attached*, never silently
PASS and never unexplained FAIL.

Two teardown corollaries, both re-proven in this tranche:
(i) an in-holder kill pass whose pattern strings appear in the
driving command's own command line kills the driving shell (T2
run 5; again here — the reproduction run's teardown severed its
own SSH session); kill by exact PID or seat-path pattern **from
the host side**, with patterns assembled so the checker cannot
match itself. (ii) Daemonised processes (Valkey) carry no seat
path in argv and survive path sweeps; a teardown is verified only
by a **name sweep as well as a path sweep** (this tranche's first
sweep left Valkey, the supervisor, both coord servers, and two
tcpdumps alive; all killed by exact PID and re-verified zero).

## 6. Rollout preparation beyond the tranche items (design only)

Per PLAN T3, staged here as design, none of it executed:

- **Bring-up matrix.** Coordination host first (primo), then the
  owner's Linux hosts one class at a time (each class = one seat
  proof before the next), then Android phones — phone pairs are
  classical-only (no Rosenpass userspace on the handset; PLAN T3,
  STUDY §2.6) and are enrolled as such in policy, never silently.
  A friend's device is enrolled only if and when the Owner invites
  them; enrolling another person is an Owner act.
- **Bacchetta cross-check (STUDY §2.8).** Maglia's peer registry
  and Bacchetta's device registry stay separate systems of record;
  at enrolment of a Bacchetta-managed device, the two are
  cross-checked and a disagreement refuses enrolment and alerts.
  The check is designed here; it runs at rollout, not before.
- **Fleet report shape.** A periodic signed roll-up per node:
  host id + class, WireGuard state, per-pair Rosenpass state and
  last rotation, certificate expiry, presence freshness, policy
  commit in force, audit-chain head digest. The report — not raw
  store reads — is how the fleet is inspected.

## 7. Bloch + skill-trust

Bloch: this work is coordination-plane mechanism and registry
design; nothing NSFW crosses anywhere (the repo is public,
qompassai). Skills materially used: `local-tiger-style-rust`,
`local-tiger-style-nix` — outcomes recorded via skill-trust as
self-reported at lane close. No other estate skill fits this
programme (T2 records state the same).

## 8. Verifier classification

| Gate / claim | Class | Evidence |
|---|---|---|
| Empty-netmap hole exists (unpatched agent) | **TRIPPED** | `EMPTYNETMAP_HOLE_REPRODUCED`; `NETMAP_APPLIED a peers=0`; applied file `peers: []` |
| Planted control: genuine netmap applies (both runs) | **TRIPPED** | `T3_CONTROL_NONEMPTY_APPLIES` PASS ×2 |
| Cure refuses empty netmap; applied state unchanged; genesis refused; data plane survives; recovery applies | **PASS** | 11/11 gated run, §1 |
| Rust workspace tests (incl. canonical parity, never-list smuggle, TTL-lint planted control, Rust empty-netmap law) | **PASS** | 12/12, two toolchains, §2 |
| Flake devshell realises; lock rev == seat pin | **PASS** | cargo 1.91.0 in shell; `flake.lock` rev `b6018f87…` |
| RC-6 RESTORING transition | **HELD-UNTESTED** | Unexercised at T2 (5 runs) and here; §3 requirement 4 |
| PLAN T3 gates 1–4 (rollout gates) | **NOT RUN** | Out of tranche scope; no real node enrolled |
| T2 gate 5 (relay blindness) | **NOT RUN** | Unchanged: needs a real second host on a public address |
| RC-9 flush-on-tunnel-down | **NOT RUN** (recommendation) | Awaits Owner ratification at rollout; §4 |

## 9. Kill criteria re-check (PLAN §4)

None fired. The hole this tranche closed was a verification gap,
not a design falsification: the countersigned-certificate model
held — the failure was a vacuous check, cured peer-side without
changing the model. RC-11's T2 FAIL stands as gated. The Rust
obligation is scaffolded, not discharged: the service is not yet
the running coordination plane (the seat's Python server remains
the only *run* implementation until the rollout tranche swaps it,
behind the seat gates re-run against the Rust service).
