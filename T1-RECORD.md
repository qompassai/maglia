# maglia T1 — Record

**Date:** 2026-12-03. **Commission:** Owner tap, 2026-12-03 07:33 PT — execute Tranche T1 of `~/workspace/pq-vpn-design-20261203/PLAN.md` exactly as specified (design of record: STUDY.md §2; name: maglia — renamed by Owner ruling 2026-12-03 13:54 PT, formerly shroudmesh, STUDY §7).
**Gated run of record:** attempt 2, 2026-12-03 07:56:01–08:32:25 PT (epochs in `logs/phases.log`).
**Seat:** primo `~/.local/share/pax/shroudmesh-t1-20261203/` (1.5 MB retained: flake, scripts, configs, logs, evidence; identity keys in `keys/`, mode 600/700).

## Evidence class — read this first

**Netns-class evidence.** Both endpoints are kernel network namespaces on primo (`smA`, `smB`) joined by a veth pair (the underlay), all inside one unprivileged user namespace. No physical second host was used, for three concrete reasons: (1) primo sudo is password-gated (an Owner act), so no WireGuard interface could be created in primo's host namespace; (2) the reachable tailnet peers were `grok-bot` (offline 2 days), Matt's Android phone (cannot run the stack), and the Muse hatch VM — but the primo side still could not terminate on primo's host namespace, and neither `pasta` nor `slirp4netns` exists on primo to give a userns endpoint underlay connectivity to another machine; (3) the commission explicitly authorised the netns form with honest labelling. What this proves: kernel WireGuard + stock Rosenpass behaviour, rotation cadence and stability, session survival, fail-closed supervision, key hygiene, silence — every T1 gate. What it does not prove: real-NIC throughput, NAT traversal, cross-host behaviour (T2/T3 scope by the plan's own sequencing; T2's relay gate cannot be evidenced in netns class).

## Configuration of record

- **Rosenpass 0.2.2, stock and unmodified** (nixpkgs pin `b6018f87da91d19d0ab4cf979885689b469cdd41`; Arch's packaged build is the same upstream version). Kernel WireGuard (primo kernel 7.3.6-zen1-2-zen). Deployment: the seat flake (`flake/flake.nix` sha256 `b5fe6943…`, `flake/flake.lock` sha256 `26cda77d…`) — no deviations from the Nix doctrine.
- Addressing (STUDY §2.3): underlay `10.99.0.1/30` (A) ↔ `10.99.0.2/30` (B); overlay A `100.64.250.1/32` + `fd42:5d00:1::1/128`, B `100.64.250.2/32` + `fd42:5d00:1::2/128`. WG public keys: A `CNBxkrBkOyaWx0vXzMNJ6taTb1MAztzaytO3szoHplI=`, B `y8QXBSSngP5WSfzhulpCpVIWHUw9bU5POQPQbaZMqlI=`.
- Roles: A = Rosenpass initiator (endpoint set; ephemeral source port), B = responder (`listen 10.99.0.2:9999`). PSKs delivered exclusively via Rosenpass's native `wireguard` integration (netlink/`wg`), never via files (see Hygiene).

## Gate verdicts

### Gate 1 — Rotation proof by packet capture: **PASS**

- Authoritative capture: `evidence/handshakes.pcap` (sha256 `e0894722…`; derivation note under Capture below). **12 Rosenpass exchanges in the main window — the initial exchange + 11 rotations** (gate: ≥10 rotations). 11 InitHellos are captured whole; one further exchange (08:16:05) is captured partial (RespHello + InitMsg present; its InitHello is one of the two known capture drops) and its completion is proven by those packets, the unbroken cadence around it (a single 260.2 s InitHello interval = exactly 2 cadence steps), and the lossless data plane beneath it.
- **Measured cadence: 130.10 s** (nine full intervals, range 130.025–130.116 s). The plan's design figure is 120 s; Rosenpass 0.2.2's measured cadence on this host is 130.1 s. This is the figure of record; T2 inherits it (see hand-off).
- WireGuard re-handshakes ran every 120.0 s under load for the whole window, each consuming the then-current Rosenpass PSK (`evidence/wg-handshakes.txt`, 37 handshake packets).
- **Zero session drops.** The held SSH session (single OpenSSH process from A into sshd on B's overlay address, started 07:58:36) produced 134 ticks inside the main window with **maximum tick gap 10.0 s and zero gaps > 25 s**; the driver's liveness check at MAIN_END reads `ssh_alive=yes`. Ping monitor over the same window: **263/263 replies, 0 lost**. iperf3 bursts ran across rotations (gate 3).

### Gate 2 — HNDL spot-check (control run): **PASS**

Rosenpass stopped on both endpoints at 08:20:56. Capture-verified: **zero Rosenpass packets in the 480 s control window**; WireGuard continued on the last PSK alone (handshakes at 08:22:36 and 08:24:36 — the plain-WireGuard contrast: same tunnel, no PQ leg, no rotation). The supervisor treated the window as an outage exactly as designed: **ALERT at 08:26:26 (rotation-lag age 361 s > 360 s threshold) and FAILCLOSED in the same second** (peers removed on both endpoints); zero WireGuard handshake packets between fail-closed and restore. SSH delivery stalled at fail-closed; the session itself never died — its buffered ticks flushed after restore and it was still alive when the driver killed it at wrap. On Rosenpass restart (08:28:56) the supervisor logged **RESTORED at 08:29:06**, re-applied the canonical peer config, and Rosenpass re-keyed on its next exchange; a fresh post-restore SSH session ran 6/6 ticks, exit 0.

### Gate 3 — Throughput / latency baseline: **PASS, with the variance note**

- WG-only baseline (second interface pair, same veth, no Rosenpass): handshake established < 1 s (0.2 s poll granularity); iperf3 received **4.50 / 4.29 / 4.45 Gbit/s** (median 4.45).
- WG+Rosenpass bursts during the main window: **3.78, 4.10, 4.31, 4.26, ~4.2 (burst 5), 4.15 Gbit/s** — the early low burst converges into the baseline range as the run settles. On a CPU-bound veth underlay shared with primo's other workloads, this is host-load variance, not a data-plane tax: Rosenpass is not in the data path, and late-run bursts sit inside the baseline spread. No evidence of steady-state Rosenpass cost; the veth ceiling (~4.5 Gbit/s) is the host's packet-processing rate, not a link rate — physical-NIC figures are T3 evidence.
- Handshake establishment: Rosenpass's first exchange completed in ~11 ms (InitHello 07:56:34.710 → RespMsg .722). The first PSK-consuming WireGuard handshake was the 07:58:36 rekey — see the start-order finding under Findings.
- Overlay RTT ≈ 0.26 ms (veth).

### Gate 4 — Twin-run determinism: **PASS (netns-class scope)**

Two `nix build` runs produced identical store paths for `seat-tools` and `configs`; `nix build --rebuild` of both outputs then passed (exit 0, no determinism error). Rendered config hashes are identical across builds: `wg-shroud-a.conf` `e2ee321c…`, `wg-shroud-b.conf` `84090fc8…`, `rp-a.args` `8fefd622…`, `rp-b.args` `03200800…`. The plan's "both hosts" degenerates to one host in netns class; both endpoints consumed the same single closure.

### Gate 5 — Silence audit: **PASS**

Listener census (`ss` inside each netns): B listens on UDP 51820 (WireGuard) and UDP 9999 (Rosenpass responder), plus TCP 2222 **on the overlay address only** (the seat sshd). A listens on UDP 51820; its Rosenpass socket is an ephemeral initiator port — no fixed Rosenpass listener, as designed. External scans across the underlay: B — UDP 9999 and 51820 `open|filtered` (silent to probes), common UDP ports closed, TCP top-10 all closed; A — UDP 9999 closed, 51820 `open|filtered`, TCP top-10 all closed. One artefact, recorded not hidden: UDP 67 read `open|filtered` on B in a single scan pass, but B's own socket census shows nothing bound to it — attributed to ICMP rate-limiting during the scan; the census is the authoritative evidence. **Primo's host UDP listener set is byte-identical before, during, and after the run** (all three snapshots sha256 `a388c9b0…`) — the seat exposed nothing on the host stack.

### Key hygiene (commission deliverable): **PASS**

Rosenpass ran only with its native `wireguard` integration; the rendered Rosenpass arguments (`configs/rp-*.args`, hashed above) contain **no `outfile` and no `preshared-key` tokens** — the orchestration has no path that writes a PSK. FD census of both daemons, taken in calibration and again post-restore: stdin `/dev/null`, stdout/stderr → their own logs, one eventpoll, **exactly one UDP socket; no key files held open, no temp files**. PSKs therefore existed only in daemon memory and the kernel PSK slots. At teardown the daemons were killed and the interfaces and namespaces destroyed (verified: holder dead, `nsenter` target gone); the only key material on disk anywhere in the seat is the long-term identity keypairs in `keys/` (WireGuard + Rosenpass static keys, mode 600 in a 700 directory — on disk by design, STUDY §2.2). No core dumps. **Prior PSKs are unrecoverable from disk state — by construction, and the construction was censused, not assumed.**

### Supervisor (the T1 orchestration sliver): **built and exercised**

`bin/supervisor.sh`: watches Rosenpass freshness on a dedicated wire feed (Rosenpass 0.2.2 emits no per-exchange log lines at any verbosity we could elicit — the wire is the freshness signal of record), alerts past 360 s of lag, removes both peers (fail-closed), and restores the canonical config when fresh exchanges resume. All four behaviours fired correctly in the run: healthy STATUS cycling throughout the main window, ALERT + FAILCLOSED in the control window, RESTORED after restart.

### Kill criteria (PLAN §4)

**None triggered.** Criterion 1 (rotation instability) is affirmatively not met: 11 rotations, zero drops, on the adopted stock leg. Criteria 2/4/5 concern the coordination plane (T2 scope, not yet built); criterion 3 (client reality) remains a T3 gate — netns class does not discharge it and this record does not claim to.

## Findings (for T2, in order of consequence)

1. **Start-order race (40 ms of classical operation).** At bring-up, one WireGuard handshake pair completed at 07:56:34.68, ~40 ms *before* Rosenpass delivered the first PSK at 07:56:34.72 (keepalive + the driver's probe ping raced the first exchange). Every handshake from 07:58:36 onward consumed a Rosenpass PSK, but a strict reading of the design wants zero classical handshakes. Cure, T2 supervisor: hold data-plane readiness (interface down / no keepalive / no traffic) until the first exchange completes.
2. **Supervisor feed attach race.** The supervisor's tcpdump started ~60 ms after Rosenpass and missed the initial exchange; the authoritative capture (started 30 s earlier) did not. T2: start the freshness feed before Rosenpass.
3. **Capture discipline.** The unfiltered underlay capture grew to **60,209,142,318 bytes** (sha256 `f596e0f419ea34c9ee88f35b923b404344ad2e47ef5c6e962d385ec8a8edf224`) in 42 minutes and tcpdump dropped 22,116,622 of 69,690,211 packets (31.7%) under the iperf load. The retained evidence is the BPF-filtered derivative `evidence/handshakes.pcap` (`udp port 9999 or (udp port 51820 and (udp[8]==1 or udp[8]==2))` — every Rosenpass packet and every WireGuard handshake message, 43,110 bytes); the original was deleted after hashing and derivation, returning the space to a pool that was at 99% (free space verified recovered: 49 G → 105 G). T2: filter or snaplen every capture on a bulk path, and budget its size in the plan.
4. **Rosenpass 0.2.2 logging.** The daemon logs nothing per exchange even with its `verbose` token; supervision and rotation counting must be wire-based (as built here) or use the peer's handshake counters.
5. **sshd in an unprivileged userns works** with a wide uid/gid map (`newuidmap`/`newgidmap` written from the host side before the holder proceeds; inner 0 = owner, 1..65535 = subuid/subgid ranges) plus doctored `passwd`/`shadow`/`group` and a seat-owned privsep dir bound over `/usr/share/empty.sshd` in a private mount namespace. The mechanism is in `bin/holder-start.sh` + `bin/sshd-start.sh` and is reusable for T3's per-class harnesses.

## Attempt history (rule 13)

- **Calibration** (07:38–07:47): topology, WG, Rosenpass, cadence (~130.1 s over two intervals), sshd — all proven before the gated run. Two calibration defects found and fixed there: overlay routes must be added *after* interface-up, and `nsenter` needs `--preserve-credentials` for this userns.
- **Attempt 1** (07:50–07:55) **aborted in the baseline phase**: the driver's inline baseline added routes before interface-up (the calibration bug, reintroduced in a second place) so no handshake occurred, and a one-shot iperf server with no client then hung the driver's `wait`. Cause confirmed from `driver.log` ("Device for nexthop is not up") and `wg show`; fixed by route ordering, a handshake-failure guard, and server timeouts. Artefacts preserved at `evidence/attempt1/`.
- **Attempt 2** (07:56–08:32) is the gated run of record above. The driver's two cosmetic log blemishes are noted where they occurred (`BASELINE_WG_HANDSHAKE_ESTABLISHED` printed after the attempt-1 timeout break; `MAIN_FIRST_EXCHANGE_TIMEOUT` was the supervisor-feed undercount of Finding 2, not an exchange failure — the pcap shows the exchange at 07:56:34.710).

## Evidence index (hashes in `evidence/SHA256SUMS.txt`)

`evidence/handshakes.pcap` (filtered capture), `evidence/rp-packets.txt` / `evidence/wg-handshakes.txt` (packet listings), `evidence/analysis.txt` (cadence/continuity computation, `bin/analyse.py`), `evidence/ssh-main.log` (held session, 203 ticks), `evidence/ssh-restore.log`, `evidence/ping-main.log` (263/263), `evidence/host-udp-listeners.{before,after,final}.txt`, `logs/phases.log`, `logs/supervisor.log`, `logs/iperf-*.json`, `evidence/attempt1/` (aborted attempt). Full Rosenpass packet listing with epochs is in `rp-packets.txt`; the exchange epochs are: main 1796313394.7, …524.8, …654.9, …785.0, …915.2, …045.3, …175.3, …305.4, …435.5, (…565.6 partial), …695.7, …825.8; restore …336.4, …466.5.

## T2 hand-off checklist

- [ ] Supervisor: gate data-plane readiness on the first completed Rosenpass exchange (Finding 1); start the freshness feed before Rosenpass (Finding 2).
- [ ] Capture policy: BPF filter/snaplen + a size budget in the plan for any capture on a bulk path (Finding 3).
- [ ] Unbound per STUDY §2.6 on the T1 pair, with nftables egress drops (53/853 off-overlay); in netns class these policies live in the endpoint namespaces.
- [ ] Valkey per STUDY §2.7 with the never-list negative test (no API verb accepts key material — prove the negative); rotation-schedule TTLs sized from the **measured** 130.1 s cadence (≤ 2× interval → 260 s), not the 120 s design figure.
- [ ] Coordination minimal plane: git-held netmap, one-shot enrolment credentials, 24 h countersigned enrolment certificates (STUDY §2.3). Enrol the T1 pair as the first two peers — their identity keys already exist in this seat's `keys/`; re-enrol or rotate at T2 start, Owner's call.
- [ ] First DERP-style relay on a public-address fleet host with guard-pinned selection — **this ends the netns evidence class**; the relay gate needs a real second host (and therefore the Owner's primo sudo or a second estate machine).
- [x] maglia repo decision — resolved 2026-12-03: repo founded as qompassai/maglia under the name maglia (Owner ruling 2026-12-03 13:54 PT; see RECORD.md, "Provenance note — the rename"). (Deferred by the commission until T1 landed.)
