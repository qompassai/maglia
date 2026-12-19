# maglia-coord standing deployment — runbook

The standing deployment of the maglia coordination plane on primo
(Owner decision walk, 2026-12-14). maglia-coord is an HTTP service,
not an MCP server; agents reach it only through the `maglia-mcp`
wrapper, which never holds the CA key.

## Topology

| Piece | Unit / process | Bind | State |
|---|---|---|---|
| State store | `maglia-valkey.service` | `127.0.0.1:6399` | `~/.local/share/maglia-valkey/` (appendonly) |
| Enrol listener | `maglia-coord-enrol.service` | `127.0.0.1:7741` | policy + CA from `~/.local/share/maglia/` |
| Data listener | `maglia-coord-data.service` | `100.107.128.71:7742` (primo's Tailscale address — the address the sites reach primo by) | same |
| MCP wrapper | `maglia-mcp` (stdio, agent-spawned) | — | `~/.local/share/maglia-mcp/` (approvals, used approvals, audit log) |

- The Valkey instance is dedicated to maglia-coord. It is **not**
  the sccache Redis on 6379; never point the coordinator at 6379.
- The deployed policy copy is `~/.local/share/maglia/policy.json`
  (mode 0400), byte-identical to `policy/policy.json` in this repo
  at the pinned commit. `~/.local/share/maglia/policy.pin` records
  `commit` + `sha256`; both coord units run a pin check
  (`check-policy-pin.sh`) as `ExecStartPre` and refuse to start on
  a mismatch.
- The CA key is `~/.local/share/maglia/ca-key.pem` (mode 0400,
  Ed25519 PKCS#8, generated on primo at deployment). It is never in
  this repo and never read by the wrapper.

## Health

```sh
systemctl --user status maglia-valkey maglia-coord-enrol maglia-coord-data
curl -s http://100.107.128.71:7742/netmap | head -c 200   # signed netmap JSON
curl -s http://100.107.128.71:7742/audit | head -c 200    # audit digest chain
systemctl --user restart maglia-coord-enrol maglia-coord-data
```

## CA backup (Owner act)

The live key's backup lives in `pass` as a multiline entry — the
key material itself, nothing else:

1. The deployment staged a plain copy at
   `~/.local/share/maglia/ca-backup-staging/ca-key.pem` (0400).
2. Insert it: `pass insert -m maglia/coord-ca-key < ~/.local/share/maglia/ca-backup-staging/ca-key.pem`
3. Verify the read-back before trusting it:
   `pass show maglia/coord-ca-key | sha256sum` must equal
   `sha256sum ~/.local/share/maglia/ca-key.pem`.
4. Only after the hashes match, shred the staging copy:
   `shred -u ~/.local/share/maglia/ca-backup-staging/ca-key.pem`.

If the live key is ever lost, restore it from the pass entry to
`~/.local/share/maglia/ca-key.pem` (0400) and restart both coord
units. A restored key keeps every issued certificate verifiable;
a *new* key would orphan them.

## Policy change

Policy is code. To change membership:

1. Edit `policy/policy.json` on a `pax/*` branch in this repo
   (host keys come from the device itself; never invent them).
2. Commit, push, merge to main (Owner authorization per change).
3. Redeploy: copy the merged file to
   `~/.local/share/maglia/policy.json` (0400), rewrite
   `policy.pin` with the new main commit SHA and the file's
   sha256, restart both coord units.
4. Verify: the units start (pin check passes) and `/netmap`
   carries the new `generated_from_commit` and `policy_hash`.

## Enrolment window (named, reversible)

The enrol listener binds loopback only. When a device at a remote
site must enrol and cannot use an SSH tunnel to primo, open a
window:

- **Open:** `systemd-run --user --unit=maglia-coord-enrol-window /opt/maglia/bin/maglia-coord enrol --policy /home/phaedrus/.local/share/maglia/policy.json --policy-commit "$(grep '^commit ' ~/.local/share/maglia/policy.pin | cut -d' ' -f2)" --ca-key /home/phaedrus/.local/share/maglia/ca-key.pem --valkey 127.0.0.1:6399 --listen 100.107.128.71:7741`
  (a second, transient enrol listener on primo's Tailscale
  address; the standing loopback unit is untouched).
- **Close:** `systemctl --user stop maglia-coord-enrol-window.service`
  — the unit is transient; stopping removes it. The window is
  closed as soon as the ceremony ends, never left open.

Preferred alternative when the device can SSH to primo: no window
at all — the device tunnels (`ssh -L 7741:127.0.0.1:7741 primo`)
and enrols over the loopback listener.

## Enrolment ceremony (through the wrapper)

1. The device generates its WireGuard + Rosenpass keys on itself;
   only the public values travel.
2. The device's pinned values enter policy (policy change, above)
   — enrolment refuses a host that is not in policy.
3. The Owner places an approval artefact in
   `~/.local/share/maglia-mcp/approvals/` naming the device name,
   the SHA-256 fingerprint of its raw WireGuard public key, the
   SHA-256 of its Rosenpass public key, and the one-shot
   credential. One artefact approves exactly one device identity.
4. An agent calls `maglia_enrol` through the wrapper. The wrapper
   matches the request against the artefact, consumes it
   (single-use), mints the credential, and calls `/enrol`.
   Refusals are written to
   `~/.local/share/maglia-mcp/audit.jsonl`.
5. The coordinator issues a 24 h certificate; the peer appears in
   `/netmap`.

## Certificate renewal (automated)

Renewal of an already-enrolled device is an automated service
act (Owner ruling 2026-12-14); only NEW devices go through the
ceremony above. The renewal policy is policy-as-code: the
`renewal` object in `policy/policy.json` (`cert_ttl_s`,
`renew_before_fraction`, `expired_cert_renewal`), deployed and
pin-verified like every other policy change.

How it works:

- Each node runs `maglia-renew` under a systemd timer (primo:
  user timer; hatch: system timer), ticking every 15 minutes.
  The client reads its cert and does nothing until the cert's
  remaining life is at or below the policy's renew-before
  window (fraction 0.5 = half-life).
- The client asks the enrol listener for a challenge
  (`POST /renew-challenge`): the coord mints an ephemeral
  X25519 keypair, keeps the secret in process memory only
  (never in Valkey — the never-list), and returns the public
  half with a 5-minute life.
- The client proves possession of its WireGuard private key:
  `proof = sha256(X25519(wg_priv, ephemeral_pub) ‖ challenge_id
  ‖ host_id)`, and presents its current cert with the proof
  (`POST /renew`). The challenge dies on any attempt.
- The coord verifies the cert's CA signature and its binding
  against policy (identity, addresses, key hashes — renewal
  cannot change any of them), checks the cert is unexpired
  and the host enrolled, verifies the proof against the
  policy-pinned public key, then issues a fresh cert with the
  policy TTL and audit-chains a `renew` entry. Refusals are
  audit-chained as `renew_refused` with the wire name.
- The client verifies the fresh cert against `ca-pub.pem` and
  its own identity before replacing its cert file (atomic,
  0600).

Failure modes, by design:

- **Expired cert: refused** (`CERT_EXPIRED`). The fallback is
  the enrolment ceremony above — a fresh Owner-approved
  enrolment. If a node's renewal timer has been down for more
  than half a cert life, check it before the cert lapses:
  `maglia-renew --config <node config>` prints the remaining
  life even when it does nothing.
- **Coord restart** drops outstanding challenges; the client
  retries on its next tick. Nothing else is lost: certs and
  peer records live in Valkey (appendonly).
- **Removed from policy** = renewal refused
  (`HOST_NOT_IN_POLICY`). The peer record still ages out on
  its own TTL; removal from the netmap is complete when the
  record lapses.
- Primo renews its own cert through the same path (loopback,
  no special case). Hatch reaches the enrol listener through
  a per-run SSH tunnel opened by its timer service — never a
  standing enrol window.
