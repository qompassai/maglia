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
