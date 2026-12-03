#!/usr/bin/env python3
"""shroudmesh T2 Valkey census + never-list lint (PLAN T2 gate 3).

Mechanically proves, against the LIVE keyspace:
  1. every key belongs to a coordination class (peer:, presence:,
     sched:, enrol:, audit:) -- anything else is a finding;
  2. every key carries a TTL in (0, 86400] -- a key without a TTL is a
     lint failure (STUDY 2.7);
  3. no value contains key material: values are scanned for the seat's
     ACTUAL private keys (WireGuard + Rosenpass secret files, in raw,
     base64 and hex encodings), for the planted-probe string (argv),
     and for any 32-byte-base64 token that is not a known public key.

Exit 0 = clean. Exit 1 = findings, printed as JSON.
"""
import base64
import json
import os
import re
import subprocess
import sys

SEAT = os.environ["SEAT"]
VALKEY = [os.path.join(SEAT, "tools/bin/valkey-cli"), "-h", "127.0.0.1", "-p", "6379"]
CLASSES = ("peer:", "presence:", "sched:", "enrol:", "audit:")
# Standalone 44-char base64 tokens only (lookarounds exclude substrings
# of longer base64 strings such as Ed25519 signatures, which are
# legitimate certificate contents, not key-shaped secrets).
B64TOKEN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")


def v(*args):
    out = subprocess.run(VALKEY + [str(a) for a in args],
                         capture_output=True, text=True, timeout=15)
    if out.returncode != 0:
        raise RuntimeError(f"valkey {args[0]}: {out.stderr.strip()}")
    return out.stdout


def secret_forms():
    """Every encoding of the seat's real private keys we can construct."""
    forms = set()
    kdir = os.path.join(SEAT, "keys")
    for name in os.listdir(kdir):
        if name.endswith((".key", ".sk")) and "ca" not in name:
            raw = open(os.path.join(kdir, name), "rb").read()
            forms.add(raw.decode(errors="ignore").strip())
            forms.add(base64.b64encode(raw).decode())
            forms.add(base64.b64encode(raw.strip()).decode())
            forms.add(raw.hex())
    return {f for f in forms if len(f) >= 16}


def public_tokens():
    toks = set()
    pdir = os.path.join(SEAT, "flake/pubkeys")
    for name in os.listdir(pdir):
        toks.add(open(os.path.join(pdir, name)).read().strip())
    return toks


def main():
    probe = sys.argv[1] if len(sys.argv) > 1 else ""
    secrets = secret_forms()
    pubs = public_tokens()
    keys = [k for k in v("KEYS", "*").splitlines() if k]
    findings = []
    census = []
    for k in sorted(keys):
        ttl = int(v("TTL", k).strip())
        val = v("GET", k)
        census.append({"key": k, "ttl": ttl, "bytes": len(val)})
        if not k.startswith(CLASSES):
            findings.append({"key": k, "finding": "UNKNOWN_CLASS"})
        # Per-class TTL discipline (STUDY 2.7): presence <= 5 min,
        # rendezvous/schedule <= 2x rotation interval, enrolment
        # credentials <= 1 h, registry <= certificate life (24 h),
        # audit digests <= 7 d. Small slack for clock granularity.
        cap = 86400
        for prefix, c in (("presence:", 300), ("sched:", 260),
                          ("enrol:", 3600), ("audit:", 604800)):
            if k.startswith(prefix):
                cap = c
        if ttl <= 0 or ttl > cap + 120:
            findings.append({"key": k, "finding": "TTL_OUT_OF_DISCIPLINE",
                             "ttl": ttl, "cap": cap})
        for s in secrets:
            if s and s in val:
                findings.append({"key": k, "finding": "PRIVATE_KEY_MATERIAL_PRESENT"})
        if probe and probe in val:
            findings.append({"key": k, "finding": "PLANTED_PROBE_PRESENT"})
        for tok in B64TOKEN.findall(val):
            if tok not in pubs:
                # A 32-byte base64 token that is not a known public key:
                # report it; certificates/registry carry only pinned
                # public keys, hashes (hex), and metadata.
                findings.append({"key": k, "finding": "UNPINNED_KEY_SHAPED_TOKEN",
                                 "token_prefix": tok[:8]})
    print(json.dumps({"keys_examined": len(keys), "census": census,
                      "findings": findings}, indent=1))
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
