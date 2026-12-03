#!/usr/bin/env python3
"""shroudmesh T2 coordination server (seat proof of STUDY 2.3/2.7).

Two listeners:
  enrol  -- underlay address, bootstrap only; every request needs a
            one-shot credential (stored hashed, <=1h TTL, deleted on use).
  data   -- overlay address only; netmap / presence / schedule verbs.

State lives in Valkey and ONLY in Valkey classes: peer:, presence:,
sched:, enrol:, audit:. Every write goes through vset() and therefore
always carries a TTL (PLAN T2: a key spec without a TTL fails the build;
census-lint.py proves it against the live keyspace).

NEVER-LIST (STUDY 2.7, absolute): this API has no verb and no field that
accepts key material. Enrolment accepts PUBLIC keys only, and only when
they match the values pinned in the git-held policy for that host --
a smuggled private key cannot equal the pinned public key, so the
refusal is mechanical (ENROL_PUBKEY_MISMATCH), not a scan heuristic.
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEAT = os.environ["SEAT"]
VALKEY = [os.path.join(SEAT, "tools/bin/valkey-cli"), "-h", "127.0.0.1", "-p", "6379"]
CA_KEY = os.path.join(SEAT, "keys/coord-ca.key")
POLICY_DIR = os.path.join(SEAT, "policy")          # git working tree
POLICY_FILE = os.path.join(POLICY_DIR, "policy.json")
MAX_TTL = 604800   # loosest class bound (audit digests, 7 d); the
                   # per-class discipline is enforced by census-lint.py

HOST_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")


def v(*args):
    out = subprocess.run(VALKEY + [str(a) for a in args],
                         capture_output=True, text=True, timeout=10)
    if out.returncode != 0:
        raise RuntimeError(f"valkey {args[0]} failed: {out.stderr.strip()}")
    return out.stdout.strip()


def vset(key, value, ttl):
    """The ONLY write helper for data keys: a TTL is structurally required."""
    assert 0 < ttl <= MAX_TTL, f"TTL out of discipline: {ttl}"
    return v("SET", key, value, "EX", ttl)


def policy():
    with open(POLICY_FILE, "rb") as f:
        raw = f.read()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def git_head():
    return subprocess.run(["git", "-C", POLICY_DIR, "rev-parse", "HEAD"],
                          capture_output=True, text=True, timeout=10).stdout.strip()


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sign(obj):
    """Ed25519 signature (base64) over the canonical form, via openssl.

    The message goes through a regular temp file, never a pipe:
    pkeyutl sizes one-shot Ed25519 input from the file, and a pipe
    stats as 0 bytes (RC-3 -- every enrolment 500'd on /dev/stdin)."""
    fd, path = tempfile.mkstemp(prefix="sm-sign-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(canon(obj))
        p = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin",
                            "-inkey", CA_KEY, "-in", path],
                           capture_output=True, timeout=10)
    finally:
        os.unlink(path)
    if p.returncode != 0:
        raise RuntimeError(f"sign failed: {p.stderr.decode(errors='replace')}")
    return base64.b64encode(p.stdout).decode()


def audit(event, detail):
    """Append-only digest chain (STUDY 2.7): value = sha256(prev || event)."""
    seq = int(v("INCR", "audit:seq") or 1)
    v("EXPIRE", "audit:seq", 604800)
    prev = v("GET", f"audit:{seq-1}") if seq > 1 else "genesis"
    digest = hashlib.sha256(f"{prev}|{event}|{detail}|{int(time.time())}".encode()).hexdigest()
    vset(f"audit:{seq}", json.dumps({"event": event, "detail": detail, "digest": digest}),
         604800)
    return digest


def issue_cert(host_id, wg_pub, rp_sha, addr4, addr6, tags):
    now = int(time.time())
    cert = {"v": 1, "host_id": host_id, "wg_pub": wg_pub,
            "rp_pub_sha256": rp_sha, "addr4": addr4, "addr6": addr6,
            "tags": sorted(tags), "issued": now, "expires": now + 86400}
    return {"cert": cert, "sig": sign(cert)}, now + 86400


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")

    def reply(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # ---- enrolment (bootstrap listener) ----
    def do_POST(self):
        try:
            # Listener separation: enrol only on the bootstrap listener,
            # data verbs only on the overlay listener (STUDY 2.3).
            if (self.path == "/enrol") != (self.server.mode == "enrol"):
                return self.reply(404, {"error": "WRONG_LISTENER"})
            if self.path == "/enrol":
                return self.enrol()
            if self.path == "/presence":
                return self.presence()
            if self.path == "/schedule":
                return self.schedule()
            if self.path == "/audit-alert":
                return self.audit_alert()
            return self.reply(404, {"error": "NO_SUCH_VERB"})
        except Exception as e:  # fail loud in the seat log, clean to client
            print(f"coord error: {e}", file=sys.stderr, flush=True)
            return self.reply(500, {"error": "INTERNAL", "detail": str(e)})

    def do_GET(self):
        try:
            if self.server.mode == "enrol":
                return self.reply(404, {"error": "WRONG_LISTENER"})
            if self.path.startswith("/netmap"):
                return self.netmap()
            if self.path == "/audit":
                return self.audit_dump()
            return self.reply(404, {"error": "NO_SUCH_VERB"})
        except Exception as e:
            print(f"coord error: {e}", file=sys.stderr, flush=True)
            return self.reply(500, {"error": "INTERNAL", "detail": str(e)})

    def enrol(self):
        req = self.body()
        # Closed schema: any field beyond the enrolment set is a refusal.
        if set(req) != {"cred", "host_id", "wg_pub", "rp_pub_b64", "tags"}:
            return self.reply(400, {"error": "SCHEMA_REFUSED",
                                    "fields": sorted(req)})
        host_id = req["host_id"]
        if not HOST_RE.match(host_id or ""):
            return self.reply(400, {"error": "HOST_ID_REFUSED"})
        cred_hash = hashlib.sha256((req["cred"] or "").encode()).hexdigest()
        if v("GET", f"enrol:{cred_hash}") != host_id:
            return self.reply(403, {"error": "CREDENTIAL_REFUSED"})
        pol, _ = policy()
        host = pol["hosts"].get(host_id)
        if host is None:
            return self.reply(403, {"error": "HOST_NOT_IN_POLICY"})
        # Public-key pinning: values must equal the git-held policy exactly.
        try:
            wg_raw = base64.b64decode(req["wg_pub"], validate=True)
            rp_raw = base64.b64decode(req["rp_pub_b64"], validate=True)
        except Exception:
            return self.reply(400, {"error": "PUBKEY_ENCODING_REFUSED"})
        rp_sha = hashlib.sha256(rp_raw).hexdigest()
        if len(wg_raw) != 32 or req["wg_pub"] != host["wg_pub"] or rp_sha != host["rp_pub_sha256"]:
            return self.reply(400, {"error": "ENROL_PUBKEY_MISMATCH"})
        tags = req["tags"]
        if not isinstance(tags, list) or any(t not in pol["tag_vocabulary"] for t in tags):
            return self.reply(400, {"error": "TAG_REFUSED"})
        certdoc, expires = issue_cert(host_id, req["wg_pub"], rp_sha,
                                      host["addr4"], host["addr6"], tags)
        entry = {"host_id": host_id, "wg_pub": req["wg_pub"],
                 "rp_pub_sha256": rp_sha, "addr4": host["addr4"],
                 "addr6": host["addr6"], "tags": sorted(tags),
                 "cert": certdoc, "enrolled": int(time.time())}
        vset(f"peer:{host_id}", json.dumps(entry), expires - int(time.time()))
        v("DEL", f"enrol:{cred_hash}")          # one-shot: dies on use
        audit("enrol", host_id)
        return self.reply(200, {"cert": certdoc, "addr4": host["addr4"],
                                "addr6": host["addr6"]})

    # ---- data verbs (overlay listener) ----
    def presence(self):
        req = self.body()
        if set(req) != {"host_id", "endpoints"} or not HOST_RE.match(req["host_id"] or ""):
            return self.reply(400, {"error": "SCHEMA_REFUSED"})
        if v("GET", f"peer:{req['host_id']}") == "":
            return self.reply(403, {"error": "NOT_ENROLLED"})
        vset(f"presence:{req['host_id']}",
             json.dumps({"endpoints": req["endpoints"], "ts": int(time.time())}), 300)
        return self.reply(200, {"ok": True})

    def schedule(self):
        req = self.body()
        if set(req) != {"pair", "next_rotation_epoch", "counter"}:
            return self.reply(400, {"error": "SCHEMA_REFUSED"})
        # Schedule state only: timestamps and counters, TTL = 2x the
        # MEASURED rotation interval (130.1 s, T1 record) -> 260 s.
        vset(f"sched:{req['pair']}",
             json.dumps({"next": req["next_rotation_epoch"],
                         "counter": req["counter"]}), 260)
        return self.reply(200, {"ok": True})

    def audit_alert(self):
        req = self.body()
        if set(req) != {"host_id", "alert", "detail"}:
            return self.reply(400, {"error": "SCHEMA_REFUSED"})
        audit(f"alert:{req['alert']}", f"{req['host_id']}:{req['detail']}")
        return self.reply(200, {"ok": True})

    def netmap(self):
        pol, pol_hash = policy()
        keys = v("KEYS", "peer:*").splitlines()
        peers = []
        for k in keys:
            if not k:
                continue
            e = json.loads(v("GET", k))
            peers.append({kk: e[kk] for kk in
                          ("host_id", "wg_pub", "rp_pub_sha256", "addr4",
                           "addr6", "tags", "cert")})
        peers.sort(key=lambda p: p["host_id"])
        now = int(time.time())
        doc = {"v": 1, "generated_from_commit": git_head(),
               "policy_hash": pol_hash, "peers": peers,
               "issued": now, "expires": now + 3600}
        return self.reply(200, {"netmap": doc, "sig": sign(doc)})

    def audit_dump(self):
        seq = int(v("GET", "audit:seq") or 0)
        entries = []
        for i in range(1, seq + 1):
            raw = v("GET", f"audit:{i}")
            if raw:
                entries.append(json.loads(raw))
        return self.reply(200, {"entries": entries})


def main():
    enrol_addr = ("10.99.1.3", 8443)
    data_addr = ("100.64.250.3", 8443)
    which = sys.argv[1]
    addr = enrol_addr if which == "enrol" else data_addr
    print(f"coord {which} listening on {addr}", flush=True)
    srv = ThreadingHTTPServer(addr, H)
    srv.mode = which
    srv.serve_forever()


if __name__ == "__main__":
    main()
