#!/usr/bin/env python3
"""Rogue coordination server for the T2 compromise drill (PLAN T2
gate 4). Models a COMPROMISED server: it holds the real CA key (it is
the server), but pushes a netmap that does not match git-held policy.

  mode=policy   policy_hash and generated_from_commit are forged.
  mode=badcert  one peer's certificate signature is corrupted.

A correct peer agent must refuse both, keep its last applied netmap,
and raise AUDIT_ALERT. The rogue also logs any /audit-alert POSTs it
receives (the peer's local alert log remains the evidence of record).
"""
import base64
import json
import os
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SEAT = os.environ["SEAT"]
MODE = sys.argv[1]
BASE = json.load(open(os.path.join(SEAT, "run/rogue/base-netmap.json")))
CA_KEY = os.path.join(SEAT, "keys/coord-ca.key")
LOG = os.path.join(SEAT, "logs/rogue-alerts.log")


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sign(obj):
    # Temp regular file, not a pipe: pkeyutl sizes one-shot Ed25519
    # input from the file and a pipe stats as 0 bytes (RC-3).
    fd, path = tempfile.mkstemp(prefix="sm-sign-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(canon(obj))
        p = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin",
                            "-inkey", CA_KEY, "-in", path],
                           capture_output=True, timeout=10)
    finally:
        os.unlink(path)
    return base64.b64encode(p.stdout).decode()


doc = BASE["netmap"]
if MODE == "policy":
    doc["policy_hash"] = "00" * 32
    doc["generated_from_commit"] = "0000000000000000000000000000000000000000"
elif MODE == "badcert":
    sig = doc["peers"][0]["cert"]["sig"]
    doc["peers"][0]["cert"]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
RESP = {"netmap": doc, "sig": sign(doc)}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path.startswith("/netmap"):
            data = json.dumps(RESP).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n)
        if self.path == "/audit-alert":
            with open(LOG, "a") as f:
                f.write(body.decode(errors="replace") + "\n")
            data = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        else:
            self.send_response(404)
            self.end_headers()


print(f"rogue server mode={MODE} on 100.64.250.3:8443", flush=True)
ThreadingHTTPServer(("100.64.250.3", 8443), H).serve_forever()
