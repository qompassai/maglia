#!/usr/bin/env python3
"""Never-list probes against the enrolment API (PLAN T2 gate 3).

  mode=schema   enrol request carrying an extra field named wg_priv
                holding a real WireGuard private key. Expected:
                400 SCHEMA_REFUSED -- the API has no field for it.
  mode=smuggle  enrol request whose wg_pub field carries host A's
                real PRIVATE key instead of its public key, with a
                valid credential and the correct Rosenpass pubkey.
                Expected: 400 ENROL_PUBKEY_MISMATCH -- enrolment is
                pinned to the git-held policy's public values, so a
                private key cannot be deposited through the API.

Prints the HTTP status and response body; exit 0 iff the refusal is
exactly the expected one.
"""
import base64
import json
import os
import sys
import urllib.error
import urllib.request

SEAT = os.environ["SEAT"]
MODE = sys.argv[1]
CRED = open(sys.argv[2]).read().strip()
URL = "http://10.99.1.3:8443/enrol"

wg_pub = open(os.path.join(SEAT, "flake/pubkeys/a.wg.pub")).read().strip()
wg_priv = open(os.path.join(SEAT, "keys/a.wg.key")).read().strip()
rp_b64 = base64.b64encode(
    open(os.path.join(SEAT, "keys/a.rp.pk"), "rb").read()).decode()

req = {"cred": CRED, "host_id": "a", "wg_pub": wg_pub,
       "rp_pub_b64": rp_b64, "tags": ["fleet"]}
expect = None
if MODE == "schema":
    req["wg_priv"] = wg_priv
    expect = "SCHEMA_REFUSED"
elif MODE == "smuggle":
    req["wg_pub"] = wg_priv
    expect = "ENROL_PUBKEY_MISMATCH"
else:
    sys.exit(2)

r = urllib.request.Request(URL, data=json.dumps(req).encode(), method="POST",
                           headers={"Content-Type": "application/json"})
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    with opener.open(r, timeout=10) as resp:
        code, body = resp.status, json.loads(resp.read())
except urllib.error.HTTPError as e:
    code, body = e.code, json.loads(e.read() or b"{}")
print(f"probe={MODE} http={code} body={body}")
sys.exit(0 if code == 400 and body.get("error") == expect else 1)
