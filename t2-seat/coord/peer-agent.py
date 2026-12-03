#!/usr/bin/env python3
"""shroudmesh T2 peer agent (seat proof of STUDY 2.3).

Subcommands:
  enrol HOST_ID CRED_FILE   -- present the one-shot credential + this
                               host's public keys; store the issued
                               countersigned enrolment certificate.
  netmap HOST_ID            -- fetch the netmap from the coordination
                               server (overlay listener) and VERIFY:
                               server signature, policy_hash == sha256
                               of policy.json at the git commit the
                               server claims, every peer's certificate
                               signature + expiry. Only a fully verified
                               netmap is written as the applied netmap.
                               Any failure: refuse, keep the previous
                               applied netmap, log AUDIT_ALERT locally
                               (and POST it if the data listener answers).
                               A verified netmap with ZERO peers is also
                               refused (NETMAP_EMPTY_REFUSED): after a
                               coordination-store wipe the genuine server
                               signs exactly that, and applying it would
                               silently strike the fleet from this peer.
                               Decommissioning is an Owner act by hand,
                               never a netmap push. (T3; T2-RECORD's
                               banked empty-netmap hole.)

The verification is the Nebula correction in reduced form: authorisation
travels in countersigned certificates, so a compromised or rogue server
can withhold updates but cannot silently rewrite them.
"""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request

SEAT = os.environ["SEAT"]
STATE = os.path.join(SEAT, "run/coord-state")
CA_PUB = os.path.join(SEAT, "keys/coord-ca.pub")
POLICY_DIR = os.path.join(SEAT, "policy")
ENROL_URL = "http://10.99.1.3:8443"
DATA_URL = "http://100.64.250.3:8443"

KEYFILES = {  # host_id -> (wg pub file, rp pub file)
    "a": ("a.wg.pub", "a.rp.pk"),
    "b": ("b.wg.pub", "b.rp.pk"),
    "coord": ("coord.wg.pub", "coord.rp.pk"),
}
TAGS = {"a": ["fleet"], "b": ["fleet", "egress"], "coord": ["fleet", "coordination"]}


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def verify(obj, sig_b64):
    sig = os.path.join(STATE, ".sig.tmp")
    with open(sig, "wb") as f:
        f.write(base64.b64decode(sig_b64))
    # The message also goes through a regular temp file: pkeyutl
    # sizes one-shot Ed25519 input from the file, and a pipe stats
    # as 0 bytes (RC-3).
    fd, msg = tempfile.mkstemp(prefix="sm-verify-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(canon(obj))
        p = subprocess.run(["openssl", "pkeyutl", "-verify", "-rawin",
                            "-pubin", "-inkey", CA_PUB, "-sigfile", sig,
                            "-in", msg],
                           capture_output=True, timeout=10)
    finally:
        os.unlink(msg)
    os.unlink(sig)
    return p.returncode == 0


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http(method, url, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with OPENER.open(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def alert(host_id, name, detail):
    line = {"ts": int(time.time()), "host": host_id, "alert": name, "detail": detail}
    with open(os.path.join(STATE, "audit-alerts.log"), "a") as f:
        f.write(json.dumps(line) + "\n")
    http("POST", DATA_URL + "/audit-alert",
         {"host_id": host_id, "alert": name, "detail": detail})
    print(f"AUDIT_ALERT {name} {detail}", flush=True)


def enrol(host_id, cred_file):
    os.makedirs(STATE, exist_ok=True)
    with open(cred_file) as f:
        cred = f.read().strip()
    wg_pub_f, rp_pub_f = KEYFILES[host_id]
    with open(os.path.join(SEAT, "flake/pubkeys", wg_pub_f)) as f:
        wg_pub = f.read().strip()
    with open(os.path.join(SEAT, "keys", rp_pub_f), "rb") as f:
        rp_b64 = base64.b64encode(f.read()).decode()
    code, resp = http("POST", ENROL_URL + "/enrol",
                      {"cred": cred, "host_id": host_id, "wg_pub": wg_pub,
                       "rp_pub_b64": rp_b64, "tags": TAGS[host_id]})
    if code != 200:
        print(f"ENROL_REFUSED {code} {resp}", flush=True)
        return 1
    certdoc = resp["cert"]
    if not verify(certdoc["cert"], certdoc["sig"]):
        alert(host_id, "CERT_SIG_INVALID", "enrolment certificate")
        return 1
    with open(os.path.join(STATE, f"cert-{host_id}.json"), "w") as f:
        json.dump(certdoc, f, indent=1)
    print(f"ENROLLED {host_id} cert_expires={certdoc['cert']['expires']}", flush=True)
    return 0


def netmap(host_id):
    os.makedirs(STATE, exist_ok=True)
    code, resp = http("GET", DATA_URL + "/netmap")
    if code != 200:
        alert(host_id, "NETMAP_FETCH_FAILED", str(code))
        return 1
    doc, sig = resp["netmap"], resp["sig"]
    if not verify(doc, sig):
        alert(host_id, "NETMAP_SIG_INVALID", "server signature")
        return 1
    head = subprocess.run(["git", "-C", POLICY_DIR, "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    if doc["generated_from_commit"] != head:
        alert(host_id, "POLICY_COMMIT_MISMATCH",
              f"server={doc['generated_from_commit']} gitHEAD={head}")
        return 1
    pol_bytes = subprocess.run(
        ["git", "-C", POLICY_DIR, "show", f"{head}:policy.json"],
        capture_output=True).stdout
    if hashlib.sha256(pol_bytes).hexdigest() != doc["policy_hash"]:
        alert(host_id, "POLICY_HASH_MISMATCH", "policy != git HEAD")
        return 1
    if not doc["peers"]:
        # Empty-netmap law (T3): never apply a zero-peer netmap, at
        # genesis or over a live one. Placed before the certificate
        # loop, which is vacuous over zero peers -- that vacuity is
        # precisely how the hole passed verification at T2.
        alert(host_id, "NETMAP_EMPTY_REFUSED", "zero peers in signed netmap")
        return 1
    now = int(time.time())
    for peer in doc["peers"]:
        certdoc = peer.get("cert")
        if not certdoc or not verify(certdoc["cert"], certdoc["sig"]):
            alert(host_id, "PEER_CERT_INVALID", peer["host_id"])
            return 1
        if certdoc["cert"]["expires"] < now:
            alert(host_id, "PEER_CERT_EXPIRED", peer["host_id"])
            return 1
        if (certdoc["cert"]["wg_pub"] != peer["wg_pub"]
                or certdoc["cert"]["host_id"] != peer["host_id"]):
            alert(host_id, "PEER_CERT_BINDING_MISMATCH", peer["host_id"])
            return 1
    with open(os.path.join(STATE, f"applied-netmap-{host_id}.json"), "w") as f:
        json.dump(doc, f, indent=1)
    print(f"NETMAP_APPLIED {host_id} peers={len(doc['peers'])} "
          f"commit={doc['generated_from_commit'][:8]}", flush=True)
    return 0


if __name__ == "__main__":
    if sys.argv[1] == "enrol":
        sys.exit(enrol(sys.argv[2], sys.argv[3]))
    if sys.argv[1] == "netmap":
        sys.exit(netmap(sys.argv[2]))
    print(__doc__)
    sys.exit(2)
