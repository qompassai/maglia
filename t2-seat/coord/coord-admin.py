#!/usr/bin/env python3
"""shroudmesh T2 coordination admin (seat): mint one-shot enrolment
credentials. The credential itself is written to a file for the peer
(the out-of-band act Bacchetta performs in production, STUDY 2.8);
Valkey stores only its sha256, with a 1h TTL (STUDY 2.2 table)."""
import hashlib
import os
import secrets
import subprocess
import sys

SEAT = os.environ["SEAT"]
VALKEY = [os.path.join(SEAT, "tools/bin/valkey-cli"), "-h", "127.0.0.1", "-p", "6379"]


def main():
    host_id, out_file = sys.argv[1], sys.argv[2]
    cred = secrets.token_hex(32)
    h = hashlib.sha256(cred.encode()).hexdigest()
    r = subprocess.run(VALKEY + ["SET", f"enrol:{h}", host_id, "EX", "3600"],
                       capture_output=True, text=True)
    if r.stdout.strip() != "OK":
        print(f"mint failed: {r.stdout} {r.stderr}", file=sys.stderr)
        return 1
    with open(out_file, "w") as f:
        f.write(cred + "\n")
    os.chmod(out_file, 0o600)
    print(f"MINTED host={host_id} cred_sha256={h} ttl=3600")
    return 0


if __name__ == "__main__":
    sys.exit(main())
