#!/bin/bash
# Build the git-held coordination policy fixture (STUDY 2.3: policy
# lives in git, reviewed like code). Host assignments and public keys
# are pinned here; the coordination server stamps every netmap with
# this file's sha256 and the git HEAD, and peer agents verify both.
SEAT=${SEAT:-$HOME/.local/share/pax/shroudmesh-t2-20261203}
export PATH=$SEAT/tools/bin:/usr/bin:/bin
mkdir -p $SEAT/policy
python3 - "$SEAT" <<'EOF'
import hashlib, json, os, sys
seat = sys.argv[1]
def pub(h):  return open(f"{seat}/flake/pubkeys/{h}.wg.pub").read().strip()
def rpsha(h): return hashlib.sha256(open(f"{seat}/keys/{h}.rp.pk","rb").read()).hexdigest()
pol = {
  "v": 1,
  "tag_vocabulary": ["fleet", "egress", "coordination"],
  "hosts": {
    "a":     {"wg_pub": pub("a"),     "rp_pub_sha256": rpsha("a"),
              "addr4": "100.64.250.1", "addr6": "fd42:5d00:1::1"},
    "b":     {"wg_pub": pub("b"),     "rp_pub_sha256": rpsha("b"),
              "addr4": "100.64.250.2", "addr6": "fd42:5d00:1::2"},
    "coord": {"wg_pub": pub("coord"), "rp_pub_sha256": rpsha("coord"),
              "addr4": "100.64.250.3", "addr6": "fd42:5d00:1::3"},
  },
}
with open(f"{seat}/policy/policy.json", "w") as f:
    json.dump(pol, f, indent=1, sort_keys=True)
    f.write("\n")
print("policy.json written")
EOF
cd $SEAT/policy
git init -q .
git config user.email seat@shroudmesh.invalid
git config user.name "shroudmesh seat"
git add policy.json
git commit -q -m "T2 coordination policy fixture: fleet hosts, pinned public keys"
git rev-parse HEAD
