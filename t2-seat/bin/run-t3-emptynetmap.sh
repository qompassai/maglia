#!/bin/bash
# maglia T3 gate: the empty-netmap hole (banked at T2 -- see
# T2-RECORD, "Empty-netmap hole"). After a coordination-store wipe
# (the PLAN T2 gate-4 drill), the genuine server serves a validly
# signed netmap with zero peers. T2's drill re-enrolled before any
# agent fetch, so that fetch was never exercised.
#
#   EXPECT=apply   reproduction, against the UNPATCHED peer agent:
#                  the hole is present iff the empty netmap is
#                  applied over the live 3-peer one.
#   EXPECT=refuse  gated run, against the patched agent: the empty
#                  netmap must be refused (alert logged, applied
#                  netmap byte-unchanged, data plane alive on the
#                  last netmap), at genesis too, and a genuine
#                  netmap must apply again after re-enrolment.
#
# Run inside the holder namespaces via enter2.sh, after setup2.sh.
# Reduced seat session: Valkey + supervisor + coordination plane
# only (no DNS phases -- this gate is about the netmap path).
SEAT=${SEAT:-$HOME/.local/share/pax/shroudmesh-t2-20261203}
export PATH=$SEAT/tools/bin:/usr/bin:/bin
EXPECT=${EXPECT:-$1}
[ "$EXPECT" = "apply" ] || [ "$EXPECT" = "refuse" ] || {
  echo "usage: EXPECT=apply|refuse run-t3-emptynetmap.sh" >&2; exit 2; }
PH=$SEAT/logs/phases3.log
GR=$SEAT/evidence/gate-results-t3-$EXPECT.txt
mkdir -p $SEAT/evidence $SEAT/logs $SEAT/run/coord-state
: > $GR
plog() { echo "[$(date -Ins)] $*" >> $PH; }
gate() { # gate NAME RESULT(0=pass)
  if [ "$2" -eq 0 ]; then echo "PASS $1" >> $GR; plog "GATE PASS $1";
  else echo "FAIL $1" >> $GR; plog "GATE FAIL $1"; fi
}
agent() { # ns host subcmd [arg]
  local ns=$1 h=$2 sub=$3 arg=${4:-}
  if [ -n "$arg" ]; then
    ip netns exec $ns env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
      python3 $SEAT/coord/peer-agent.py $sub $h $arg 2>&1
  else
    ip netns exec $ns env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
      python3 $SEAT/coord/peer-agent.py $sub $h 2>&1
  fi
}
enrol_host() { # host ns
  ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
    python3 $SEAT/coord/coord-admin.py $1 $SEAT/run/cred-$1.txt >> $PH 2>&1 || return 1
  local OUT
  OUT=$(agent $2 $1 enrol $SEAT/run/cred-$1.txt)
  echo "$OUT" >> $PH
  echo "$OUT" | grep -q "^ENROLLED $1"
}

plog "T3_DRIVER_START expect=$EXPECT"

# ---- E0 clean slate (the state this gate reads; cf. run-t2.sh P0) --------
for pat in rosenpass valkey-server coord-server supervisor2; do
  for p in $(pgrep -f "$pat" 2>/dev/null); do kill $p 2>/dev/null; done
done
sleep 1
rm -f $SEAT/run/ready $SEAT/run/pairs/*.json \
      $SEAT/run/coord-state/audit-alerts.log \
      $SEAT/run/coord-state/applied-netmap-*.json \
      $SEAT/run/coord-state/cert-*.json \
      $SEAT/run/cred-*.txt
: > $SEAT/logs/supervisor2.log

# ---- E1 Valkey (coordination state only, persistence OFF) ------------------
mkdir -p $SEAT/run/valkey
ip netns exec smC valkey-server --bind 127.0.0.1 --port 6379 \
  --save '' --appendonly no --daemonize yes --protected-mode yes \
  --dir $SEAT/run/valkey --logfile $SEAT/logs/valkey.log
for i in $(seq 1 20); do
  [ "$(ip netns exec smC valkey-cli -h 127.0.0.1 ping 2>/dev/null)" = "PONG" ] && break
  sleep 0.5
done
[ "$(ip netns exec smC valkey-cli -h 127.0.0.1 ping 2>/dev/null)" = "PONG" ]
gate T3_VALKEY_UP $?

# ---- E2 supervisor: readiness gate -> overlay mesh --------------------------
nohup bash $SEAT/bin/supervisor2.sh > $SEAT/logs/supervisor2-stdout.log 2>&1 &
SUP_START=$(date +%s)
while [ ! -e $SEAT/run/ready ]; do
  [ $(( $(date +%s) - SUP_START )) -gt 300 ] && break
  sleep 2
done
[ -e $SEAT/run/ready ]
gate T3_READINESS_GATE $?
MESH=0
for dst in 100.64.250.2 100.64.250.3; do
  ip netns exec smA ping -c2 -W2 $dst >/dev/null 2>&1 || MESH=1
done
for dst in 100.64.250.1 100.64.250.3; do
  ip netns exec smB ping -c2 -W2 $dst >/dev/null 2>&1 || MESH=1
done
for dst in 100.64.250.1 100.64.250.2; do
  ip netns exec smC ping -c2 -W2 $dst >/dev/null 2>&1 || MESH=1
done
gate T3_OVERLAY_MESH $MESH

# ---- E3 coordination plane + enrolment --------------------------------------
ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  nohup python3 $SEAT/coord/coord-server.py enrol > $SEAT/logs/coord-enrol.log 2>&1 &
ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  nohup python3 $SEAT/coord/coord-server.py data > $SEAT/logs/coord-data.log 2>&1 &
sleep 1
ENR=0
enrol_host a smA || ENR=1
enrol_host b smB || ENR=1
enrol_host coord smC || ENR=1
gate T3_ENROLMENT $ENR

# ---- E4 control: the genuine non-empty netmap applies in this session -------
OUT=$(agent smA a netmap); echo "$OUT" >> $PH
echo "$OUT" | grep -q "^NETMAP_APPLIED a peers=3"
gate T3_CONTROL_NONEMPTY_APPLIES $?
H1=$(sha256sum $SEAT/run/coord-state/applied-netmap-a.json | awk '{print $1}')

# ---- E5 the wipe: the genuine server now serves a signed EMPTY netmap -------
ip netns exec smC valkey-cli -h 127.0.0.1 FLUSHALL > /dev/null
plog "FLUSHALL done; registry empty; fetching as a"
OUT=$(agent smA a netmap); echo "$OUT" >> $PH
plog "fetch-a-after-wipe: $OUT"

if [ "$EXPECT" = "apply" ]; then
  # Reproduction: the hole is present iff the empty netmap applied.
  echo "$OUT" | grep -q "^NETMAP_APPLIED a peers=0" && \
  python3 -c "import json,sys; d=json.load(open('$SEAT/run/coord-state/applied-netmap-a.json')); sys.exit(0 if d['peers']==[] else 1)"
  gate EMPTYNETMAP_HOLE_REPRODUCED $?
else
  echo "$OUT" | grep -q "NETMAP_EMPTY_REFUSED"
  gate EMPTYNETMAP_REFUSED $?
  H2=$(sha256sum $SEAT/run/coord-state/applied-netmap-a.json | awk '{print $1}')
  [ "$H1" = "$H2" ]
  gate EMPTYNETMAP_APPLIED_UNCHANGED $?
  grep -q "NETMAP_EMPTY_REFUSED" $SEAT/run/coord-state/audit-alerts.log
  gate EMPTYNETMAP_ALERT_LOGGED $?
  # Genesis: b enrolled but has never applied a netmap; an empty one
  # must not create an applied state either.
  OUT=$(agent smB b netmap); echo "$OUT" >> $PH
  echo "$OUT" | grep -q "NETMAP_EMPTY_REFUSED" && \
    [ ! -e $SEAT/run/coord-state/applied-netmap-b.json ]
  gate EMPTYNETMAP_GENESIS_REFUSED $?
  # Availability claim: the fleet keeps operating on the last netmap.
  ip netns exec smA ping -c2 -W2 100.64.250.2 >/dev/null 2>&1
  gate EMPTYNETMAP_DATAPLANE_SURVIVES $?
  # Recovery: re-enrolment repopulates the registry; the next genuine
  # netmap applies (the refusal was about emptiness, not a wedged agent).
  enrol_host a smA || true
  enrol_host b smB || true
  enrol_host coord smC || true
  OUT=$(agent smA a netmap); echo "$OUT" >> $PH
  echo "$OUT" | grep -q "^NETMAP_APPLIED a peers=3"
  gate EMPTYNETMAP_RECOVERY_APPLIES $?
fi

plog "T3_DRIVER_DONE"
cat $GR
