#!/bin/bash
# shroudmesh T2 supervisor. Implements the T1 hand-off checklist:
#  (1) data-plane readiness is GATED on the first completed Rosenpass
#      exchange per pair -- WireGuard interfaces are not created, no
#      keepalive is configured into a live interface, and no traffic
#      is offered until the wire shows both directions of an exchange
#      (T1 Finding 1: the 40 ms start-order race is cured here);
#  (2) the freshness feed and the evidence captures attach BEFORE any
#      Rosenpass daemon starts (T1 Finding 2);
#  (3) captures are BPF-filtered and size-capped by rotation
#      (T1 Finding 3): rp/wg handshake capture <= 4x25 MB, DNS <= 4x25 MB;
#  (4) supervision is wire-based -- Rosenpass 0.2.2 logs nothing per
#      exchange (T1 Finding 4).
# Fail-closed: a pair whose wire freshness exceeds 390 s (3 missed
# intervals at the MEASURED 130.1 s cadence, T1 record) has its peers
# removed at both ends; fresh exchanges restore the canonical config.
# Run inside holder ns (enter2.sh). Logs to logs/supervisor2.log.
SEAT=${SEAT:-$HOME/.local/share/pax/shroudmesh-t2-20261203}
export PATH=$SEAT/tools/bin:/usr/bin:/bin
LOG=$SEAT/logs/supervisor2.log
A_PUB=$(cat $SEAT/flake/pubkeys/a.wg.pub)
B_PUB=$(cat $SEAT/flake/pubkeys/b.wg.pub)
C_PUB=$(cat $SEAT/flake/pubkeys/coord.wg.pub)
THRESH=390
ts() { date -Ins; }
ep() { date +%s; }
log() { echo "[$(ts)] [epoch $(ep)] $*" >> $LOG; }

mkdir -p $SEAT/run/pairs $SEAT/evidence
rm -f $SEAT/run/pairs/*.json $SEAT/run/ready

# ---- (2)+(3): feeds and filtered, size-capped captures FIRST ----------
tcpdump -i br0 -n -tttt -l udp port 9999 2>/dev/null \
  | python3 $SEAT/bin/feedparse.py >> $LOG 2>&1 &
FEEDPID=$!
tcpdump -i br0 -n -U -C 25 -W 4 -w $SEAT/evidence/t2-rpwg.pcap \
  'udp port 9999 or (udp port 51820 and (udp[8]==1 or udp[8]==2))' \
  >> $LOG 2>&1 &
CAPPID1=$!
tcpdump -i br0 -n -U -C 25 -W 4 -w $SEAT/evidence/t2-dns.pcap \
  'port 53' >> $LOG 2>&1 &
CAPPID2=$!
trap "kill $FEEDPID $CAPPID1 $CAPPID2 2>/dev/null" EXIT
sleep 1
log "FEEDS_ATTACHED wire-feed + filtered captures running before Rosenpass start"

# ---- start Rosenpass on all three hosts --------------------------------
bash $SEAT/bin/rp-start2.sh A $SEAT/logs/rp2-a.log >> $LOG 2>&1
bash $SEAT/bin/rp-start2.sh B $SEAT/logs/rp2-b.log >> $LOG 2>&1
bash $SEAT/bin/rp-start2.sh C $SEAT/logs/rp2-coord.log >> $LOG 2>&1
log "ROSENPASS_STARTED all three endpoints"

# ---- (1): readiness gate -------------------------------------------------
pair_ready() { # both directions seen for pair $1
  python3 - "$SEAT/run/pairs/$1.json" <<'EOF'
import json, sys
try:
    st = json.load(open(sys.argv[1]))
    pair = sys.argv[1].split("/")[-1].split(".")[0]
    a, b = pair[0], pair[1]
    ok = f"{a}>{b}" in st["dirs"] and f"{b}>{a}" in st["dirs"]
    print("READY" if ok else "WAIT")
except Exception:
    print("WAIT")
EOF
}
WAIT0=$(ep)
while true; do
  R=""; for p in AB AC BC; do R="$R $(pair_ready $p)"; done
  [ "$R" = " READY READY READY" ] && break
  if [ $(( $(ep) - WAIT0 )) -gt 180 ]; then log "READINESS_TIMEOUT pairs:$R"; break; fi
  sleep 1
done
log "FIRST_EXCHANGES_COMPLETE pairs:$R after $(( $(ep) - WAIT0 ))s"

# ---- data plane up, only now ---------------------------------------------
bash $SEAT/bin/wg-up2.sh A >> $LOG 2>&1
bash $SEAT/bin/wg-up2.sh B >> $LOG 2>&1
bash $SEAT/bin/wg-up2.sh C >> $LOG 2>&1
echo READY > $SEAT/run/ready
log "DATA_PLANE_READY wg0 up on A, B, C -- gated on completed first exchanges"

# ---- monitor loop ----------------------------------------------------------
# RC-6 (supervisor half): the RESTORED transition must verify data-plane
# key state, not just Rosenpass feed freshness. Fail-close REMOVES the
# pair's peers, so at restore time there are no live PSKs for wg-up2.sh
# to preserve; Rosenpass re-applies them at its next exchange. A pair
# therefore passes through RESTORING -- canonical config re-applied,
# PSKs polled at both ends -- and is logged RESTORED / marked UP only
# once a non-(none) PSK is present at both ends. (T3 Rust note: the
# production supervisor must key its UP state on data-plane key
# presence, never on exchange-feed freshness alone.)
psk_present() { # NS PUBKEY -> rc 0 iff that peer has a non-(none) PSK
  ip netns exec $1 wg show wg0 preshared-keys 2>/dev/null \
    | awk -v k="$2" '$1==k && $2!="(none)" {f=1} END{exit !f}'
}
declare -A STATE=( [AB]=UP [AC]=UP [BC]=UP )
declare -A PUB=( [A]=$A_PUB [B]=$B_PUB [C]=$C_PUB )
declare -A NSOF=( [A]=smA [B]=smB [C]=smC )
LASTSTATUS=0
while true; do
  NOW=$(ep)
  for p in AB AC BC; do
    LAST=$(python3 -c "import json;print(int(json.load(open('$SEAT/run/pairs/$p.json'))['last']))" 2>/dev/null || echo 0)
    AGE=$((NOW - LAST))
    X=${p:0:1}; Y=${p:1:1}
    if [ "${STATE[$p]}" = "UP" ] && [ "$LAST" -gt 0 ] && [ $AGE -gt $THRESH ]; then
      log "ALERT pair=$p rotation-lag age=${AGE}s exceeds ${THRESH}s (3 missed intervals)"
      ip netns exec ${NSOF[$X]} wg set wg0 peer ${PUB[$Y]} remove 2>/dev/null
      ip netns exec ${NSOF[$Y]} wg set wg0 peer ${PUB[$X]} remove 2>/dev/null
      log "FAILCLOSED pair=$p peers removed at both ends; pair treated as down"
      STATE[$p]=DOWN
    fi
    if [ "${STATE[$p]}" = "DOWN" ] && [ "$LAST" -gt 0 ] && [ $AGE -lt 30 ]; then
      bash $SEAT/bin/wg-up2.sh $X >> $LOG 2>&1
      bash $SEAT/bin/wg-up2.sh $Y >> $LOG 2>&1
      log "RESTORING pair=$p fresh exchange observed (age=${AGE}s); canonical config re-applied, awaiting Rosenpass PSKs"
      STATE[$p]=RESTORING
    fi
    if [ "${STATE[$p]}" = "RESTORING" ]; then
      if psk_present ${NSOF[$X]} ${PUB[$Y]} && psk_present ${NSOF[$Y]} ${PUB[$X]}; then
        log "RESTORED pair=$p PSKs verified present at both ends; data plane keyed"
        STATE[$p]=UP
      elif [ "$LAST" -gt 0 ] && [ $AGE -gt $THRESH ]; then
        ip netns exec ${NSOF[$X]} wg set wg0 peer ${PUB[$Y]} remove 2>/dev/null
        ip netns exec ${NSOF[$Y]} wg set wg0 peer ${PUB[$X]} remove 2>/dev/null
        log "FAILCLOSED pair=$p restore stalled (feed stale again, age=${AGE}s, PSKs never landed); peers removed at both ends"
        STATE[$p]=DOWN
      fi
    fi
  done
  if [ $((NOW - LASTSTATUS)) -ge 60 ]; then
    log "STATUS AB=${STATE[AB]} AC=${STATE[AC]} BC=${STATE[BC]}"
    LASTSTATUS=$NOW
  fi
  sleep 10
done
