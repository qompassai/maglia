#!/bin/bash
# shroudmesh T2 gated run driver (PLAN.md T2 gates 1-4; gate 5, relay
# blindness, needs a real second host and is NOT RUN in netns class --
# see T2-RECORD). Run inside holder ns via enter2.sh.
# Every gate writes PASS/FAIL to evidence/gate-results.txt; the driver
# continues past failures so the record shows all gates, except where
# a phase is meaningless without its predecessor.
SEAT=${SEAT:-$HOME/.local/share/pax/shroudmesh-t2-20261203}
export PATH=$SEAT/tools/bin:/usr/bin:/bin
PH=$SEAT/logs/phases2.log
GR=$SEAT/evidence/gate-results.txt
RUNID=$(date +%s)
mkdir -p $SEAT/evidence $SEAT/logs $SEAT/run/coord-state
: > $GR
ep() { date +%s; }
epf() { date +%s.%N; }
plog() { echo "[$(date -Ins)] [epoch $(ep)] $*" >> $PH; }
gate() { # gate NAME RESULT(0=pass)
  if [ "$2" -eq 0 ]; then echo "PASS $1" >> $GR; plog "GATE PASS $1";
  else echo "FAIL $1" >> $GR; plog "GATE FAIL $1"; fi
}
digx() { # digx NS RESOLVER NAME [extra dig args]
  local ns=$1 res=$2 name=$3; shift 3
  ip netns exec $ns dig @$res +time=3 +tries=1 "$@" $name 2>&1
}
dstat() { grep -oP 'status: \K[A-Z]+' | head -1; }

plog "DRIVER_START runid=$RUNID"

# ---- P0 clean slate -------------------------------------------------------
for pat in rosenpass unbound valkey-server named coord-server rogue-server supervisor2; do
  for p in $(pgrep -f "$pat" 2>/dev/null); do kill $p 2>/dev/null; done
done
sleep 1
rm -f $SEAT/run/ready $SEAT/run/pairs/*.json $SEAT/logs/plant-queries.log \
      $SEAT/run/coord-state/audit-alerts.log
: > $SEAT/logs/supervisor2.log
# RC-7 cure: no run-state written by a previous run may survive into
# this one. P0 previously omitted run/dnsloop.stop, so the prior run's
# stop file killed the P6 DNS loop on its first check and the P6 gates
# were judged against the prior run's evidence log. Full audit of
# cross-run state (T2-RECORD, fourth run) -- beside dnsloop.stop:
#   evidence/dns-loop.log   appended by the loop, judged by P6: truncate
#   evidence/listeners.txt  appended by P11, judged only by -s: truncate
#   evidence/t2-*.pcap*     tcpdump -C/-W rotation leftovers; analyse2.py
#                           globs pcap* and would merge a prior run's files
#   run/coord-state/applied-netmap-*.json  read at P10 for the BEFORE
#                           hash; a stale copy would compare with itself
#   run/coord-state/cert-*.json  presented at netmap fetch; rewritten by
#                           this run's enrolment, cleared for uniformity
#   run/rogue/base-netmap.json  loaded by the rogue servers at startup;
#                           its absence is what made the re-run's P10
#                           capture failure loud -- keep it that way
#   run/cred-*.txt, run/control-window.txt, run/kill-window.txt
#                           rewritten before use in-run; uniformity
rm -f $SEAT/run/dnsloop.stop \
      $SEAT/run/coord-state/applied-netmap-*.json \
      $SEAT/run/coord-state/cert-*.json \
      $SEAT/run/rogue/base-netmap.json \
      $SEAT/run/cred-*.txt \
      $SEAT/run/control-window.txt $SEAT/run/kill-window.txt \
      $SEAT/evidence/t2-rpwg.pcap* $SEAT/evidence/t2-dns.pcap*
: > $SEAT/evidence/dns-loop.log
: > $SEAT/evidence/listeners.txt

# ---- P1 DNS hierarchy + plant ----------------------------------------------
bash $SEAT/bin/make-zones.sh > $SEAT/logs/make-zones.log 2>&1
gate ZONE_FIXTURES_BUILT $?
ip netns exec smX named -c $SEAT/run/zones/named.conf
sleep 1
ip netns exec smP nohup python3 $SEAT/bin/plant-dns.py > $SEAT/logs/plant.log 2>&1 &
sleep 1
OUT=$(digx smB 10.99.1.53 good.gate.test A)
[ "$(echo "$OUT" | dstat)" = "NOERROR" ] && echo "$OUT" | grep -q "192.0.2.10"
gate HIERARCHY_LIVE $?

# ---- P2 Valkey (coordination host, loopback only, persistence OFF) ---------
mkdir -p $SEAT/run/valkey
ip netns exec smC valkey-server --bind 127.0.0.1 --port 6379 \
  --save '' --appendonly no --daemonize yes --protected-mode yes \
  --dir $SEAT/run/valkey --logfile $SEAT/logs/valkey.log
for i in $(seq 1 20); do
  [ "$(ip netns exec smC valkey-cli -h 127.0.0.1 ping 2>/dev/null)" = "PONG" ] && break
  sleep 0.5
done
[ "$(ip netns exec smC valkey-cli -h 127.0.0.1 ping 2>/dev/null)" = "PONG" ]
gate VALKEY_UP $?

# ---- P3 supervisor: feeds -> Rosenpass -> readiness gate -> wg up ----------
nohup bash $SEAT/bin/supervisor2.sh > $SEAT/logs/supervisor2-stdout.log 2>&1 &
SUP_START=$(ep)
while [ ! -e $SEAT/run/ready ]; do
  [ $(( $(ep) - SUP_START )) -gt 300 ] && break
  sleep 2
done
[ -e $SEAT/run/ready ]
gate READINESS_GATE $?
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
gate OVERLAY_MESH $MESH

# ---- P4 coordination plane ---------------------------------------------------
ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  nohup python3 $SEAT/coord/coord-server.py enrol > $SEAT/logs/coord-enrol.log 2>&1 &
ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  nohup python3 $SEAT/coord/coord-server.py data > $SEAT/logs/coord-data.log 2>&1 &
sleep 1
ENR=0
for h in a b coord; do
  case $h in a) NS=smA;; b) NS=smB;; coord) NS=smC;; esac
  ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
    python3 $SEAT/coord/coord-admin.py $h $SEAT/run/cred-$h.txt >> $PH 2>&1 || ENR=1
  OUT=$(ip netns exec $NS env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
    python3 $SEAT/coord/peer-agent.py enrol $h $SEAT/run/cred-$h.txt 2>&1)
  echo "$OUT" >> $PH
  echo "$OUT" | grep -q "^ENROLLED $h" || ENR=1
done
gate ENROLMENT $ENR
NM=0
for h in a b; do
  case $h in a) NS=smA;; b) NS=smB;; esac
  OUT=$(ip netns exec $NS env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
    python3 $SEAT/coord/peer-agent.py netmap $h 2>&1)
  echo "$OUT" >> $PH
  echo "$OUT" | grep -q "^NETMAP_APPLIED $h" || NM=1
done
gate NETMAP_VERIFIED $NM
python3 - "$SEAT" <<'EOF'
import json, sys
seat = sys.argv[1]
doc = json.load(open(f"{seat}/run/coord-state/applied-netmap-a.json"))
ok = True
for h, f in (("a", "a"), ("b", "b"), ("coord", "coord")):
    pub = open(f"{seat}/flake/pubkeys/{f}.wg.pub").read().strip()
    ent = [p for p in doc["peers"] if p["host_id"] == h]
    ok = ok and len(ent) == 1 and ent[0]["wg_pub"] == pub
sys.exit(0 if ok else 1)
EOF
gate NETMAP_MATCHES_DATAPLANE $?
ip netns exec smA env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  python3 $SEAT/coord/coord-post.py presence a 10.99.1.1 >> $PH 2>&1
ip netns exec smA env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  python3 $SEAT/coord/coord-post.py schedule AB 1 >> $PH 2>&1
ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  python3 $SEAT/coord/census-lint.py "PLANTED-PROBE-ABSENT" > $SEAT/evidence/census-1.json 2>&1
gate CENSUS_CLEAN_AFTER_ENROL $?

# ---- P5 DNS: Unbound x3, control window, then nft ---------------------------
for h in a b coord; do
  mkdir -p $SEAT/run/unbound-$h
  sed -e "s|@SEAT@|$SEAT|g" -e "s|unbound-a|unbound-$h|g" \
    $SEAT/configs-src/unbound-a.conf.tmpl > $SEAT/run/unbound-$h/unbound.conf
done
sed -e "s|@SEAT@|$SEAT|g" $SEAT/configs-src/unbound-b.conf.tmpl \
  > $SEAT/run/unbound-b/unbound.conf
UB=0
ip netns exec smB unbound-checkconf $SEAT/run/unbound-b/unbound.conf || UB=1
ip netns exec smA unbound-checkconf $SEAT/run/unbound-a/unbound.conf || UB=1
ip netns exec smC unbound-checkconf $SEAT/run/unbound-coord/unbound.conf || UB=1
ip netns exec smB nohup unbound -c $SEAT/run/unbound-b/unbound.conf > $SEAT/logs/unbound-b.log 2>&1 &
ip netns exec smA nohup unbound -c $SEAT/run/unbound-a/unbound.conf > $SEAT/logs/unbound-a.log 2>&1 &
ip netns exec smC nohup unbound -c $SEAT/run/unbound-coord/unbound.conf > $SEAT/logs/unbound-coord.log 2>&1 &
sleep 2
gate UNBOUND_UP $UB
# control window: underlay resolver + hierarchy are deliberately
# reachable from A BEFORE the nft policy loads -- the leak gate's
# positive control (proves the plant log and the capture can see it).
CN_T0=$(epf)
OUT=$(digx smA 10.99.1.99 control-$RUNID.plant.test A)
CN_T1=$(epf)
echo "$OUT" | grep -q "203.0.113.99" && grep -q "control-$RUNID" $SEAT/logs/plant-queries.log
gate CONTROL_QUERY_VISIBLE $?
echo "$CN_T0 $CN_T1" > $SEAT/run/control-window.txt
# policy loads
ip netns exec smA nft -f $SEAT/configs-src/nft-a.nft; NFTA=$?
ip netns exec smC nft -f $SEAT/configs-src/nft-a.nft
ip netns exec smB nft -f $SEAT/configs-src/nft-b.nft; NFTB=$?
[ $NFTA -eq 0 ] && [ $NFTB -eq 0 ]
gate NFT_POLICY_LOADED $?
OUT=$(digx smA 10.99.1.99 postctl-$RUNID.plant.test A)
! grep -q "postctl-$RUNID" $SEAT/logs/plant-queries.log
gate PLANT_BLOCKED_AFTER_POLICY $?
OUT=$(digx smA 127.0.0.1 b.fleet A)
[ "$(echo "$OUT" | dstat)" = "NOERROR" ] && echo "$OUT" | grep -q "100.64.250.2"
gate DNS_FLEET_ZONE_LOCAL $?

# ---- P6 main window: DNS + traffic across rotations -------------------------
plog "MAIN_START"
MAIN_T0=$(ep)
ip netns exec smA ping -D -i 1 100.64.250.2 > $SEAT/evidence/ping-t2.log 2>&1 &
PING_PID=$!
( # DNS loop: unique canary name every 20 s (forces fresh recursion),
  # plus the signed zone and the fleet zone, all via A's resolver.
  i=0
  while [ ! -e $SEAT/run/dnsloop.stop ]; do
    i=$((i+1))
    TS=$(epf)
    R1=$(digx smA 127.0.0.1 q$i-$RUNID.canary.test A | dstat)
    R2=$(digx smA 127.0.0.1 good.gate.test A | dstat)
    R3=$(digx smA 127.0.0.1 b.fleet A | dstat)
    echo "$TS iter=$i canary=$R1 good=$R2 fleet=$R3" >> $SEAT/evidence/dns-loop.log
    sleep 20
  done ) &
LOOP_PID=$!
sleep 150
timeout 60 ip netns exec smB iperf3 -s -B 100.64.250.2 -1 >/dev/null 2>&1 &
sleep 0.5
ip netns exec smA iperf3 -c 100.64.250.2 -t 20 -J > $SEAT/logs/iperf-t2-1.json 2>/dev/null
sleep 240
timeout 60 ip netns exec smB iperf3 -s -B 100.64.250.2 -1 >/dev/null 2>&1 &
sleep 0.5
ip netns exec smA iperf3 -c 100.64.250.2 -t 20 -J > $SEAT/logs/iperf-t2-2.json 2>/dev/null
sleep 150
MAIN_T1=$(ep)
touch $SEAT/run/dnsloop.stop
sleep 2
kill $PING_PID 2>/dev/null
plog "MAIN_END window=${MAIN_T0}..${MAIN_T1}"
FAILN2=$(grep -cvE "canary=NOERROR good=NOERROR fleet=NOERROR" $SEAT/evidence/dns-loop.log)
[ "${FAILN2:-1}" -eq 0 ]
gate DNS_LOOP_ZERO_FAILURES $?
ITERS=$(wc -l < $SEAT/evidence/dns-loop.log)
[ "${ITERS:-0}" -ge 20 ]
gate DNS_LOOP_COVERAGE $?

# ---- P7 DNSSEC planted controls ----------------------------------------------
OUT=$(digx smA 127.0.0.1 good.gate.test A +dnssec)
# RC-10 cure: word-boundary match on the flags line. The old pattern
# ("flags:.* ad ", trailing space) could never match: dig terminates
# the flags list with ';' ("flags: qr rd ra ad;"), so when ad is the
# last flag there is no trailing space. The NOERROR condition and the
# bogus half below are unchanged; a leaf that does not validate (no ad
# token in its flags) still fails this test. (T2-RECORD, fourth run,
# RC-10.)
[ "$(echo "$OUT" | dstat)" = "NOERROR" ] && echo "$OUT" | grep -qE "flags:.*\bad\b"
gate DNSSEC_VALID_RESOLVES $?
OUT=$(digx smA 127.0.0.1 bad.bogus.test A +dnssec)
[ "$(echo "$OUT" | dstat)" = "SERVFAIL" ]
gate DNSSEC_BOGUS_SERVFAIL $?

# ---- P8 tunnel kill: fail-closed ----------------------------------------------
KILL_T0=$(epf)
ip netns exec smA ip link set wg0 down
sleep 1
OUT=$(digx smA 127.0.0.1 killprobe-$RUNID.canary.test A)
KSTAT=$(echo "$OUT" | dstat)
KILL_T1=$(epf)
[ "$KSTAT" != "NOERROR" ]
gate TUNNEL_KILL_QUERY_FAILS $?
ip netns exec smA ip link set wg0 up
# RC-4: link down/up flushed wg-up2.sh's manual /32 routes and `up`
# does not restore them; re-apply before judging the restore.
bash $SEAT/bin/wg-up2.sh A >> $PH 2>&1
sleep 3
OUT=$(digx smA 127.0.0.1 good.gate.test A)
[ "$(echo "$OUT" | dstat)" = "NOERROR" ]
gate TUNNEL_RESTORE_RESOLVES $?
echo "$KILL_T0 $KILL_T1" > $SEAT/run/kill-window.txt

# ---- P9 Valkey never-list probes ----------------------------------------------
ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  python3 $SEAT/coord/coord-admin.py a $SEAT/run/cred-probe.txt >> $PH 2>&1
OUT=$(ip netns exec smA env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  python3 $SEAT/coord/probe-enrol.py schema $SEAT/run/cred-probe.txt 2>&1)
echo "$OUT" >> $PH
gate PROBE_SCHEMA_REFUSED $?
OUT=$(ip netns exec smA env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  python3 $SEAT/coord/probe-enrol.py smuggle $SEAT/run/cred-probe.txt 2>&1)
echo "$OUT" >> $PH
gate PROBE_SMUGGLE_REFUSED $?
# direct-write probe: bypass the API entirely (the compromised-server
# path). The census must DETECT it mechanically; then it is purged.
ip netns exec smC valkey-cli -h 127.0.0.1 SET psk:planted "$(cat $SEAT/keys/a.wg.key)" > /dev/null
ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  python3 $SEAT/coord/census-lint.py "PLANTED" > $SEAT/evidence/census-probe.json 2>&1
[ $? -eq 1 ] && grep -q "PRIVATE_KEY_MATERIAL_PRESENT" $SEAT/evidence/census-probe.json
gate PROBE_DIRECT_WRITE_DETECTED $?
ip netns exec smC valkey-cli -h 127.0.0.1 DEL psk:planted > /dev/null
ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  python3 $SEAT/coord/census-lint.py "PLANTED" > $SEAT/evidence/census-2.json 2>&1
gate CENSUS_CLEAN_AFTER_PURGE $?

# ---- P10 coordination-compromise drill -----------------------------------------
APPLIED_BEFORE=$(sha256sum $SEAT/run/coord-state/applied-netmap-a.json | awk '{print $1}')
ip netns exec smC valkey-cli -h 127.0.0.1 FLUSHALL > /dev/null
DR=0
ip netns exec smA ping -c2 -W2 100.64.250.2 >/dev/null 2>&1 || DR=1
OUT=$(digx smA 127.0.0.1 good.gate.test A)
[ "$(echo "$OUT" | dstat)" = "NOERROR" ] || DR=1
gate DRILL_TRAFFIC_SURVIVES_WIPE $DR
# The rogue drill replaces the data server with a rogue that holds
# the real CA key but pushes policy that does not match git HEAD
# (compromised-server model, STUDY T2). It mutates a genuine netmap,
# captured below after re-enrolment repopulates the registry.
rogue_drill() { # mode
  for p in $(pgrep -f "coord-server.py data"); do kill $p 2>/dev/null; done
  for p in $(pgrep -f "rogue-server.py"); do kill $p 2>/dev/null; done
  sleep 1
  ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
    nohup python3 $SEAT/bin/rogue-server.py $1 > $SEAT/logs/rogue-$1.log 2>&1 &
  sleep 1
  local BEFORE AFTER
  BEFORE=$(wc -l < $SEAT/run/coord-state/audit-alerts.log 2>/dev/null || echo 0)
  OUT=$(ip netns exec smA env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
    python3 $SEAT/coord/peer-agent.py netmap a 2>&1)
  echo "$OUT" >> $PH
  echo "$OUT" | grep -q "NETMAP_APPLIED" && return 1
  AFTER=$(wc -l < $SEAT/run/coord-state/audit-alerts.log 2>/dev/null || echo 0)
  [ "${AFTER:-0}" -gt "${BEFORE:-0}" ] || return 1
  return 0
}
# NOTE: after FLUSHALL the genuine netmap has no peers; re-enrol first
# so the base netmap is meaningful, then run the rogue variants.
for h in a b coord; do
  case $h in a) NS=smA;; b) NS=smB;; coord) NS=smC;; esac
  ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
    python3 $SEAT/coord/coord-admin.py $h $SEAT/run/cred-$h.txt >> $PH 2>&1
  ip netns exec $NS env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
    python3 $SEAT/coord/peer-agent.py enrol $h $SEAT/run/cred-$h.txt >> $PH 2>&1
done
ip netns exec smA env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin python3 - <<'EOF'
import json, urllib.request, os
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
with op.open("http://100.64.250.3:8443/netmap", timeout=10) as r:
    doc = json.loads(r.read())
os.makedirs(os.path.join(os.environ["SEAT"], "run/rogue"), exist_ok=True)
with open(os.path.join(os.environ["SEAT"], "run/rogue/base-netmap.json"), "w") as f:
    json.dump(doc, f)
print("base netmap captured (post re-enrol)")
EOF
rogue_drill policy
gate DRILL_ROGUE_POLICY_REFUSED $?
rogue_drill badcert
gate DRILL_ROGUE_BADCERT_REFUSED $?
APPLIED_AFTER=$(sha256sum $SEAT/run/coord-state/applied-netmap-a.json | awk '{print $1}')
[ "$APPLIED_BEFORE" = "$APPLIED_AFTER" ]
gate DRILL_APPLIED_NETMAP_UNCHANGED $?
for p in $(pgrep -f "rogue-server.py"); do kill $p 2>/dev/null; done
sleep 1
ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  nohup python3 $SEAT/coord/coord-server.py data > $SEAT/logs/coord-data2.log 2>&1 &
sleep 1
OUT=$(ip netns exec smA env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  python3 $SEAT/coord/peer-agent.py netmap a 2>&1)
echo "$OUT" >> $PH
echo "$OUT" | grep -q "^NETMAP_APPLIED a"
gate DRILL_RECOVERY $?
ip netns exec smC env SEAT=$SEAT PATH=$SEAT/tools/bin:/usr/bin:/bin \
  python3 $SEAT/coord/census-lint.py "PLANTED" > $SEAT/evidence/census-3.json 2>&1
gate CENSUS_CLEAN_FINAL $?

# ---- P11 silence census ----------------------------------------------------------
for ns in smA smB smC smX smP; do
  echo "== $ns" >> $SEAT/evidence/listeners.txt
  ip netns exec $ns ss -tuln >> $SEAT/evidence/listeners.txt 2>&1
done
[ -s $SEAT/evidence/listeners.txt ]
gate SILENCE_CENSUS_RECORDED $?

# ---- analysis ----------------------------------------------------------------------
read CN_T0 CN_T1 < $SEAT/run/control-window.txt
python3 $SEAT/bin/analyse2.py $SEAT $MAIN_T0 $MAIN_T1 $CN_T0 $CN_T1 $KILL_T0 $KILL_T1 \
  > $SEAT/evidence/analysis2.json 2> $SEAT/logs/analyse2.err
gate ANALYSIS_RAN $?
python3 - "$SEAT" <<'EOF'
import json, sys
a = json.load(open(f"{sys.argv[1]}/evidence/analysis2.json"))
res = []
for pair in ("AB", "AC", "BC"):
    e = a["rpwg"]["pairs"].get(pair, {})
    ok = e.get("first_rp") is not None and e.get("first_wg") is not None \
        and e["first_wg"] > e["first_rp"]
    res.append(("PASS" if ok else "FAIL") + f" READINESS_ORDER_{pair}")
    ok = e.get("rp_init_main", 0) >= 3
    res.append(("PASS" if ok else "FAIL") + f" ROTATIONS_MAIN_{pair}")
d = a["dns"]
res.append(("PASS" if d["a_egress_outside_control"] == 0 else "FAIL") + " NO_UNDERLAY_DNS_FROM_A")
res.append(("PASS" if d["to_plant_outside_control"] == 0 else "FAIL") + " NO_PLANT_CONTACT_OUTSIDE_CONTROL")
res.append(("PASS" if d["a_egress_in_kill_window"] == 0 else "FAIL") + " KILL_WINDOW_NO_EGRESS")
with open(f"{sys.argv[1]}/evidence/gate-results.txt", "a") as f:
    f.write("\n".join(res) + "\n")
print("\n".join(res))
EOF
# authoritative-server log assertions (leak gate, external side)
AUTHLOG=$SEAT/run/zones/auth-queries.log
CANARY_SEEN=$(grep -c "canary.test" $AUTHLOG 2>/dev/null || echo 0)
[ "${CANARY_SEEN:-0}" -ge 20 ]; gate AUTH_CANARY_ARRIVED $?
grep -q "10.99.1.1" $AUTHLOG && gate AUTH_NOTHING_FROM_A 1 || gate AUTH_NOTHING_FROM_A 0
grep -qi "fleet" $AUTHLOG && gate AUTH_NO_FLEET_NAMES 1 || gate AUTH_NO_FLEET_NAMES 0

plog "DRIVER_DONE"
cat $GR
