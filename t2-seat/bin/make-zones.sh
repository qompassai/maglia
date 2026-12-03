#!/bin/bash
# Build the seat's test DNS hierarchy (fixtures, host side):
#   .  -> test. -> gate.test   (validly signed: DNSSEC proof, positive)
#               -> canary.test (validly signed: leak-gate canary names)
#               -> bogus.test  (zone signed with key Kb, parent carries
#                               a DS for a DIFFERENT key Ka -> every
#                               answer must fail validation: SERVFAIL)
# named serves the signed zones from run/zones; its query log is the
# authoritative-server log of record for the leak gate.
SEAT=${SEAT:-$HOME/.local/share/pax/shroudmesh-t2-20261203}
export PATH=$SEAT/tools/bin:/usr/bin:/bin
Z=$SEAT/run/zones
rm -rf $Z; mkdir -p $Z/keys; cd $Z
ALG=13   # ECDSAP256SHA256

keygen() { # zone keydir
  local dir=$2
  mkdir -p keys/$dir
  dnssec-keygen -q -K keys/$dir -a $ALG -f KSK "$1" >/dev/null
  dnssec-keygen -q -K keys/$dir -a $ALG "$1" >/dev/null
}
keygen . root
keygen test test
keygen gate.test gate.test
keygen canary.test canary.test
keygen bogus.test bogus.test
# decoy KSK for bogus.test: its DS goes to the parent, the zone is
# signed with the real key above -> validation must fail.
mkdir -p keys/decoy
dnssec-keygen -q -K keys/decoy -a $ALG -f KSK bogus.test >/dev/null

soa() { echo "\$TTL 3600
@ IN SOA auth.root. hostmaster.root. ( 1 3600 900 86400 300 )
@ IN NS auth.root."; }

{ soa; echo "good.gate.test. IN A 192.0.2.10
www.gate.test. IN A 192.0.2.11"; } > gate.test.db
# RC-9 cure: the canary wildcard carries an explicit 2 s TTL. At the
# zone default (3600 s) a validating resolver caches the wildcard RRset
# (+ NSEC proof) and synthesises every later canary answer locally:
# AUTH_CANARY_ARRIVED starves, and the P8 kill probe is answered from
# cache with the tunnel down. 2 s is inside the prescribed <=20 s bound
# and below the driver's minimum post-loop path to the kill probe
# (~3.5 s of sleeps/digs), so no live wildcard answer survives into the
# kill window in any loop phase, while still expiring between the
# loop's ~21 s iterations so every iteration re-fetches at the auth
# server. (T2-RECORD, fourth run, RC-9.)
{ soa; echo "*.canary.test. 2 IN A 192.0.2.20"; } > canary.test.db
{ soa; echo "bad.bogus.test. IN A 192.0.2.30"; } > bogus.test.db

sign() { # zone keydir dbfile outfile
  # -K selects the key repository; -d is the dsset search dir (RC-1:
  # with -d every zone failed "No signing keys specified or found").
  dnssec-signzone -q -S -K keys/$2 -o "$1" -f "$4" "$3"
}
sign gate.test gate.test gate.test.db gate.test.signed
sign canary.test canary.test canary.test.db canary.test.signed
sign bogus.test bogus.test bogus.test.db bogus.test.signed
# replace bogus DS set with the decoy's before the parent is assembled
dnssec-dsfromkey -2 keys/decoy/Kbogus.test.*.key > dsset-bogus.test.

{ soa
  echo "gate.test. IN NS auth.root.";  cat dsset-gate.test.
  echo "canary.test. IN NS auth.root."; cat dsset-canary.test.
  echo "bogus.test. IN NS auth.root.";  cat dsset-bogus.test.
} > test.db
sign test test test.db test.signed

{ soa
  echo "auth.root. IN A 10.99.1.53"
  echo "test. IN NS auth.root."; cat dsset-test.
} > root.db
sign . root root.db root.signed

# Fail hard if any signed zone is missing: ZONES_BUILT must measure
# output, not this script's exit status (RC-1 weak-PASS cure).
for f in gate.test.signed canary.test.signed bogus.test.signed \
         test.signed root.signed; do
  [ -s "$f" ] || { echo "make-zones: FATAL missing signed zone $f" >&2; exit 1; }
done

# root hints + trust anchor for the egress Unbound
cat > root.hints <<'EOF'
.                        3600 IN NS auth.root.
auth.root.               3600 IN A 10.99.1.53
EOF
grep -h "DNSKEY 257" keys/root/K.*.key > root.anchor

cat > named.conf <<EOF
options {
  directory "$Z";
  pid-file "$Z/named.pid";
  listen-on { 10.99.1.53; };
  listen-on-v6 { none; };
  recursion no;
  querylog yes;
};
logging {
  channel qlog { file "$Z/auth-queries.log" versions 3 size 20m;
                 print-time yes; print-category yes; };
  category queries { qlog; };
  category default { qlog; };
};
zone "."          { type master; file "root.signed"; };
zone "test"       { type master; file "test.signed"; };
zone "gate.test"  { type master; file "gate.test.signed"; };
zone "canary.test" { type master; file "canary.test.signed"; };
zone "bogus.test" { type master; file "bogus.test.signed"; };
EOF
echo ZONES_BUILT
ls -la $Z
