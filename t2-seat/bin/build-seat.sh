#!/bin/bash
# Build the shroudmesh T2 seat on primo (host side).
# Usage: build-seat.sh SRC_DIR   (the uploaded t2-seat staging tree)
# Reuses the T1 pair's identity keys (T1 hand-off: enrol the T1 pair as
# the first two peers; rotation is an Owner act, not taken here) and
# generates the coordination host's keys + the coordination CA.
set -e
SRC=$1
SEAT=$HOME/.local/share/pax/shroudmesh-t2-20261203
T1=$HOME/.local/share/pax/shroudmesh-t1-20261203
mkdir -p $SEAT/{flake/pubkeys,bin,coord,configs-src,run,logs,evidence,policy}
install -m 700 -d $SEAT/keys
cp $SRC/flake/flake.nix $SEAT/flake/
cp $SRC/bin/* $SEAT/bin/
cp $SRC/coord/* $SEAT/coord/
cp $SRC/configs-src/* $SEAT/configs-src/
chmod +x $SEAT/bin/*.sh $SEAT/bin/*.py $SEAT/coord/*.py

# T1 pair identity (copied, never regenerated)
for f in a.wg.key b.wg.key a.rp.pk a.rp.sk b.rp.pk b.rp.sk; do
  cp $T1/keys/$f $SEAT/keys/$f
done
cp $T1/flake/pubkeys/a.wg.pub $T1/flake/pubkeys/b.wg.pub $SEAT/flake/pubkeys/

# Coordination host identity (new)
export PATH=$SEAT/bin:/usr/bin:/bin
cd $SEAT/flake   # nix tools come from the T1 seat until our own build lands
T1BIN=$T1/tools/bin
$T1BIN/wg genkey > $SEAT/keys/coord.wg.key
$T1BIN/wg pubkey < $SEAT/keys/coord.wg.key > $SEAT/flake/pubkeys/coord.wg.pub
$T1BIN/rosenpass gen-keys -s $SEAT/keys/coord.rp.sk -p $SEAT/keys/coord.rp.pk
# Coordination CA (Ed25519; signs enrolment certificates + netmaps)
openssl genpkey -algorithm ED25519 -out $SEAT/keys/coord-ca.key 2>/dev/null
openssl pkey -in $SEAT/keys/coord-ca.key -pubout -out $SEAT/keys/coord-ca.pub 2>/dev/null
chmod 600 $SEAT/keys/*
ls -la $SEAT/keys $SEAT/flake/pubkeys

# Flake build + twin-build determinism (T1 gate 4 shape)
cd $SEAT/flake
nix build .#seat-tools .#configs --json > $SEAT/logs/build1.json
TOOLS_PATH=$(jq -r '.[] | select(.drvPath | test("tools")) | .outputs.out' $SEAT/logs/build1.json)
CONF1=$(jq -r '.[] | select(.drvPath | test("configs")) | .outputs.out' $SEAT/logs/build1.json)
nix build .#configs --rebuild --json > $SEAT/logs/build2.json
CONF2=$(jq -r '.[].outputs.out' $SEAT/logs/build2.json)
echo "configs build1=$CONF1"
echo "configs build2=$CONF2"
[ "$CONF1" = "$CONF2" ] && echo TWIN_BUILD_OK || { echo TWIN_BUILD_MISMATCH; exit 1; }
ln -sfn $TOOLS_PATH $SEAT/tools
ln -sfn $CONF1 $SEAT/configs

# git-held policy fixture
SEAT=$SEAT bash $SEAT/bin/make-policy.sh
echo SEAT_BUILT
