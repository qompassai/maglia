#!/bin/bash
# shroudmesh T2 seat holder start (host side). Same userns mechanism as
# T1 (holder-start.sh there): wide uid/gid map written by newuidmap /
# newgidmap from the host side while the holder waits on a flag file.
SEAT=$HOME/.local/share/pax/shroudmesh-t2-20261203
mkdir -p $SEAT/run
rm -f $SEAT/run/maps.ready
unshare -Umn bash -c '
  while [ ! -e '"$SEAT"'/run/maps.ready ]; do sleep 0.1; done
  exec sleep infinity' &
HPID=$!
echo $HPID > $SEAT/run/holder.pid
sleep 0.5
newuidmap $HPID 0 1000 1 1 100000 65535 || { echo "newuidmap FAILED" >&2; kill $HPID; exit 1; }
newgidmap $HPID 0 1000 1 1 100000 65535 || { echo "newgidmap FAILED" >&2; kill $HPID; exit 1; }
touch $SEAT/run/maps.ready
echo "HOLDER_STARTED pid=$HPID"
