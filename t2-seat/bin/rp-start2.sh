#!/bin/bash
# Start Rosenpass for side A|B|C inside its netns. Run inside holder ns.
# Usage: rp-start2.sh A|B|C LOGFILE
SEAT=${SEAT:-$HOME/.local/share/pax/shroudmesh-t2-20261203}
side=$1; log=$2
case $side in
  A) NS=smA; ARGSFILE=$SEAT/configs/rp-a.args ;;
  B) NS=smB; ARGSFILE=$SEAT/configs/rp-b.args ;;
  C) NS=smC; ARGSFILE=$SEAT/configs/rp-coord.args ;;
  *) echo "usage: rp-start2.sh A|B|C LOGFILE" >&2; exit 2 ;;
esac
ARGS=$(sed "s|\$SEAT|$SEAT|g" $ARGSFILE)
cd $SEAT/run
nohup ip netns exec $NS rosenpass $ARGS >> "$log" 2>&1 &
echo "rp-$side pid $!"
