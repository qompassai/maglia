#!/bin/bash
# Enter the T2 seat holder's namespaces and run a command there.
SEAT=$HOME/.local/share/pax/shroudmesh-t2-20261203
PID=$(cat $SEAT/run/holder.pid)
exec nsenter -t "$PID" --preserve-credentials -U -m -n env PATH=$SEAT/tools/bin:/usr/bin:/bin SEAT=$SEAT HOME=$SEAT/run "$@"
