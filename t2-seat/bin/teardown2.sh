#!/bin/bash
# Tear down the T2 seat: kill all seat daemons, then the holder (which
# destroys the namespaces). Run host-side; the kill half also runs
# inside the holder first for processes living in the namespaces.
SEAT=$HOME/.local/share/pax/shroudmesh-t2-20261203
PID=$(cat $SEAT/run/holder.pid 2>/dev/null)
if [ -n "$PID" ] && kill -0 $PID 2>/dev/null; then
  nsenter -t "$PID" --preserve-credentials -U -m -n bash -c '
    for pat in rosenpass unbound valkey-server named coord-server rogue-server supervisor2 plant-dns iperf3 tcpdump; do
      for p in $(pgrep -f "$pat" 2>/dev/null); do kill $p 2>/dev/null; done
    done
    sleep 1
    for ns in smA smB smC smX smP; do ip netns del $ns 2>/dev/null; done
  ' 2>/dev/null
  sleep 1
  kill $PID 2>/dev/null
  sleep 1
  kill -0 $PID 2>/dev/null && kill -9 $PID 2>/dev/null
fi
echo TEARDOWN_DONE
