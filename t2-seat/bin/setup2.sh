#!/bin/bash
# shroudmesh T2 topology. Run inside the holder namespaces (enter2.sh).
# Five endpoint namespaces on one bridged underlay segment (the
# "internet" fiction): smA/smB (T1 pair), smC (coordination host),
# smX (test DNS hierarchy), smP (planted underlay resolver).
SEAT=${SEAT:-$HOME/.local/share/pax/shroudmesh-t2-20261203}
export PATH=$SEAT/tools/bin:/usr/bin:/bin
set -x
mount -t tmpfs tmpfs /run
mkdir -p /run/netns
ip link add br0 type bridge
ip addr add 10.99.1.254/24 dev br0
ip link set br0 up
attach() { # ns addr
  local ns=$1 addr=$2
  ip netns add $ns
  ip link add v-$ns type veth peer name p-$ns
  ip link set p-$ns netns $ns
  ip link set v-$ns master br0
  ip link set v-$ns up
  ip netns exec $ns ip link set lo up
  ip netns exec $ns ip addr add $addr dev p-$ns
  ip netns exec $ns ip link set p-$ns up
}
attach smA 10.99.1.1/24
attach smB 10.99.1.2/24
attach smC 10.99.1.3/24
attach smX 10.99.1.53/24
attach smP 10.99.1.99/24
echo SETUP2_DONE
