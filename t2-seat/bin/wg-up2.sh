#!/bin/bash
# Bring up (or re-apply) wg0 for side A|B|C. Run inside holder ns.
# Called by supervisor2.sh ONLY after the first Rosenpass exchange for
# every pair has completed on the wire (T1 Finding 1 cure).
SEAT=${SEAT:-$HOME/.local/share/pax/shroudmesh-t2-20261203}
side=$1
case $side in
  A) NS=smA; CONF=$SEAT/configs/wg-a.conf;     KEY=$SEAT/keys/a.wg.key;     A4=100.64.250.1; A6=fd42:5d00:1::1 ;;
  B) NS=smB; CONF=$SEAT/configs/wg-b.conf;     KEY=$SEAT/keys/b.wg.key;     A4=100.64.250.2; A6=fd42:5d00:1::2 ;;
  C) NS=smC; CONF=$SEAT/configs/wg-coord.conf; KEY=$SEAT/keys/coord.wg.key; A4=100.64.250.3; A6=fd42:5d00:1::3 ;;
  *) echo "usage: wg-up2.sh A|B|C" >&2; exit 2 ;;
esac
if ! ip netns exec $NS ip link show wg0 >/dev/null 2>&1; then
  ip netns exec $NS ip link add wg0 type wireguard
  ip netns exec $NS ip addr add $A4/32 dev wg0
  ip netns exec $NS ip addr add $A6/128 dev wg0
fi
# RC-6 cure: Rosenpass (wireguard-managed mode) applies each pair's PSK
# directly to wg0; the canonical configs carry no PresharedKey, so a bare
# `wg setconf` resets every PSK to (none) and blackholes the data plane
# until the next exchange (<= ~130 s). Capture live PSKs first and
# re-apply them after setconf, so re-applying this script (supervisor
# bring-up, RESTORED path, P8 restore) never strips data-plane keys.
declare -A SAVED_PSK=()
while read -r PK PSK; do
  [ -n "$PK" ] && [ -n "$PSK" ] && [ "$PSK" != "(none)" ] && SAVED_PSK[$PK]=$PSK
done < <(ip netns exec $NS wg show wg0 preshared-keys 2>/dev/null)
ip netns exec $NS wg setconf wg0 $CONF
ip netns exec $NS wg set wg0 private-key $KEY
for PK in "${!SAVED_PSK[@]}"; do
  # re-apply only to peers the canonical config actually carries
  ip netns exec $NS wg show wg0 peers 2>/dev/null | grep -qx "$PK" || continue
  PSKF=$(mktemp $SEAT/run/.psk.XXXXXX)
  chmod 600 $PSKF
  printf '%s' "${SAVED_PSK[$PK]}" > $PSKF
  ip netns exec $NS wg set wg0 peer $PK preshared-key $PSKF
  rm -f $PSKF
done
ip netns exec $NS ip link set wg0 up
# cryptokey routing: every other overlay host via wg0
for p in 100.64.250.1 100.64.250.2 100.64.250.3; do
  [ "$p" = "$A4" ] || ip netns exec $NS ip route replace $p/32 dev wg0
done
for p in fd42:5d00:1::1 fd42:5d00:1::2 fd42:5d00:1::3; do
  [ "$p" = "$A6" ] || ip netns exec $NS ip -6 route replace $p/128 dev wg0
done
