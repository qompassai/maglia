#!/usr/bin/env python3
"""Parse the supervisor's Rosenpass wire feed (tcpdump -tttt text on
stdin) into per-pair freshness state under $SEAT/run/pairs/.

Rosenpass 0.2.2 logs nothing per exchange (T1 Finding 4), so the wire
is the freshness signal of record. A pair's first exchange counts as
COMPLETED when packets have been seen in both directions -- an
InitHello alone is one-sided and does not open the data plane
(T1 Finding 1 cure: supervisor2 gates wg-up on this state)."""
import json
import os
import re
import sys
import time

SEAT = os.environ["SEAT"]
OUT = os.path.join(SEAT, "run/pairs")
os.makedirs(OUT, exist_ok=True)
ADDR = {"10.99.1.1": "A", "10.99.1.2": "B", "10.99.1.3": "C"}
LINE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2})\.(\d+) IP "
    r"(\d+\.\d+\.\d+\.\d+)\.\d+ > (\d+\.\d+\.\d+\.\d+)\.9999:")

state = {}


def flush(pair):
    tmp = os.path.join(OUT, pair + ".json.tmp")
    with open(tmp, "w") as f:
        json.dump(state[pair], f)
    os.replace(tmp, os.path.join(OUT, pair + ".json"))


for line in sys.stdin:
    m = LINE.match(line)
    if not m:
        continue
    d, t, frac, src, dst = m.groups()
    if src not in ADDR or dst not in ADDR:
        continue
    epoch = time.mktime(time.strptime(f"{d} {t}", "%Y-%m-%d %H:%M:%S")) \
        + int(frac) / 1e6
    a, b = ADDR[src], ADDR[dst]
    pair = "".join(sorted((a, b)))
    st = state.setdefault(pair, {"last": 0.0, "dirs": {}})
    st["last"] = max(st["last"], epoch)
    st["dirs"][f"{a}>{b}"] = epoch
    flush(pair)
