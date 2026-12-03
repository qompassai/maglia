#!/usr/bin/env python3
"""Tiny client for the coordination data verbs (presence / schedule),
used by the T2 driver. Run inside a peer's netns."""
import json
import sys
import time
import urllib.request

DATA = "http://100.64.250.3:8443"


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def post(path, payload):
    req = urllib.request.Request(DATA + path,
                                 data=json.dumps(payload).encode(),
                                 method="POST",
                                 headers={"Content-Type": "application/json"})
    with OPENER.open(req, timeout=10) as r:
        return r.status, json.loads(r.read())


if __name__ == "__main__":
    what = sys.argv[1]
    if what == "presence":
        print(post("/presence", {"host_id": sys.argv[2],
                                 "endpoints": [sys.argv[3]]}))
    elif what == "schedule":
        print(post("/schedule", {"pair": sys.argv[2],
                                 "next_rotation_epoch": int(time.time()) + 130,
                                 "counter": int(sys.argv[3])}))
