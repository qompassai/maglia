#!/usr/bin/env python3
"""Planted underlay resolver (10.99.1.99) -- the leak gate's control.
Answers any A query with 203.0.113.99 and logs every query it sees.
If any fleet host's DNS ever reaches this resolver outside the
designated control window, the log proves the leak; the control
window proves the log (and the capture) can see it."""
import os
import socket
import struct
import sys
import time

LOG = os.path.join(os.environ["SEAT"], "logs/plant-queries.log")


def qname(data):
    out, i = [], 12
    while data[i] != 0:
        n = data[i]
        out.append(data[i + 1:i + 1 + n].decode(errors="replace"))
        i += 1 + n
    return ".".join(out), i + 1


def main():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.99.1.99", 53))
    print("plant resolver listening 10.99.1.99:53", flush=True)
    while True:
        data, addr = s.recvfrom(4096)
        try:
            name, end = qname(data)
            qtype = struct.unpack(">H", data[end + 2:end + 4])[0]
        except Exception:
            continue
        with open(LOG, "a") as f:
            f.write(f"{time.time():.3f} src={addr[0]} qname={name} qtype={qtype}\n")
        tid, flags, qd = struct.unpack(">HHH", data[:6])
        resp = struct.pack(">HHHHHH", tid, 0x8180, qd, 1 if qtype == 1 else 0, 0, 0)
        resp += data[12:end + 4]
        if qtype == 1:
            resp += b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) \
                + socket.inet_aton("203.0.113.99")
        s.sendto(resp, addr)


if __name__ == "__main__":
    sys.exit(main())
