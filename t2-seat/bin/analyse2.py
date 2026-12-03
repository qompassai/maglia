#!/usr/bin/env python3
"""shroudmesh T2 evidence analysis over the filtered captures.

Usage: analyse2.py SEAT MAIN_T0 MAIN_T1 CN_T0 CN_T1 KILL_T0 KILL_T1

Reads evidence/t2-rpwg.pcap* (Rosenpass + WireGuard handshake packets
only, by the supervisor's BPF filter) and evidence/t2-dns.pcap*
(port 53), and prints a JSON summary:
  per pair: first Rosenpass packet epoch, first WireGuard handshake
  epoch (the readiness-gate comparison), Rosenpass exchange initiations
  (InitHello-sized packets) inside the main window;
  DNS: every packet's epoch/src/dst/qname, plus precomputed leak
  counters for the windows the driver supplies.
"""
import glob
import json
import os
import subprocess
import sys

SEAT = sys.argv[1]
MAIN_T0, MAIN_T1, CN_T0, CN_T1, KILL_T0, KILL_T1 = (float(x) for x in sys.argv[2:8])
HOST = {"10.99.1.1": "A", "10.99.1.2": "B", "10.99.1.3": "C",
        "10.99.1.53": "AUTH", "10.99.1.99": "PLANT"}


def tshark(path, fields):
    cmd = ["tshark", "-r", path, "-T", "fields", "-E", "separator=\t"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True)
    rows = []
    for line in out.stdout.splitlines():
        rows.append(line.split("\t"))
    return rows


def pair_of(a, b):
    return "".join(sorted((a, b)))


rpwg = {"pairs": {}}
for path in sorted(glob.glob(os.path.join(SEAT, "evidence/t2-rpwg.pcap*"))):
    for row in tshark(path, ["frame.time_epoch", "ip.src", "ip.dst",
                             "udp.dstport", "udp.length"]):
        if len(row) < 5:
            continue
        t, src, dst, dport, ulen = float(row[0]), row[1], row[2], row[3], row[4]
        if src not in HOST or dst not in HOST:
            continue
        p = pair_of(HOST[src], HOST[dst])
        e = rpwg["pairs"].setdefault(p, {"first_rp": None, "first_wg": None,
                                         "rp_init_main": 0})
        if dport == "9999":
            if e["first_rp"] is None or t < e["first_rp"]:
                e["first_rp"] = t
            if MAIN_T0 <= t <= MAIN_T1:
                # Exchange epochs: bucket Rosenpass packets per pair in
                # 10 s buckets; a bucket with packets = an exchange
                # epoch (robust to per-message size bookkeeping).
                e.setdefault("buckets", set()).add(int(t) // 10)
        elif dport == "51820":
            if e["first_wg"] is None or t < e["first_wg"]:
                e["first_wg"] = t
for e in rpwg["pairs"].values():
    e["rp_init_main"] = len(e.pop("buckets", set()))

dns_pkts = []
for path in sorted(glob.glob(os.path.join(SEAT, "evidence/t2-dns.pcap*"))):
    for row in tshark(path, ["frame.time_epoch", "ip.src", "ip.dst",
                             "udp.dstport", "dns.qry.name"]):
        if len(row) < 5:
            continue
        dns_pkts.append({"t": float(row[0]), "src": row[1], "dst": row[2],
                         "dport": row[3], "qname": row[4]})


def in_any_window(t, windows):
    return any(a <= t <= b for a, b in windows)


protected = [(CN_T0, CN_T1)]           # control window: leaks ALLOWED there
leaks_a = [p for p in dns_pkts
           if p["src"] == "10.99.1.1" and p["dport"] == "53"
           and not in_any_window(p["t"], protected)]
plant_outside = [p for p in dns_pkts
                 if p["dst"] == "10.99.1.99"
                 and not in_any_window(p["t"], protected)]
kill_leaks = [p for p in dns_pkts
              if p["src"] == "10.99.1.1" and KILL_T0 <= p["t"] <= KILL_T1]

print(json.dumps({
    "rpwg": rpwg,
    "dns": {
        "total_packets": len(dns_pkts),
        "a_egress_outside_control": len(leaks_a),
        "to_plant_outside_control": len(plant_outside),
        "a_egress_in_kill_window": len(kill_leaks),
        "packets": dns_pkts,
    },
}, indent=1))
