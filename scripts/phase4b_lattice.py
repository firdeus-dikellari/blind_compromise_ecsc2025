#!/usr/bin/env python3
"""Background HNP sweep at larger dimensions on the full harvest."""
import os
import sys, time, json
import phase4_recover as P
import lattice_hnp as L

recs = P.prep(P.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "harvest.jsonl")))
print(f"[{len(recs)} records]", flush=True)

# (assumed_bias_bits, num_signatures). Ordered fast (small dim) -> slow.
configs = [(12, 26), (11, 28), (10, 32), (9, 34), (8, 37), (7, 42), (6, 48), (5, 56)]
for B, m in configs:
    if m > len(recs):
        continue
    sub = recs[:m]
    K = 1 << (256 - B)
    ts, us = [], []
    for r in sub:
        sinv = pow(r["_s"], -1, P.N)
        ts.append((r["_r"] * sinv) % P.N)
        us.append((r["_z"] * sinv) % P.N)
    t0 = time.time()
    d = L.solve_hnp(ts, us, P.N, K, check=P.check_d)
    dt = time.time() - t0
    print(f"  bias={B:2d} bits  m={m}  dim={m+2}  {dt:6.1f}s  -> {'HIT' if d else 'miss'}",
          flush=True)
    if d:
        why = f"HNP lattice, k<2^{256-B} (top {B} MSBs zero), m={m} signatures"
        print(f"\n*** d = {d:#066x}\n*** {why}", flush=True)
        P.save(d, why)
        sys.exit(0)
print("[all configs exhausted, no key]", flush=True)
sys.exit(2)
