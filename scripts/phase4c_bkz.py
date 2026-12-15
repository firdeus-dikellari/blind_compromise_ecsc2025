#!/usr/bin/env python3
"""Phase 4c: small-bias ECDSA nonce-leak (HNP) key recovery using fpylll BKZ.

k_i = u_i + t_i*d (mod n), with the top B bits of k_i assumed zero => k_i < K=2^(256-B).
Recentered Nguyen-Shparlinski embedding, reduced with LLL then BKZ (growing block size).
Self-checks every candidate d against the Phase-3 public key Q. secp256k1.
"""
import os
import sys, time, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import phase4_recover as P
from fpylll import IntegerMatrix, LLL, BKZ, GSO

N = P.N


def build(ts, us, K):
    """Recentered lattice, dim m+2. Target ~ (n*a_i, d*K, n*K)."""
    m = len(ts)
    half = K // 2
    cs = [(u - half) % N for u in us]          # recenter: k_i - K/2
    B = IntegerMatrix(m + 2, m + 2)
    for i in range(m):
        B[i, i] = N * N
    for i in range(m):
        B[m, i] = N * ts[i]
        B[m + 1, i] = N * cs[i]
    B[m, m] = K
    B[m + 1, m + 1] = N * K
    return B, m


def extract(B, m, K, check):
    half = K // 2
    for row in range(B.nrows):
        last = B[row, m + 1]
        dk = B[row, m]
        for val in (last, -last):
            if val == N * K and dk % K == 0:
                for d in ((dk // K) % N, (-dk // K) % N):
                    if d and check(d):
                        return d
        # tolerant: treat dk/K (rounded) as candidate regardless of sign bookkeeping
        if K:
            for approx in (dk // K, -dk // K, (dk // K) + 1, (dk // K) - 1):
                d = approx % N
                if d and check(d):
                    return d
    return None


def solve(ts, us, K, block_sizes=(2, 20, 30, 40, 50)):
    B, m = build(ts, us, K)
    LLL.reduction(B)
    d = extract(B, m, K, P.check_d)
    if d:
        return d, "LLL"
    for bs in block_sizes:
        if bs < 2:
            continue
        par = BKZ.Param(bs, flags=BKZ.AUTO_ABORT | BKZ.GH_BND, max_loops=8)
        BKZ.reduction(B, par)
        d = extract(B, m, K, P.check_d)
        if d:
            return d, f"BKZ-{bs}"
    return None, None


def main():
    recs = P.prep(P.load(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "harvest.jsonl")))
    print(f"[{len(recs)} records; target Q {P.Q_COMPRESSED}]", flush=True)
    T, U = [], []
    for r in recs:
        sinv = pow(r["_s"], -1, N)
        T.append((r["_r"] * sinv) % N)
        U.append((r["_z"] * sinv) % N)

    # (bias_bits, num_sigs). More sigs needed as bias shrinks.
    configs = [(12, 40), (10, 44), (8, 52), (7, 60), (6, 70),
               (5, 84), (4, 100), (3, 130), (2, 180), (1, 260)]
    for Bbits, m in configs:
        if m > len(T):
            m = len(T)
        K = 1 << (256 - Bbits)
        t0 = time.time()
        d, how = solve(T[:m], U[:m], K)
        dt = time.time() - t0
        print(f"  bias={Bbits:2d} bits  m={m:3d}  dim={m+2:3d}  {dt:6.1f}s  "
              f"-> {('HIT via '+how) if d else 'miss'}", flush=True)
        if d:
            why = f"HNP + fpylll BKZ ({how}); nonce top {Bbits} bits zero, m={m} signatures"
            print(f"\n*** d = {d:#066x}\n*** {why}", flush=True)
            return P.save(d, why)
    print("[no key across bias sweep]", flush=True)
    return 2


if __name__ == "__main__":
    sys.exit(main())
