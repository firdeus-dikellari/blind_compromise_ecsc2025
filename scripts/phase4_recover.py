#!/usr/bin/env python3
"""Phase 4: recover the private key d (secp256k1, msg=id||nonceLE, SHA-256).
Escalating: (0) k==counter-family, (1) repeated-r nonce reuse, (2) HNP lattice sweep.
Self-check every candidate against the public key Q recovered in Phase 3."""
import os
import hashlib
import json
import sys
from ecdsa import SECP256k1
from ecdsa.ecdsa import generator_secp256k1 as G
import lattice_hnp as L

N = SECP256k1.order
ID = bytes.fromhex("A4F35C92")
Q_COMPRESSED = "03bf8752457d25596094f93e0c24977dac325b668aac0cb43be1a5b5a17e73fc59"


def load(path):
    recs = []
    with open(path) as f:
        for line in f:
            if line.strip():
                recs.append(json.loads(line))
    recs.sort(key=lambda r: r["nonce_int"])
    return recs


def msg_hash(nonce_int):
    m = ID + nonce_int.to_bytes(4, "little")
    return int.from_bytes(hashlib.sha256(m).digest(), "big")


def Qpoint():
    from ecdsa import VerifyingKey
    vk = VerifyingKey.from_string(bytes.fromhex(Q_COMPRESSED), curve=SECP256k1)
    return vk.pubkey.point


QP = Qpoint()


def check_d(d):
    if not (0 < d < N):
        return False
    P = d * G
    return P.x() == QP.x() and P.y() == QP.y()


def prep(recs):
    for r in recs:
        r["_z"] = msg_hash(r["nonce_int"])
        r["_r"] = int(r["r_hex"], 16)
        r["_s"] = int(r["s_hex"], 16)
    return recs


def attack_k_equals_counter(recs):
    """Test the hypothesis that the per-sig nonce k is the (known) counter itself,
    or a simple offset of it: d = (s*k - z) * r^-1 mod n."""
    tested = []
    for off in range(-2, 3):
        r0 = recs[0]
        k = (r0["nonce_int"] + off) % N
        if k == 0:
            continue
        try:
            d = ((r0["_s"] * k - r0["_z"]) * pow(r0["_r"], -1, N)) % N
        except ValueError:
            continue
        tested.append(f"k=counter{off:+d}")
        if check_d(d):
            return d, f"k == counter{off:+d}"
    return None, None


def attack_repeated_r(recs):
    seen = {}
    for r in recs:
        if r["_r"] in seen:
            a, b = seen[r["_r"]], r
            if a["_s"] != b["_s"] or a["_z"] != b["_z"]:
                # k = (z1 - z2)/(s1 - s2); d = (s1*k - z1)/r
                num = (a["_z"] - b["_z"]) % N
                den = (a["_s"] - b["_s"]) % N
                k = (num * pow(den, -1, N)) % N
                d = ((a["_s"] * k - a["_z"]) * pow(a["_r"], -1, N)) % N
                if check_d(d):
                    return d, f"nonce reuse: r shared by counters {a['nonce_int']},{b['nonce_int']}"
        seen[r["_r"]] = r
    return None, None


def _solve_mod(A, b, p):
    """Solve A x = b over GF(p) (p prime). A: list of rows, square. Returns x or None."""
    n = len(A)
    M = [[x % p for x in A[i]] + [b[i] % p] for i in range(n)]
    for col in range(n):
        piv = next((r for r in range(col, n) if M[r][col] % p), None)
        if piv is None:
            return None
        M[col], M[piv] = M[piv], M[col]
        inv = pow(M[col][col], -1, p)
        M[col] = [(v * inv) % p for v in M[col]]
        for r in range(n):
            if r != col and M[r][col]:
                f = M[r][col]
                M[r] = [(a - f * c) % p for a, c in zip(M[r], M[col])]
    return [M[i][n] for i in range(n)]


def attack_poly_nonce(recs, max_deg=4):
    """Hypothesis: k_i = sum_j a_j * counter_i^j  (nonce predictable from counter).
    Then  sum_j (s_i c_i^j) a_j - r_i d = z_i  (mod n): linear in (a_0..a_deg, d)."""
    for deg in range(0, max_deg + 1):
        unk = deg + 2                       # a_0..a_deg  plus d
        if len(recs) < unk + 2:
            continue
        # use well-separated records for a non-degenerate system
        idx = [int(i * (len(recs) - 1) / (unk - 1)) for i in range(unk)]
        rows, rhs = [], []
        for i in idx:
            r = recs[i]; c = r["nonce_int"]
            row = [(r["_s"] * pow(c, j, N)) % N for j in range(deg + 1)] + [(-r["_r"]) % N]
            rows.append(row); rhs.append(r["_z"] % N)
        sol = _solve_mod(rows, rhs, N)
        if sol is None:
            continue
        d = sol[-1] % N
        if check_d(d):
            coeffs = [hex(a) for a in sol[:-1]]
            return d, f"nonce is degree-{deg} polynomial in counter; a={coeffs}"
    return None, None


def attack_hnp(recs, biases, dim_cap=26):
    for B in biases:
        m = min(dim_cap - 2, (256 + B - 1) // B + 3)
        if m < 2:
            m = 2
        sub = recs[:m]
        K = 1 << (256 - B)
        ts, us = [], []
        for r in sub:
            sinv = pow(r["_s"], -1, N)
            ts.append((r["_r"] * sinv) % N)
            us.append((r["_z"] * sinv) % N)
        d = L.solve_hnp(ts, us, N, K, check=check_d)
        print(f"   HNP assume top {B:3d} bits zero (K=2^{256-B}), m={m}, dim={m+2}: "
              f"{'HIT' if d else 'miss'}")
        if d:
            return d, f"HNP lattice, k<2^{256-B} (top {B} bits zero), m={m} signatures"
    return None, None


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "harvest.jsonl")
    recs = prep(load(path))
    print(f"[loaded {len(recs)} records, counters {recs[0]['nonce_int']}..{recs[-1]['nonce_int']}]")
    print(f"[target Q] {Q_COMPRESSED}\n")

    for name, fn in [("k==counter family", attack_k_equals_counter),
                     ("repeated-r nonce reuse", attack_repeated_r),
                     ("nonce = polynomial(counter)", attack_poly_nonce)]:
        d, why = fn(recs)
        print(f"[{name}] {'FOUND' if d else 'no'}")
        if d:
            print(f"\n*** d = {d:#066x}\n*** via {why}")
            return save(d, why)

    print("[HNP lattice sweep]")
    biases = [160, 128, 96, 64, 48, 40, 32, 28, 24, 20, 18, 16, 14, 12, 11, 10]
    d, why = attack_hnp(recs, biases)
    if d:
        print(f"\n*** d = {d:#066x}\n*** via {why}")
        return save(d, why)
    print("\n[no key recovered with pure-Python LLL feasible range] "
          "If the bias is <~10 bits, we need fpylll/BKZ (would require system libs).")
    return 2


def save(d, why):
    from ecdsa import SigningKey
    sk = SigningKey.from_secret_exponent(d, curve=SECP256k1)
    vk = sk.get_verifying_key()
    out = {"d_hex": f"{d:064x}", "d_int": str(d),
           "Q_compressed": vk.to_string("compressed").hex(),
           "Q_uncompressed": vk.to_string("uncompressed").hex(),
           "method": why}
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "recovered_key.json"), "w") as f:
        json.dump(out, f, indent=2)
    match = out["Q_compressed"] == Q_COMPRESSED
    print(f"[Q from recovered d] {out['Q_compressed']}")
    print(f"[matches Phase-3 Q ] {match}")
    print("[saved] data/recovered_key.json")
    return 0 if match else 3


if __name__ == "__main__":
    sys.exit(main())
