#!/usr/bin/env python3
"""Pure-Python LLL + HNP (biased-nonce ECDSA) key recovery, with synthetic self-test.

ECDSA:   s = k^-1 (z + r d)  mod n   =>   k = s^-1 z + s^-1 r d  (mod n)
Let  t_i = r_i s_i^-1 mod n,  u_i = z_i s_i^-1 mod n.  Then  k_i = u_i + t_i d (mod n).
If each k_i < K (top bits zero), the vector (n*k_0,...,n*k_{m-1}, dK, nK) is short in:

  B[i<m] = n^2 * e_i
  B[m]   = [n t_0, ..., n t_{m-1}, K,   0  ]
  B[m+1] = [n u_0, ..., n u_{m-1}, 0,   nK ]

LLL finds it; the row with |last|=nK yields d = row[m]/K.
"""
def lll(B):
    """Cohen's exact integer LLL (Algorithm 2.6.3, delta=3/4). B: list of int rows."""
    # 1-indexed vectors b[1..n]; d[0..n]; lam[i][j] for 1<=j<i<=n.
    n = len(B)
    b = [None] + [list(map(int, row)) for row in B]

    def dot(x, y):
        return sum(p * q for p, q in zip(x, y))

    d = [0] * (n + 1)
    d[0] = 1
    lam = [[0] * (n + 1) for _ in range(n + 1)]
    kmax = 0

    def red(k, l):
        if 2 * abs(lam[k][l]) <= d[l]:
            return
        q = (2 * lam[k][l] + d[l]) // (2 * d[l])  # nearest integer round(lam/d)
        b[k] = [bk - q * bl for bk, bl in zip(b[k], b[l])]
        lam[k][l] -= q * d[l]
        for i in range(1, l):
            lam[k][i] -= q * lam[l][i]

    k = 2
    if n >= 1:
        d[1] = dot(b[1], b[1])
        kmax = 1
    while k <= n:
        if k > kmax:
            kmax = k
            for j in range(1, k + 1):
                u = dot(b[k], b[j])
                for i in range(1, j):
                    u = (d[i] * u - lam[k][i] * lam[j][i]) // d[i - 1]
                if j < k:
                    lam[k][j] = u
                else:
                    d[k] = u
        while True:
            red(k, k - 1)
            if 4 * (d[k] * d[k - 2] + lam[k][k - 1] ** 2) < 3 * d[k - 1] ** 2:
                # swap k, k-1
                lamv = lam[k][k - 1]
                B_ = (d[k - 2] * d[k] + lamv * lamv) // d[k - 1]
                b[k], b[k - 1] = b[k - 1], b[k]
                for j in range(1, k - 1):
                    lam[k][j], lam[k - 1][j] = lam[k - 1][j], lam[k][j]
                for i in range(k + 1, kmax + 1):
                    t = lam[i][k]
                    lam[i][k] = (d[k] * lam[i][k - 1] - lamv * t) // d[k - 1]
                    lam[i][k - 1] = (B_ * t + lamv * lam[i][k]) // d[k]
                d[k - 1] = B_
                if k > 2:
                    k -= 1
            else:
                for l in range(k - 2, 0, -1):
                    red(k, l)
                k += 1
                break
    return [b[i] for i in range(1, n + 1)]


# ---------- HNP solver ----------
def solve_hnp(ts, us, n, K, G=None, order=None, check=None):
    """ts,us: lists mod n. K: bound on k_i. check(d)->bool to confirm. Returns d or None."""
    m = len(ts)
    B = []
    for i in range(m):
        row = [0] * (m + 2)
        row[i] = n * n
        B.append(row)
    B.append([n * ts[i] for i in range(m)] + [K, 0])
    B.append([n * us[i] for i in range(m)] + [0, n * K])
    R = lll(B)
    cands = set()
    for row in R:
        last = row[m + 1]
        dk = row[m]
        for sgn in (1, -1):
            if last == sgn * n * K:
                if dk % K == 0:
                    cands.add((sgn * dk // K) % n)
            # also tolerate the row scaled: try dk/K rounded
        # fallback: try d from dk regardless
        if K and dk % K == 0:
            cands.add((dk // K) % n)
            cands.add((-dk // K) % n)
    for d in cands:
        if d and (check is None or check(d)):
            return d
    return None


# ---------- synthetic self-test on secp256k1 ----------
def _selftest():
    import hashlib, os
    from ecdsa import SECP256k1
    from ecdsa.ecdsa import generator_secp256k1 as Gk
    n = SECP256k1.order
    G = Gk
    d = int.from_bytes(os.urandom(32), "big") % n
    Q = d * G

    def check(dd):
        return (dd * G).x() == Q.x() and (dd * G).y() == Q.y()

    for bias in (16, 8):          # top `bias` bits of k forced to zero
        L = 256 - bias
        K = 1 << L
        m = max(4, (256 // bias) + 4)
        ts, us = [], []
        for i in range(m):
            z = int.from_bytes(hashlib.sha256(os.urandom(16)).digest(), "big")
            k = int.from_bytes(os.urandom(32), "big") % K      # biased: < 2^L
            R = k * G
            r = R.x() % n
            s = (pow(k, -1, n) * (z + r * d)) % n
            ts.append((r * pow(s, -1, n)) % n)
            us.append((z * pow(s, -1, n)) % n)
        got = solve_hnp(ts, us, n, K, check=check)
        print(f"  synthetic bias={bias:2d} bits, m={m}: "
              f"{'RECOVERED' if got == d else 'FAIL'}")
        assert got == d, f"self-test failed at bias={bias}"
    print("  [lattice self-test PASSED]")


if __name__ == "__main__":
    _selftest()
