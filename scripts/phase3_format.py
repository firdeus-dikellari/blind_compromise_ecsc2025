#!/usr/bin/env python3
"""Phase 3: discover the signed-message format AND recover the public key Q.

For each hypothesis (preimage format x hash x curve) we use ECDSA public-key
recovery on several records and INTERSECT the candidate public keys. The true
Q is the one point consistent with every record -> that simultaneously confirms
the message encoding, the hash, the curve, and hands us Q. No private key needed.
"""
import os
import hashlib
import json
import sys
from ecdsa import NIST256p, SECP256k1, VerifyingKey
from ecdsa.util import sigdecode_der

CURVES = {"P256": NIST256p, "secp256k1": SECP256k1}


def load(path, k=8):
    recs = []
    with open(path) as f:
        for line in f:
            recs.append(json.loads(line))
    # spread picks across the range, not just the first k
    if len(recs) <= k:
        return recs
    step = len(recs) // k
    return [recs[i * step] for i in range(k)]


def preimages(rec):
    idv = rec["id"]                      # "A4F35C92"
    n = rec["nonce_int"]
    le = rec["nonce_hex"].upper()        # e.g. "01000000" (LE bytes, as in URL)
    idb = bytes.fromhex(idv)             # A4 F3 5C 92
    out = {
        "id4||nonce4LE":      idb + n.to_bytes(4, "little"),
        "id4||nonce4BE":      idb + n.to_bytes(4, "big"),
        "nonce4LE":           n.to_bytes(4, "little"),
        "nonce4BE":           n.to_bytes(4, "big"),
        "ascii:id+%08X":      (idv + "%08X" % n).encode(),
        "ascii:id+%08x":      (idv + "%08x" % n).encode(),
        "ascii:id+LEhex":     (idv + le).encode(),
        "ascii:id=&nonce=":   f"id={idv}&nonce={le}".encode(),
        "ascii:path?query":   f"/verify?id={idv}&nonce={le}".encode(),
        "ascii:full_url":     f"https://blind-compromise.ecsc-task.pl/verify?id={idv}&nonce={le}".encode(),
        "ascii:nonceLE_only": le.encode(),
    }
    return out


HASHES = {
    "sha256": lambda b: hashlib.sha256(b).digest(),
    "sha1":   lambda b: hashlib.sha1(b).digest(),
    "raw":    lambda b: b,
}


def candidates(sig_der_hex, digest, curve):
    sig = bytes.fromhex(sig_der_hex)
    try:
        vks = VerifyingKey.from_public_key_recovery_with_digest(
            sig, digest, curve, hashfunc=hashlib.sha256, sigdecode=sigdecode_der)
    except Exception:
        return set()
    return {vk.to_string("compressed").hex() for vk in vks}


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "harvest.jsonl")
    recs = load(path, k=8)
    print(f"[using {len(recs)} records from {path}]\n")
    hits = []
    for cname, curve in CURVES.items():
        for fname in preimages(recs[0]).keys():
            for hname, hfn in HASHES.items():
                inter = None
                for rec in recs:
                    pre = preimages(rec)[fname]
                    dg = hfn(pre)
                    cand = candidates(rec["sig_der"], dg, curve)
                    inter = cand if inter is None else (inter & cand)
                    if not inter:
                        break
                if inter:
                    for q in inter:
                        hits.append((cname, fname, hname, q))
                        print(f"  HIT  curve={cname:10} fmt={fname:20} hash={hname:7} Q={q}")
    if not hits:
        print("  no consistent public key under any hypothesis "
              "(need more formats, or sigs are not plain ECDSA(H(m)))")
    else:
        print(f"\n[confirmed message format(s): {len(hits)}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
