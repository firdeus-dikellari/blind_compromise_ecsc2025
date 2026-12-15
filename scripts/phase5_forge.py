#!/usr/bin/env python3
"""Phase 5: forge a validly-signed verify URL for a counter the card can't emit.
Also re-verifies a captured card signature under Q (sanity / writeup evidence)."""
import os
import hashlib
import json
import sys
from ecdsa import SigningKey, VerifyingKey, SECP256k1
from ecdsa.util import sigencode_der, sigdecode_der

N = SECP256k1.order
ID = bytes.fromhex("A4F35C92")
BASE = "https://blind-compromise.ecsc-task.pl/verify"


def msg(nonce_int):
    return ID + nonce_int.to_bytes(4, "little")


def main():
    key = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "recovered_key.json")))
    d = int(key["d_hex"], 16)
    sk = SigningKey.from_secret_exponent(d, curve=SECP256k1)
    vk = sk.get_verifying_key()
    print(f"[d] {key['d_hex']}")
    print(f"[Q] {vk.to_string('compressed').hex()}  (method: {key['method']})")

    # Sanity: re-verify a captured card signature under Q.
    rec = None
    for line in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "harvest.jsonl")):
        if line.strip():
            rec = json.loads(line); break
    z = hashlib.sha256(msg(rec["nonce_int"])).digest()
    ok_cap = vk.verify_digest(bytes.fromhex(rec["sig_der"]), z, sigdecode=sigdecode_der)
    print(f"\n[captured sig] counter={rec['nonce_int']} sig={rec['sig_der']}")
    print(f"[captured sig verifies under recovered Q] {ok_cap}")

    # Forge: counters the monotonic card would never emit (it started at 1, only increments).
    forge_nonces = {"zero (below first-ever counter 1)": 0,
                    "max uint32": 0xFFFFFFFF,
                    "0xDEADBEEF sentinel": 0xDEADBEEF}
    out = {"d_hex": key["d_hex"], "Q_compressed": vk.to_string("compressed").hex(),
           "captured_sample": {"counter": rec["nonce_int"], "sig_der": rec["sig_der"],
                               "verifies": bool(ok_cap)},
           "forged": []}
    print("\n=== FORGED LINKS (offline-verified under recovered Q) ===")
    for label, nce in forge_nonces.items():
        sig = sk.sign_digest_deterministic(hashlib.sha256(msg(nce)).digest(),
                                           sigencode=sigencode_der, hashfunc=hashlib.sha256)
        sig_hex = sig.hex().upper()
        ok = vk.verify_digest(sig, hashlib.sha256(msg(nce)).digest(), sigdecode=sigdecode_der)
        nonce_field = nce.to_bytes(4, "little").hex().upper()
        url = f"{BASE}?id=A4F35C92&nonce={nonce_field}&sig={sig_hex}"
        print(f"\n# {label}")
        print(f"  verified={ok}")
        print(f"  {url}")
        out["forged"].append({"label": label, "nonce_int": nce,
                              "nonce_field": nonce_field, "sig_der": sig_hex,
                              "url": url, "verified": bool(ok)})
    json.dump(out, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "forged.json"), "w"), indent=2)
    print("\n[saved] data/forged.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
