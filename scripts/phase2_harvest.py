#!/usr/bin/env python3
"""Phase 2: harvest (nonce, r, s) triples, read-only. Writes harvest.jsonl."""
import os
import json
import sys
import time
from urllib.parse import urlparse, parse_qs
import nfc_core as nc

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "harvest.jsonl")


def der_rs(sig_hex):
    """Parse DER ECDSA-Sig-Value (SEQ { INTEGER r, INTEGER s }) -> (r_hex, s_hex)."""
    b = bytes.fromhex(sig_hex)
    i = 0
    assert b[i] == 0x30, "no SEQUENCE"
    i += 1
    seqlen = b[i]; i += 1
    if seqlen & 0x80:
        n = seqlen & 0x7F
        seqlen = int.from_bytes(b[i:i+n], "big"); i += n
    out = []
    for _ in range(2):
        assert b[i] == 0x02, "no INTEGER"
        i += 1
        ln = b[i]; i += 1
        val = b[i:i+ln]; i += ln
        out.append(int.from_bytes(val, "big"))
    r, s = out
    return f"{r:064x}", f"{s:064x}", r, s


def fields(url):
    q = parse_qs(urlparse(url).query)
    idv = q["id"][0]
    nhex = q["nonce"][0]
    nint = int.from_bytes(bytes.fromhex(nhex), "little")
    sig = q["sig"][0]
    return idv, nhex, nint, sig


def main():
    target = int(sys.argv[1]) if len(sys.argv) > 1 else 2500
    reader = nc.contactless_reader()
    log = []
    sess = nc.Session(reader, log)
    sess.connect()

    count = 0
    last_nonce = None
    t0 = time.time()
    seen_r = {}
    reuse_hits = []
    with open(OUT, "w") as f:
        try:
            while count < target:
                ndef, _, _ = nc.read_ndef(sess)  # full chain; SELECT app advances nonce
                url = nc.parse_uri(ndef)
                idv, nhex, nint, sig = fields(url)
                r_hex, s_hex, r, s = der_rs(sig)
                rec = {"nonce_hex": nhex, "nonce_int": nint,
                       "id": idv, "r_hex": r_hex, "s_hex": s_hex,
                       "sig_der": sig, "ndef_hex": ndef.hex()}
                f.write(json.dumps(rec) + "\n")
                count += 1
                if r_hex in seen_r and seen_r[r_hex] != nhex:
                    reuse_hits.append((seen_r[r_hex], nhex, r_hex))
                seen_r.setdefault(r_hex, nhex)
                if last_nonce is not None and nint <= last_nonce:
                    print(f"[stop] counter did not advance: {last_nonce} -> {nint}")
                    break
                last_nonce = nint
                if count % 50 == 0:
                    rate = count / (time.time() - t0)
                    print(f"  {count} reads, nonce={nint}, {rate:.1f}/s, "
                          f"r-reuse={len(reuse_hits)}")
        except KeyboardInterrupt:
            print("[interrupted]")
        finally:
            sess.disconnect()

    print(f"\n[done] {count} records -> {OUT}")
    print(f"[r-reuse across different nonces]: {len(reuse_hits)}")
    for a, b, rr in reuse_hits[:10]:
        print(f"   nonce {a} and {b} share r={rr}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
