#!/usr/bin/env python3
"""Phase 1: read-only enumeration of the ECSC card. Reproduce the known URL."""
import os
import json
import re
import sys
from urllib.parse import urlparse, parse_qs

import nfc_core as nc

EXPECTED_URL = ("https://blind-compromise.ecsc-task.pl/verify"
                "?id=A4F35C92&nonce=01000000&sig=")


def main():
    log = []
    reader = nc.contactless_reader()
    print(f"[reader] {reader}")
    sess = nc.Session(reader, log)
    atr = sess.connect()
    print(f"[atr]    {atr.hex()}")
    try:
        ndef, cc, nlen = nc.read_ndef(sess)
    finally:
        sess.disconnect()

    url = nc.parse_uri(ndef)
    print(f"[cc]     {cc.hex()}")
    print(f"[nlen]   {nlen}")
    print(f"[ndef]   {ndef.hex()}")
    print(f"[url]    {url}")

    # Parse query fields
    q = parse_qs(urlparse(url).query)
    print(f"[id]     {q.get('id')}")
    print(f"[nonce]  {q.get('nonce')}")
    sig = q.get('sig', [''])[0]
    print(f"[sig]    {sig}")

    ok = url.startswith(EXPECTED_URL)
    print(f"\n[check]  URL matches expected prefix: {ok}")

    # dump the full APDU/SW log
    print("\n=== APDU TRACE ===")
    for rec in log:
        if rec["ev"] == "atr":
            print(f"  ATR  {rec['atr']}")
        else:
            print(f"  >> {rec['cmd']}")
            print(f"  << {rec['resp']}  SW={rec['sw']}   ({rec['label']})")

    # save
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "phase1_log.json"), "w") as f:
        json.dump({"atr": atr.hex(), "cc": cc.hex(), "nlen": nlen,
                   "ndef_hex": ndef.hex(), "url": url, "trace": log}, f, indent=2)
    print("\n[saved] data/phase1_log.json")
    return 0 if ok else 2


if __name__ == "__main__":
    sys.exit(main())
