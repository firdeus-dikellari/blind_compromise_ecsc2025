#!/usr/bin/env python3
"""Phase 2 probe: determine what advances the nonce counter.
   (a) repeated NDEF read within ONE connection (re-SELECT app each time)
   (b) disconnect()+connect() between reads (re-power RF field)
"""
import sys
from urllib.parse import urlparse, parse_qs
import nfc_core as nc


def nonce_of(url):
    q = parse_qs(urlparse(url).query)
    hexle = q["nonce"][0]
    b = bytes.fromhex(hexle)
    return hexle, int.from_bytes(b, "little")


def one_read(reader):
    log = []
    sess = nc.Session(reader, log)
    sess.connect()
    try:
        ndef, _, _ = nc.read_ndef(sess)
    finally:
        sess.disconnect()
    return nc.parse_uri(ndef)


def main():
    reader = nc.contactless_reader()
    print("== (a) repeated read within ONE connection ==")
    log = []
    sess = nc.Session(reader, log)
    sess.connect()
    try:
        for i in range(4):
            ndef, _, _ = nc.read_ndef(sess)
            hx, n = nonce_of(nc.parse_uri(ndef))
            print(f"   read #{i}: nonce={hx} ({n})")
    finally:
        sess.disconnect()

    print("== (b) disconnect()+connect() between reads ==")
    for i in range(4):
        hx, n = nonce_of(one_read(reader))
        print(f"   session #{i}: nonce={hx} ({n})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
