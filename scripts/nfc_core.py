#!/usr/bin/env python3
"""Read-only PC/SC core for the ECSC blind-compromise card.

STRICT SAFETY: this module only ever emits
  - SELECT       (CLA/INS = 00 A4)
  - READ BINARY  (CLA/INS = 00 B0)
No write/update (00 D6), no auth, no proprietary commands. Ever.
"""

import time
from smartcard.System import readers
from smartcard.util import toHexString

# A hard allow-list enforced on every single APDU before transmit.
ALLOWED_INS = {(0x00, 0xA4), (0x00, 0xB0)}

NDEF_APP = bytes.fromhex("00a4040007d2760000850101" + "00")  # SELECT by name (AID)
SEL_CC   = bytes.fromhex("00a4000c02" + "e103")              # SELECT EF CC
SEL_NDEF = bytes.fromhex("00a4000c02" + "e104")              # SELECT EF NDEF
READ_CC  = bytes.fromhex("00b000000f")                       # READ BINARY 15 bytes @0
READ_NLEN= bytes.fromhex("00b0000002")                       # READ BINARY 2 bytes  @0


class Unsafe(Exception):
    pass


class ApduError(Exception):
    pass


def _guard(apdu: bytes):
    if len(apdu) < 2 or (apdu[0], apdu[1]) not in ALLOWED_INS:
        raise Unsafe(f"BLOCKED non-read APDU: {apdu.hex()}")


def contactless_reader():
    cands = [r for r in readers()
             if "ak9567" in str(r).lower() and "contactless" in str(r).lower()]
    if len(cands) != 1:
        raise ApduError(f"expected 1 AK9567 contactless reader, found {len(cands)}: "
                        f"{[str(r) for r in readers()]}")
    return cands[0]


class Session:
    """One PC/SC connection = one powered RF session. log is a list of dicts."""

    def __init__(self, reader, log):
        self.reader = reader
        self.log = log
        self.conn = reader.createConnection()

    def connect(self):
        self.conn.connect()
        atr = bytes(self.conn.getATR())
        self.log.append({"ev": "atr", "atr": atr.hex()})
        return atr

    def disconnect(self):
        try:
            self.conn.disconnect()
        except Exception:
            pass

    def apdu(self, apdu: bytes, label: str, expect_ok=True):
        _guard(apdu)
        data, sw1, sw2 = self.conn.transmit(list(apdu))
        rec = {"ev": "apdu", "label": label, "cmd": apdu.hex(),
               "resp": bytes(data).hex(), "sw": f"{sw1:02X}{sw2:02X}"}
        self.log.append(rec)
        if expect_ok and (sw1, sw2) != (0x90, 0x00):
            raise ApduError(f"{label}: SW={sw1:02X}{sw2:02X} cmd={apdu.hex()}")
        return bytes(data), sw1, sw2

    def read_binary(self, offset: int, length: int, label: str):
        cmd = b"\x00\xb0" + offset.to_bytes(2, "big") + bytes([length])
        return self.apdu(cmd, label)[0]


def read_ndef(sess: Session):
    """Full Type-4 NDEF read sequence. Returns the raw NDEF message bytes."""
    sess.apdu(NDEF_APP, "SELECT NDEF application (AID D2760000850101)")
    # Capability Container
    sess.apdu(SEL_CC, "SELECT EF CC (E103)")
    cc = sess.read_binary(0, 0x0F, "READ CC (15 bytes)")
    # EF NDEF file control TLV lives at cc[7:15]: T=04 L=06 fileid(2) maxsize(2) rd wr
    max_le = min(int.from_bytes(cc[3:5], "big"), 0xFF) if len(cc) >= 5 else 0xFF
    max_le = max(1, max_le)
    # NDEF file
    sess.apdu(SEL_NDEF, "SELECT EF NDEF (E104)")
    nlen = int.from_bytes(sess.read_binary(0, 2, "READ NLEN (2 bytes)"), "big")
    data = bytearray()
    off = 2  # NDEF message begins right after the 2-byte NLEN
    remaining = nlen
    while remaining > 0:
        chunk = min(max_le, remaining)
        data += sess.read_binary(off, chunk, f"READ NDEF @{off} len {chunk}")
        off += chunk
        remaining -= chunk
    return bytes(data), cc, nlen


def parse_uri(ndef: bytes) -> str:
    """Extract the URI string from the first NDEF URI ('U'/0x55) record."""
    PREFIX = ["", "http://www.", "https://www.", "http://", "https://",
              "tel:", "mailto:", "ftp://anonymous:anonymous@", "ftp://ftp.",
              "ftps://", "sftp://", "smb://", "nfs://", "ftp://", "dav://",
              "news:", "telnet://", "imap:", "rtsp://", "urn:", "pop:",
              "sip:", "sips:", "tftp:", "btspp://", "btl2cap://", "btgoep://",
              "tcpobex://", "irdaobex://", "file://", "urn:epc:id:",
              "urn:epc:tag:", "urn:epc:pat:", "urn:epc:raw:", "urn:epc:",
              "urn:nfc:"]
    i = 0
    n = len(ndef)
    while i < n:
        hdr = ndef[i]; i += 1
        tnf = hdr & 0x07
        sr = bool(hdr & 0x10)
        il = bool(hdr & 0x08)
        type_len = ndef[i]; i += 1
        if sr:
            payload_len = ndef[i]; i += 1
        else:
            payload_len = int.from_bytes(ndef[i:i+4], "big"); i += 4
        id_len = 0
        if il:
            id_len = ndef[i]; i += 1
        rtype = ndef[i:i+type_len]; i += type_len
        i += id_len
        payload = ndef[i:i+payload_len]; i += payload_len
        if rtype == b"U" and payload:
            code = payload[0]
            pre = PREFIX[code] if code < len(PREFIX) else ""
            return pre + payload[1:].decode("latin-1")
    raise ApduError("no URI record found in NDEF")
