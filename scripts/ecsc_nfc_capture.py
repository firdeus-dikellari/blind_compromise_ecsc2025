#!/usr/bin/env python3
"""Capture public NFC data from an AK9567 contactless reader over PC/SC."""

import argparse
import json


STORAGE_ATR_MARKER = bytes.fromhex("4f 0c a0 00 00 03 06")
ULTRALIGHT_CARD_NAMES = {0x0003, 0x003A, 0x003D}
NDEF_APPLICATION = bytes.fromhex("00 a4 04 00 07 d2760000850101")
NDEF_CAPABILITY_FILE = bytes.fromhex("e103")


class CaptureError(Exception):
    pass


def exchange(connection, command, label, length=0):
    data, sw1, sw2 = connection.transmit(list(command))
    if (sw1, sw2) != (0x90, 0x00):
        raise CaptureError(f"{label} returned {sw1:02X}{sw2:02X}")
    if length and len(data) != length:
        raise CaptureError(f"{label} returned {len(data)} of {length} bytes")
    return bytes(data)


def capture_type2(connection, report):
    def read_page(page):
        return exchange(connection, bytes((0xFF, 0xB0, 0, page, 4)), f"Read page {page}", 4)

    cc = read_page(3)
    report["capability_container_hex"] = cc.hex()
    if cc[0] != 0xE1 or cc[1] >> 4 != 1 or cc[3] >> 4 != 0:
        raise CaptureError("Page 3 did not advertise a publicly readable Type 2 data area")
    last_page = 3 + 2 * cc[2]
    if not 4 <= last_page <= 255:
        raise CaptureError("The advertised size is outside the supported Type 2 page range")

    data = bytearray()
    try:
        for page in range(4, last_page + 1):
            data.extend(read_page(page))
    finally:
        report["user_memory_from_page_4_hex"] = data.hex()


def capture_type4(connection, report):
    def select_file(file_id):
        exchange(connection, bytes.fromhex("00 a4 00 0c 02") + file_id, f"Select file {file_id.hex()}")

    def read_binary(offset, length):
        command = b"\x00\xb0" + offset.to_bytes(2, "big") + bytes([length])
        return exchange(connection, command, f"Read file at offset {offset}", length)

    exchange(connection, NDEF_APPLICATION, "Select public NDEF application")
    select_file(NDEF_CAPABILITY_FILE)
    cc = read_binary(0, 15)
    report["capability_header_hex"] = cc.hex()
    if int.from_bytes(cc[:2], "big") < 15 or cc[7:9] != b"\x04\x06" or cc[13] != 0:
        raise CaptureError("The first file descriptor is outside the supported public Type 4 layout")

    chunk_size = min(int.from_bytes(cc[3:5], "big"), 58)
    if chunk_size < 2:
        raise CaptureError("Invalid maximum read size advertised by the tag")
    select_file(cc[9:11])
    length = int.from_bytes(read_binary(0, 2), "big")
    if length + 2 > min(int.from_bytes(cc[11:13], "big"), 0x8000):
        raise CaptureError("The message length exceeds the supported NDEF file size")

    data = bytearray()
    try:
        for offset in range(0, length, chunk_size):
            data.extend(read_binary(offset + 2, min(chunk_size, length - offset)))
    finally:
        report["ndef_hex"] = data.hex()


def capture(reader, report, identify_only):
    connection = reader.createConnection()
    connection.connect()
    try:
        atr = bytes(connection.getATR())
        report["atr_hex"] = atr.hex()
        if identify_only:
            return
        _, marker, storage_info = atr.partition(STORAGE_ATR_MARKER)
        if marker:
            name = int.from_bytes(storage_info[1:3], "big")
            if len(storage_info) < 3 or name not in ULTRALIGHT_CARD_NAMES:
                raise CaptureError("PC/SC reported a storage card outside the supported Type 2 family")
            report["tag_type"] = 2
            capture_type2(connection, report)
        else:
            # Probe only the standardized public NDEF application on this interface.
            capture_type4(connection, report)
            report["tag_type"] = 4
    finally:
        connection.disconnect()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identify", action="store_true", help="Capture the PC/SC ATR only")
    options = parser.parse_args()
    report = {}
    try:
        from smartcard.System import readers

        available = readers()
        report["readers"] = [str(reader) for reader in available]
        matches = [reader for reader in available if all(term in str(reader).lower()
                   for term in ("ak9567", "contactless"))]
        if len(matches) != 1:
            raise CaptureError(f"Expected one AK9567 contactless interface, found {len(matches)}")
        report["reader"] = str(matches[0])
        capture(matches[0], report, options.identify)
    except Exception as error:
        report["error"] = f"{type(error).__name__}: {error}"
    print(json.dumps(report, indent=2))
    return int("error" in report)


if __name__ == "__main__":
    raise SystemExit(main())
