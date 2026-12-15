# ECSC — `blind-compromise`

Offline solve for the ECSC / CERT-Polska **blind-compromise** challenge: a contactless
(ISO-14443-4 Type-4) NFC card that re-signs an NDEF URL on every tap. The card's ECDSA
signatures leak an **8-bit bias** in their per-signature nonce `k`, which is enough to
recover the private key via a Hidden Number Problem lattice attack — without ever reading
the key off the card.

> **Flag:** `ECSC{sooo_much_out_of_boundslol}`
> The flag *is* the card's ECDSA private key, byte-for-byte.

Full technical walkthrough: **[WRITEUP.md](WRITEUP.md)**.

Prefer to do it by hand with off-the-shelf tools (no scripts)? See **[MANUAL.md](MANUAL.md)**.

## Attack in one paragraph

The card signs `id ‖ counter(4, little-endian)` with ECDSA over **secp256k1**, SHA-256.
Its public key is never exposed, so it's first reconstructed *blind* by intersecting
ECDSA public-key-recovery candidates across many signatures. The per-signature nonce `k`
is generated with its top 8 bits forced to zero (`k < 2²⁴⁸`), so each signature is a noisy
linear equation `k ≡ z·s⁻¹ + r·s⁻¹·d (mod n)` in the unknown key `d`. Feed ~50 of them
into a recentered Nguyen–Shparlinski HNP lattice, reduce (LLL/BKZ via `fpylll`), and `d`
drops out. Verified: `d·G` reproduces the recovered public key and every captured
signature verifies under it.

## Layout

```
WRITEUP.md              step-by-step writeup with the crypto reasoning
requirements.txt        pyscard, ecdsa, fpylll, cysignals
scripts/
  phase1_enumerate.py   read-only APDU enumeration (SELECT / READ BINARY only)
  phase2_harvest.py     harvest (counter, r, s) triples to data/harvest.jsonl
  phase3_format.py      blind message-format + public-key recovery (intersection)
  phase4_recover.py     attack ladder: reuse / counter / polynomial / LCG / HNP
  lattice_hnp.py        pure-Python LLL + synthetic self-test
  phase4c_bkz.py        fpylll LLL/BKZ HNP solver (the one that recovered d)
  phase5_forge.py       forge an out-of-range URL, verify offline under Q
data/
  harvest.jsonl         2000 captured signatures (counters 73..2072)
  recovered_key.json    recovered d, public key Q, method
  forged.json           forged URLs + verification results
  phase1_log.json       full APDU trace / ATR / NDEF
```

## Reproduce (offline, from captured data)

```bash
python -m venv venv && . venv/bin/activate
pip install -r requirements.txt          # fpylll/cysignals ship manylinux wheels

python scripts/phase3_format.py  data/harvest.jsonl   # confirm curve/format, recover Q
python scripts/phase4c_bkz.py                          # recover d  (bias=8, ~52 sigs)
python scripts/phase5_forge.py                         # forge + verify under Q
```

Phases 1–2 (`phase1_enumerate.py`, `phase2_harvest.py`) require the physical card and a
PC/SC reader; they only ever send `00 A4` (SELECT) and `00 B0` (READ BINARY) — the card is
never modified.

## Why it broke

ECDSA's security rests entirely on the nonce `k` being uniform and secret. Leaking even a
handful of high bits turns each signature into a solvable linear equation in the key — a
lattice converts a few dozen of them into `d`. The device looked perfectly healthy
(signatures verify, counter advances, no secret transmitted) while silently bleeding its
private key through a biased RNG. That gap — sound-looking outputs, compromised secret — is
the "blind compromise."
