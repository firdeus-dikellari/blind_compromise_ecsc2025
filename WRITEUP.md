# blind-compromise — ECSC / CERT-Polska

**Author:** DK725 · **Category:** crypto / hardware (contactless NFC card) · solved offline, read-only.

**Flag:** `ECSC{sooo_much_out_of_boundslol}`

The flag *is* the card's ECDSA private key, byte-for-byte. Recovering the key was the challenge; the author stashed the flag inside it.

---

## 0. TL;DR

The card is an ISO-14443-4 Type-4 tag exposing an NDEF URL that it **re-signs on every tap** with a monotonic counter. The signature is ECDSA over **secp256k1** (not P-256 — that was the red herring in the brief), message `id‖counter`, SHA-256. The per-signature ECDSA nonce `k` is generated with its **top 8 bits forced to zero** — `k < 2^248` instead of `k < n`. That's a textbook Hidden Number Problem leak. Harvest enough signatures, build an HNP lattice, reduce it, and the private key drops out. "Blind compromise" = you reconstruct a secret you never get to see, purely from its outputs. "sooo much out of bounds" = the nonce lives far outside its proper range.

Recovered:

```
d (hex) = 454353437b736f6f6f5f6d7563685f6f75745f6f665f626f756e64736c6f6c7d
d (ascii) = ECSC{sooo_much_out_of_boundslol}
Q (compressed) = 03bf8752457d25596094f93e0c24977dac325b668aac0cb43be1a5b5a17e73fc59
```

Self-check: `d·G` reproduces `Q` exactly, and every captured signature verifies under `Q`.

---

## 1. Rules of engagement

My hardware, my card, defunct challenge, authorized. Hard constraint I held throughout: **the card was never modified.** Only two APDU classes ever left the reader — `00 A4` (SELECT) and `00 B0` (READ BINARY). No `D6`/WRITE, no PWD_AUTH, no key change. Everything below is reproducible read-only. All work stayed local; nothing was exfiltrated.

---

## 2. Phase 1 — Enumerate (confirmed empirically)

Reader: Alcor Link AK9567 contactless, PC/SC. ATR `3b8c80019067464a010088060000000079`.

Exact APDU trace (every SW = `9000`):

| Step | C-APDU | Response |
|---|---|---|
| SELECT NDEF app (AID D2760000850101) | `00 A4 04 00 07 D2760000850101 00` | — |
| SELECT EF CC (E103) | `00 A4 00 0C 02 E103` | — |
| READ CC (15) | `00 B0 00 00 0F` | `000f20008000800406e10401000000` |
| SELECT EF NDEF (E104) | `00 A4 00 0C 02 E104` | — |
| READ NLEN (2) | `00 B0 00 00 02` | `00E2` (226) |
| READ NDEF payload | `00 B0 00 02 80`, then `00 B0 00 82 62` | NDEF record |

CC parses to NDEF file `E104`, max read 0x80. The NDEF record is a single URI (type `U`, prefix byte `0x00` = no abbreviation):

```
https://blind-compromise.ecsc-task.pl/verify?id=A4F35C92&nonce=<counter4LE>&sig=<DER>
```

Reproduced the brief's URL on the first read. **Confirmed:** the `nonce` field is a 4-byte little-endian counter; `sig` is DER-encoded ECDSA `SEQ{INTEGER r, INTEGER s}`.

## 3. Phase 2 — Harvest (read-only)

What advances the counter: **re-running the full read chain** (the `SELECT NDEF application` step is what ticks it). I didn't even need `disconnect()`/`connect()`. Each iteration = SELECT app → SELECT NDEF → READ, parse URL, DER-decode to `(r, s)`, append one JSON line.

Collected **2000 signatures**, counters **73 → 2072**, monotonic +1, no gaps. Stored to `~/ecsc-blind/harvest.jsonl` as `{nonce_hex, nonce_int, id, r_hex, s_hex, sig_der, ndef_hex}`. **Zero repeated `r`** across all 2000 — so no cheap nonce-reuse kill. The hint in the brief to pull "several hundred to a few thousand" was the tell: you only need volume like that for a *statistical/lattice* nonce attack.

## 4. Phase 3 — Message format + public key, recovered blind

Chicken-and-egg: to attack the nonce I need the signed digest `z`, which needs the exact message encoding; and to *confirm* an encoding I'd normally need the public key — which the card never hands out. Resolved both at once with **ECDSA public-key recovery + intersection**:

For each hypothesis (curve × preimage format × hash), ECDSA pubkey-recovery yields ≤2 candidate public keys per signature. The *true* `Q` is the one point common to **every** record. Intersect across 8 well-separated records: a wrong hypothesis collapses to the empty set; the right one leaves exactly one `Q`.

Exactly one hypothesis survived, and it's **self-verifying** (no private key needed):

- **Curve: secp256k1** — the brief's "P-256, keep secp256k1 as fallback" was backwards; the fallback is the real curve.
- **Message: `id_bytes(4) ‖ counter(4, little-endian)`**, e.g. `A4F35C92` ‖ `49000000`.
- **Hash: SHA-256.**
- **Q = `03bf8752457d25596094f93e0c24977dac325b668aac0cb43be1a5b5a17e73fc59`**

That's the "blind" part already done: the card's public key, reconstructed from signatures alone. But forging needs `d`, so on to the real work.

## 5. Phase 4 — Private-key recovery

ECDSA signing: `s = k⁻¹(z + r·d) mod n`. Rearranged, with `t = r·s⁻¹` and `u = z·s⁻¹` (both known per signature):

```
k ≡ u + t·d   (mod n)
```

If every `k` were uniform in `[1, n)`, this is `d` hidden behind one-time pads — unrecoverable. The attack exists only if `k` is **constrained**. I ran the ladder cheapest-first and self-checked every candidate against `Q`:

| Hypothesis | Result |
|---|---|
| nonce reuse (repeated `r`) | none |
| `k = counter ± offset` | no |
| `k = polynomial(counter)`, deg ≤ 4 | no |
| affine recurrence `k_{i+1} = a·k_i + b` (LCG) | no |
| short/low-entropy `k` (`k < 2³²…2¹⁹²`) | no |
| `k`'s low bits zero (≥16) | no |
| **`k`'s top bits zero (MSB bias)** | **yes — 8 bits** |

### The HNP lattice

If the top `B` bits of every `k` are zero, then `0 ≤ k < K = 2^(256−B)` — `k` is *small* relative to `n`. From `k ≡ u + t·d (mod n)`, the vector of true nonces is an unusually short vector in the lattice generated by (recentered Nguyen–Shparlinski embedding, dimension `m+2` for `m` signatures):

```
rows 0..m-1 :  n² · e_i
row  m      :  [ n·t_0 , … , n·t_{m-1} , K   , 0   ]
row  m+1    :  [ n·c_0 , … , n·c_{m-1} , 0   , n·K ]        c_i = u_i − K/2  (recentering buys ~1 bit)
```

The combination `(d·row_m + 1·row_{m+1} + reductions)` has coordinates `≈ (n·a_i, d·K, n·K)` with `|a_i| < K` — i.e. it's *short* exactly because the nonces are bounded. Lattice reduction surfaces it; then `d = coordinate_m / K`.

### Why the first attempt lied, and the fix

My initial solver was pure-Python LLL (Cohen, δ=¾). I validated it honestly against **synthetic data with a known planted key** and it recovered a 16-bit bias but **failed at 8–10 bits** — plain LLL is just too weak in the small-bias regime. So my early "misses" at bias 9–15 on real data proved *nothing* about the card; they were solver failures, not evidence of no bias. Critical not to confuse the two.

Fix: `fpylll` (pip wheel, no system packages), giving real **LLL + BKZ**, plus **recentering** (subtract `K/2`, ~1 free bit). Re-validated on synthetic planted keys: bias 8 → recovered by LLL, bias 4 → recovered by BKZ-40. *Then* I trusted it on real data.

### Hit

```
bias=12  m=40  → miss
bias=10  m=44  → miss
bias= 8  m=52  → HIT (plain LLL, 0.3 s, recentered)
```

`d·G` regenerated `Q` exactly → **verified, not guessed.**

```
d = 0x454353437b736f6f6f5f6d7563685f6f75745f6f665f626f756e64736c6f6c7d
  = "ECSC{sooo_much_out_of_boundslol}"
```

Only 52 of the 2000 captures were needed. The surplus was insurance against a smaller bias; 8 bits turned out generous.

## 6. Phase 5 — Forge the "right link"

The real card is monotonic: it began at counter 1 and only ever increments, so it can **never** emit certain counters. I sign those with the recovered `d` to produce URLs the hardware could not have made, each offline-verified under `Q`.

Evidence a genuine card signature verifies under the recovered key:

```
counter 73 : 3045022100A1C85468…79ED28D6   → verifies under Q ✓
```

Forged, impossible counters (all verify under Q ✓):

```
# counter = 0  (below the card's first-ever value)
https://blind-compromise.ecsc-task.pl/verify?id=A4F35C92&nonce=00000000&sig=3045022100AEB620CCFBEB1788F5EEEAA976B7A48358B9E455F95B1F7F400C01279970D71602205B79131072E4A95766A065A2C72D450B334403CB91252748DE4C59C635CB42D6

# counter = 0xFFFFFFFF
https://blind-compromise.ecsc-task.pl/verify?id=A4F35C92&nonce=FFFFFFFF&sig=304502203E18D9EA880B0E06FC90B49F517B3817035C0D24C8025A9D67466474600DB478022100A31F9F236C21DD4D366743560952A5176FCF6D62A405B2179851F7BC54A0D461

# counter = 0xDEADBEEF
https://blind-compromise.ecsc-task.pl/verify?id=A4F35C92&nonce=EFBEADDE&sig=3045022100CF909B487F7E851018FBEB55B92D53A3CB4705089CB1718501281BAFE3BE5C4B0220114DDD5AA50B12861D3328C24CEC93BAF234396A361C88B6E84CB1BB9F66A617
```

The live server is gone, so this offline-verified `counter = 0` link is the solve. What the server almost certainly checked: a valid secp256k1 signature over `id‖counter` **plus** a monotonicity/freshness rule on the counter (e.g. "must exceed the last value seen for this id", or "must be 0 / a sentinel the card can't reach"). A genuine card can't satisfy the out-of-range condition; only a key holder can — which is the whole point. Since the key literally decodes to the flag, in practice you submit the key.

## 7. What was confirmed vs assumed

- **Confirmed empirically:** reader/ATR; every APDU + SW; the URL and counter semantics; that the full read chain advances the counter; curve = secp256k1, message = `id‖counterLE`, hash = SHA-256, and `Q` (all four fall out of the self-verifying Phase-3 intersection); no `r`-reuse in 2000 caps; the 8-bit MSB nonce bias; `d·G == Q`; captured and forged signatures verifying under `Q`.
- **Assumed / inferred:** the server's exact acceptance predicate (server offline — reasoned, not observed). The specific bias geometry was *searched*, not assumed: I swept bias widths and let the `d·G == Q` self-check decide.

## 8. Why it broke (the lesson)

ECDSA's entire security rests on `k` being uniform and secret. Leak a *handful* of bits per signature and it stops being a one-time pad: each signature becomes a noisy linear equation in `d`, and a lattice turns a few dozen of them into the key. 8 leaked bits is catastrophic — this isn't brute force, it's algebra. The device looked fine (signatures verify, counter advances, no secret ever transmitted), yet it bled its private key through a biased RNG. That gap — perfectly healthy-looking outputs, silently compromised secret — is the "blind compromise."

## 9. Artifacts

```
~/ecsc-blind/harvest.jsonl        2000 captured (counter, r, s, DER, NDEF)
~/ecsc-blind/recovered_key.json   d, Q, recovery method
~/ecsc-blind/forged.json          captured-sig check + forged URLs
~/ecsc/phase1_enumerate.py        read-only APDU enumeration
~/ecsc/phase2_harvest.py          harvester
~/ecsc/phase3_format.py           blind format + Q recovery (pubkey-recovery intersection)
~/ecsc/phase4_recover.py          attack ladder (reuse / counter / poly / LCG / HNP)
~/ecsc/lattice_hnp.py             pure-Python LLL + synthetic self-test
~/ecsc/phase4c_bkz.py             fpylll LLL/BKZ HNP solver (the one that landed it)
~/ecsc/phase5_forge.py            forge + offline verification
```
