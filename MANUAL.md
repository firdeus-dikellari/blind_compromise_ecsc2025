# Manual walkthrough — solving `blind-compromise` by hand

This is the hands-on version: how to go from a blank terminal to the flag using
**off-the-shelf tools** (`pcsc-tools`, `opensc`, `openssl`, `xxd`) and short interactive
Python/Sage snippets, instead of running this repo's finished scripts. Every step says
*what* you're doing and *why*.

A few steps are irreducibly cryptographic (EC public-key recovery, lattice reduction) —
there is no "command-line tool" for them, so those are given as minimal REPL snippets you
type yourself, explained line by line. Everything up to that point is plain shell.

All card interaction is **read-only**: only `SELECT` (`00 A4`) and `READ BINARY` (`00 B0`).
The card is never written to.

Worked numbers below come from the real card, counter **73**, so you can check your own
output against them.

---

## 0. Tools

```bash
# Debian/Ubuntu
sudo apt install pcsc-tools opensc openssl xxd      # card + decoding
python3 -m venv venv && . venv/bin/activate
pip install ecdsa fpylll cysignals                  # the crypto (wheels, no system build)
# optional, nicer for the lattice step:  sudo apt install sagemath
```

Make sure the daemon is up and sees the reader:

```bash
sudo systemctl start pcscd.socket
pcsc_scan            # live view; put the card on the reader, watch the ATR appear. Ctrl-C.
```

> If the reader powers off after ~2s, that's USB autosuspend, not a fault:
> `for d in /sys/bus/usb/devices/*; do grep -ql 2ce3 $d/idVendor 2>/dev/null && echo on | sudo tee $d/power/control; done`

---

## 1. Recon — identify the card

```bash
opensc-tool -a            # print the ATR
```

ATR `3b8c80019067464a010088060000000079`. The historical bytes `90 67 46 4A …` mark a custom applet (the `80 01` just before them
are the TD1/TD2 protocol bytes — T=0 then T=1), and it answers ISO 14443-4 (Type-4) —
i.e. it speaks APDUs, not raw NTAG reads.
A Type-4 tag stores its data in an **NDEF application** we can select and read.

---

## 2. Talk to the card by hand (APDUs)

`opensc-tool -s <hex>` sends one raw APDU and prints the response + status word (`9000` = OK).
Run these in order, card on the reader the whole time:

```bash
# SELECT the NDEF Type-4 application (AID D2760000850101)
opensc-tool -s 00a4040007d276000085010100
#   -> SW 9000

# SELECT the Capability Container (EF CC, file id E103) and read 15 bytes
opensc-tool -s 00a4000c02e103
opensc-tool -s 00b000000f
#   -> 00 0f 20 00 80 00 80 04 06 e1 04 01 00 00 00   SW 9000
```

Decode the CC by hand: the TLV `04 06 E104 0100 0000` says the **NDEF file id is `E104`**,
max read length `0x0100`. So:

```bash
# SELECT the NDEF file E104
opensc-tool -s 00a4000c02e104

# READ NLEN — the first 2 bytes are the NDEF length
opensc-tool -s 00b0000002
#   -> 00 e2        => NDEF message is 0x00E2 = 226 bytes

# READ the NDEF message (offset 2, in chunks the card allows, e.g. 0x80 then the rest)
opensc-tool -s 00b0000280
opensc-tool -s 00b0008262
```

Concatenate the two payload responses (drop the SWs) — that's the raw NDEF record.

> **How the counter advances:** re-running the `SELECT` chain re-reads the record and the
> card bumps its counter each time. That's the whole harvesting primitive (step 5).

---

## 3. Decode the NDEF → the signed URL

The NDEF record starts `D1 01 .. 55 00` (a well-known `U`/URI record, prefix byte `00` =
no abbreviation). Everything after the prefix byte is the URL. Just turn the hex into text:

```bash
echo '<ndef-payload-hex>' | xxd -r -p
```

You get:

```
https://blind-compromise.ecsc-task.pl/verify?id=A4F35C92&nonce=49000000&sig=3045022100A1C8...
```

Read off the three fields:

- `id   = A4F35C92`           (fixed card id, 4 bytes)
- `nonce= 49000000`           4-byte **little-endian counter** → `0x00000049` = **73**
- `sig  = 3045...`            DER-encoded ECDSA signature

Convert the counter by hand: little-endian `49 00 00 00` reads back-to-front = `0x49` = 73.

---

## 4. Pull `r` and `s` out of the signature (openssl)

The signature is a DER `SEQUENCE { INTEGER r, INTEGER s }`. `openssl` parses it for you:

```bash
echo 3045022100A1C85468621AC7F14273B9D0A774A7F184D1F2655E5CD4A68B2E004047C4877502202DB6B42982669E80F04EB8A8AB67D868555DC8DA0D86F7CD58366D8979ED28D6 \
  | xxd -r -p | openssl asn1parse -inform DER
```

```
0:d=0  hl=2 l=  69 cons: SEQUENCE
2:d=1  hl=2 l=  33 prim:  INTEGER  :A1C85468621AC7F14273B9D0A774A7F184D1F2655E5CD4A68B2E004047C48775
37:d=1 hl=2 l=  32 prim:  INTEGER  :2DB6B42982669E80F04EB8A8AB67D868555DC8DA0D86F7CD58366D8979ED28D6
```

So `r = A1C8…8775`, `s = 2DB6…28D6`. (The leading `00` on the 33-byte integer is just
DER's sign padding — drop it; both are 32-byte values below the curve order.)

---

## 5. Harvest many signatures

One signature can't break ECDSA — you need a few dozen. Repeat step 2's SELECT chain + step
3/4 decode, recording `(counter, r, s)` each time. By hand that's tedious; a three-line
shell loop around `opensc-tool` is the pragmatic middle ground (still just the two read-only
APDUs). Aim for a few hundred. In this repo the capture lives in `data/harvest.jsonl`
(2000 rows, counters 73–2072). You only actually need ~52 of them for the final step.

Quick sanity check you can do by eye: no two rows should share the same `r`. If any did,
that'd be nonce reuse and you'd skip straight to the two-signature key recovery. They don't
here.

---

## 6. Recover the public key — *blind*

The card never gives you its public key `Q`. You don't need it to be given — you can
**reconstruct it from the signatures**. For any ECDSA signature `(r,s)` over digest `z`,
EC math yields (at most) two candidate public keys. The card's real `Q` is the one that is
a candidate for *every* signature. Intersect a handful and only one point survives — that
simultaneously proves the curve, the message encoding, and the hash.

First, the message being signed. Try the obvious encoding `id(4) ‖ counter(4, little-endian)`,
hashed with SHA-256. For counter 73:

```bash
# bytes: A4 F3 5C 92 | 49 00 00 00
printf '\xa4\xf3\x5c\x92\x49\x00\x00\x00' | sha256sum
#   -> a8b1d7650b1c832b75429c693659e62aba9fabbd2ac8f5e0bfcf63316dbfcc9f
```

That hex `z` is the digest that was signed. Now the one unavoidable code step — public-key
recovery needs a curve library. Minimal REPL (this *is* the manual method, just expressed in
Python because no CLI tool does EC key recovery):

```python
import hashlib, json
from ecdsa import SECP256k1, VerifyingKey
from ecdsa.util import sigdecode_der

ID = bytes.fromhex("A4F35C92")
def z(counter):                       # the digest, by hand
    return hashlib.sha256(ID + counter.to_bytes(4, "little")).digest()

recs = [json.loads(l) for l in open("data/harvest.jsonl")][:8]   # 8 is plenty
inter = None
for r in recs:
    cands = VerifyingKey.from_public_key_recovery_with_digest(
        bytes.fromhex(r["sig_der"]), z(r["nonce_int"]),
        curve=SECP256k1, hashfunc=hashlib.sha256, sigdecode=sigdecode_der)
    s = {v.to_string("compressed").hex() for v in cands}
    inter = s if inter is None else (inter & s)
print(inter)      # -> exactly one key if the guess is right
```

Output:

```
{'03bf8752457d25596094f93e0c24977dac325b668aac0cb43be1a5b5a17e73fc59'}
```

One point for all 8 records ⇒ the encoding guess was right, the curve is **secp256k1**
(not P-256), and `Q = 03bf8752…`. If the set had come back empty, the guess was wrong — try
another encoding (big-endian counter, ASCII `id=..&nonce=..`, the full path, SHA-1, …) until
exactly one key survives. That empty-vs-singleton test is your oracle.

This is the "blind compromise": you now hold the card's public key, pulled out of thin air.

---

## 7. Find the weakness — the nonce is biased

Write the ECDSA relation with the per-signature nonce `k`:

```
s = k⁻¹ (z + r·d)  (mod n)      =>      k = s⁻¹·z + s⁻¹·r·d   (mod n)
```

With `t = r·s⁻¹ mod n` and `u = z·s⁻¹ mod n` (both computable from public data), this is:

```
k ≡ u + t·d   (mod n)                     ... one linear equation in the unknown d, per sig
```

If `k` were a proper random value in `[1, n)`, each equation is `d` masked by an unknown
`k` — useless. The attack only exists if `k` is *constrained*. You test the usual
suspects (all fail here except the last): reuse, `k = f(counter)`, an LCG recurrence,
`k` being short… and finally the MSB test: **are the top few bits of every `k` zero?**

You can't see `k` directly (that needs `d`), so you test the hypothesis *through the lattice*
in step 8: pick a bias width `B`, assume `k < 2^(256−B)`, and see if a key falls out that
reproduces `Q`. Sweep `B`; the correct one self-verifies. Here it's **B = 8** — every nonce
is `< 2²⁴⁸`, a leak of 8 high bits.

---

## 8. Hidden Number Problem — recover `d` with a lattice

Assume `0 ≤ k_i < K` with `K = 2^(256−B)`. Each `k_i = u_i + t_i·d (mod n)` is therefore a
*small* number. The vector of all the true `k_i` is an unexpectedly **short vector** in this
lattice (`m` signatures, dimension `m+2`):

```
row i (0..m-1):  n²·e_i                                     (the modular reductions)
row m         :  [ n·t_0 , … , n·t_{m-1} ,  K   ,  0  ]     (carries d in column m)
row m+1       :  [ n·c_0 , … , n·c_{m-1} ,  0   , n·K ]     c_i = u_i − K/2  (recenter: +1 bit)
```

Reduce the basis (LLL, or BKZ for small `B`). The reduced vector whose last coordinate is
`±n·K` has its column-`m` entry equal to `±d·K`; divide by `K` to read `d`. Then confirm
`d·G == Q`.

Cleanest by hand in **Sage**:

```python
# sage
import hashlib, json
E = EllipticCurve(GF(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F),[0,7]); G = E.gen(0)
n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
ID = bytes.fromhex("A4F35C92")
recs = [json.loads(l) for l in open("data/harvest.jsonl")][:52]   # 52 sigs
B = 8; K = 2^(256-B); m = len(recs)
t=[]; u=[]
for r in recs:
    s = Integer(int(r["s_hex"],16)); rr = Integer(int(r["r_hex"],16))
    zz = Integer(int.from_bytes(hashlib.sha256(ID+int(r["nonce_int"]).to_bytes(4,"little")).digest(),"big"))
    si = inverse_mod(s,n); t.append(rr*si%n); u.append(zz*si%n)
M = Matrix(ZZ, m+2, m+2)
for i in range(m): M[i,i]=n*n
for i in range(m): M[m,i]=n*t[i]; M[m+1,i]=n*((u[i]-K//2)%n)
M[m,m]=K; M[m+1,m+1]=n*K
L = M.LLL()                               # for B=8 plain LLL is enough; BKZ(block_size=30) for smaller B
Qx = 0xbf8752457d25596094f93e0c24977dac325b668aac0cb43be1a5b5a17e73fc59
for row in L:
    if row[m] % K == 0:
        for d in [(row[m]//K)%n, (-row[m]//K)%n]:
            P = Integer(d)*G
            if d and P[0]==Qx:
                print("d =", hex(d)); print("flag =", bytes.fromhex("%064x"%d))
```

(`fpylll` instead of Sage: build the same integer matrix, `LLL.reduction(M)` then
`BKZ.reduction(M, BKZ.Param(30))`, and scan the rows identically — that's exactly what
`scripts/phase4c_bkz.py` does.)

---

## 9. The flag

The recovered key, as raw bytes, is printable ASCII:

```
d    = 454353437b736f6f6f5f6d7563685f6f75745f6f665f626f756e64736c6f6c7d
ascii= ECSC{sooo_much_out_of_boundslol}
```

```bash
echo 454353437b736f6f6f5f6d7563685f6f75745f6f665f626f756e64736c6f6c7d | xxd -r -p; echo
```

The author encoded the flag *as* the private key — recovering `d` is the solve.
"out of bounds" = the nonce forced below its proper range.

---

## 10. Forge the "right link"

With `d` you can sign any counter, including ones the monotonic card can never emit (it
started at 1 and only increments). Sign `id ‖ counter=0`, DER-encode, and build the URL —
then verify it offline under the `Q` you recovered:

```python
import hashlib
from ecdsa import SigningKey, SECP256k1
from ecdsa.util import sigencode_der, sigdecode_der
d = 0x454353437b736f6f6f5f6d7563685f6f75745f6f665f626f756e64736c6f6c7d
sk = SigningKey.from_secret_exponent(d, curve=SECP256k1); vk = sk.get_verifying_key()
m = bytes.fromhex("A4F35C92") + (0).to_bytes(4,"little")      # counter = 0
sig = sk.sign_digest_deterministic(hashlib.sha256(m).digest(),
        sigencode=sigencode_der, hashfunc=hashlib.sha256)
assert vk.verify_digest(sig, hashlib.sha256(m).digest(), sigdecode=sigdecode_der)
print(f"https://blind-compromise.ecsc-task.pl/verify?id=A4F35C92"
      f"&nonce={(0).to_bytes(4,'little').hex().upper()}&sig={sig.hex().upper()}")
```

That URL carries a valid signature over a counter the hardware could never produce — which
is exactly the condition the (now-offline) verification server would have rejected for a
genuine card and accepted here. Since the key literally decodes to the flag, in practice you
just submit the key.

---

### What truly needs code vs. plain tools

| Step | Done with |
|---|---|
| 1–5 recon, APDUs, NDEF, DER, harvest | `opensc-tool`, `openssl`, `xxd`, shell |
| 6 public-key recovery | small Python REPL (no CLI exists for EC recovery) |
| 7 spotting the bias | reasoning / arithmetic |
| 8 lattice key recovery | Sage or `fpylll` REPL (no CLI exists for LLL/BKZ) |
| 9 read flag | `xxd` |
| 10 forge | small Python REPL (signing) |
