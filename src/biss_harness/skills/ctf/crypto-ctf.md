---
name: crypto-ctf
description: Crypto CTF: identify the scheme (RSA, XOR, AES modes, hashes, classical), find the weakness, decrypt.
---
# Crypto CTF

## When
- Given ciphertext, keys, n/e/c values, an encryption script or an oracle service.

## Method
1. Read the source (if any) line by line and write the scheme in `notes`: key size, mode, IV/nonce
   handling, randomness source, what you control, what you see. The bug is usually one line.
2. Unknown blob with no source: `decode(blob)` (magic). Check charset: hex, base64, only A-Z
   (classical cipher), bytes with high entropy (modern cipher or XOR).
3. Match the weakness:
   - RSA small e (3) and no padding: integer cube root of c (`gmpy2.iroot(c, 3)`).
   - RSA n factorable: try `web_fetch("http://factordb.com/api?query=<n>")`, Fermat (p, q close),
     Pollard p-1, shared factor `gcd(n1, n2)` across several keys.
   - Same message, same n, different e: common modulus attack. Same e to e recipients: Hastad.
   - Large d / small private exponent: Wiener (`owiener` or a short continued-fraction script).
   - Known dp or leaked bits: recover p from `dp` (`p = gcd(pow(2, e*dp, n) - 2, n)`).
   - XOR: `decode(blob)` tries every single-byte key; `decode(blob, ops=["hex","xor:0x42"])` for a known
     key. Multi-byte key: guess its length by Hamming distance, or XOR with known plaintext (`flag{`).
   - AES-ECB: identical 16-byte blocks reveal structure; byte-at-a-time oracle if you can prepend.
   - AES-CBC: bit flipping (change IV/previous block), padding oracle if errors differ.
   - AES-CTR/stream with reused nonce: c1 XOR c2 = p1 XOR p2; crib-drag known text.
   - LCG / `random` module: recover state from outputs (z3, or `randcrack` for MT19937 with 624 outputs).
   - Hash: identify with length/format, then `hashcat -m <mode>` or `john`; length extension if
     `H(secret||msg)` is used as a MAC.
   - Classical: `decode(c)` tries Caesar/ROT; explicit `decode(c, ops=["caesar:3"])`,
     `ops=["atbash"]`, `ops=["rot47"]`; Vigenere (Kasiski / known plaintext), substitution
     (frequency analysis; quipqiup-style solver via web_fetch only if needed).
4. Write the attack in `python(code=..., timeout=...)` with pycryptodome / gmpy2 / sympy (raise
   the timeout for factoring or brute force). Print intermediate values
   (factors found, recovered key) and `record(kind="fact", ...)` each one.
5. Sanity check: re-encrypt the recovered plaintext with the given public parameters and compare
   with the ciphertext. Only then run `flags` and record the flag.
6. Same attack failed twice: re-read the source for a detail you missed (parameter sizes,
   reused values, an oracle you did not use) before trying a heavier attack.

## Cheat-sheet
- `from Crypto.Util.number import long_to_bytes, bytes_to_long, inverse, GCD`
- `pow(c, inverse(e, (p-1)*(q-1)), n)`  textbook RSA decrypt
- `gmpy2.iroot(c, e)`  exact integer root (small e)
- `sympy.factorint(n)`  small n factoring
- `openssl rsa -pubin -in pub.pem -text -noout`  read n and e from PEM
- `hashcat -m 0 hash.txt rockyou.txt` (MD5), `-m 100` SHA1, `-m 1400` SHA256, `-m 3200` bcrypt
- `john --format=raw-md5 --wordlist=rockyou.txt hash.txt`
- Sage is not installed: for lattices/Coppersmith, ask_user or use `fpylll` if present

## Don't
| Don't | Instead |
|---|---|
| Brute force a 128-bit key | Look for the implementation bug: reuse, leak, small params |
| Guess the cipher from the name of the challenge only | Confirm with charset, length, block size |
| Trust a decryption that looks like noise | Re-encrypt and compare, check flag format |
| Use floats for big integers | Use Python ints, gmpy2, `isqrt` |
| Paste huge numbers into notes by hand | Save them to files, reference the path |

## Done when
- [ ] Weakness named and recorded with the line of source or the observation that proves it
- [ ] Plaintext verified by re-encryption or a second independent decode
- [ ] Flag recorded with `record(kind="flag", title=..., evidence=..., confidence="observed")`, solve script saved
