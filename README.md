# Cryptography lab

**Try the tool:** https://valentin-auger-laboratoire.github.io/portfolio/outils/laboratoire-crypto/

## What the tool does
SHA-256, AES and RSA written by hand, in plain JavaScript with no library, to see what happens inside. Every result is compared live with the browser's cryptography module (Web Crypto). Nothing you type leaves the page.

**SHA-256 hashing**
- Digest of a text, checked against Web Crypto.
- **Avalanche effect**: change a single bit of the message, and about half of the 256 bits of the digest change (map of the changed bits).
- The 64 rounds of the first block: registers a to h and message word W at each round.

**AES-128 encryption**
- **CBC** (PKCS#7 padding) and **CTR** modes, random key and IV, decryption checked against Web Crypto.
- The first block **step by step** (SubBytes, ShiftRows, MixColumns, AddRoundKey), with the changed bytes in red, and the 11 round keys.
- The S-box is **computed** (inverse in GF(2⁸) then affine transform), not copied.
- Changing one byte of the ciphertext: corrupted message or padding rejected. This demonstrates that the message must also be authenticated (AES-GCM, HMAC).

**RSA**
- Generation of a 32- to 1,024-bit key:
  - primes tested with Miller-Rabin;
  - n, φ, e = 65,537, d computed with the extended Euclidean algorithm.
- Encryption and decryption of a short message.
- **Signature** of the SHA-256 hash and verification: a modified message is detected.
- **Breaking a key that is too short** with Pollard's rho method, which recovers p, q and the private key. Plus a table of the estimated time depending on key size, extrapolated from the speed measured in the browser.

**Passwords**
- Estimated entropy:
  - alphabet size and length;
  - penalties for common passwords, first names, keyboard sequences, repetitions and the "Word + year + !" pattern;
  - about 11 bits per word for a passphrase.
- Average cracking time depending on storage: online attack, bcrypt, PBKDF2, plain SHA-256, MD5.
- **Salt and slow hashing**: PBKDF2-HMAC-SHA256 with an adjustable number of iterations, measured time and check against Web Crypto.

## Files
| File | Purpose |
|---|---|
| `crypto.js` | SHA-256 (FIPS 180-4), HMAC, PBKDF2 (RFC 8018), AES-128 (FIPS 197) in CBC and CTR, RSA with BigInt (Miller-Rabin, extended Euclid, signature), Pollard's rho, password strength |
| `index.html` | User interface, French / English |
| `tests/test.js` | Tests, compared with Node's crypto module (OpenSSL) and with the official test vectors |

## Running the tests
```bash
node tests/test.js
```
About 1,200 checks:
- SHA-256: official vectors and **500 random messages compared with OpenSSL**, average avalanche effect of about 128 bits;
- HMAC and PBKDF2 compared with OpenSSL;
- AES: S-box, multiplication in GF(2⁸), FIPS 197 test vector, key expansion, then **200 random messages in CBC and CTR compared with OpenSSL**, counter overflow;
- RSA:
  - primality (including Carmichael numbers, which fool naive tests);
  - **p and q confirmed prime by OpenSSL** up to 1,024 bits;
  - e·d ≡ 1 mod φ, encryption round trip, signatures;
  - factorisation of a 64-bit key;
- password strength on typical cases.

## Limitations
- **A tool to understand, not to protect.** No protection against side-channel attacks (timing, cache).
- "Textbook" RSA, without OAEP or PSS padding.
- AES without authentication.
- The password strength estimate is deliberately simple: real tools (zxcvbn) use large dictionaries.
- Attack speeds are orders of magnitude.

## Running locally
Open `index.html` in a browser.

---

← [Portfolio](https://valentin-auger-laboratoire.github.io/portfolio/#projets)
