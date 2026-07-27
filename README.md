# AegisCrypt

![Language](https://img.shields.io/badge/language-C11-00599C?logo=c&logoColor=white)
![Library](https://img.shields.io/badge/crypto-OpenSSL%203.x-721412?logo=openssl&logoColor=white)
![Cipher](https://img.shields.io/badge/cipher-AES--256--GCM-informational)
![Build](https://img.shields.io/badge/build-Make-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small, dependency-light command-line tool that encrypts and decrypts files
using **AES-256 in Galois/Counter Mode (GCM)** — an authenticated encryption
cipher that guarantees both **confidentiality** (nobody can read the data
without the passphrase) and **integrity** (any tampering with the ciphertext
is detected and rejected).

## What It Does

```
$ ./aegiscrypt enc report.pdf report.pdf.aeg "correct horse battery staple"
Encrypted 'report.pdf' -> 'report.pdf.aeg' (482112 bytes -> 482112 bytes ciphertext)

$ ./aegiscrypt dec report.pdf.aeg report.pdf "correct horse battery staple"
Decrypted 'report.pdf.aeg' -> 'report.pdf' (482112 bytes recovered, integrity verified)
```

If the wrong passphrase is supplied, or the encrypted file has been altered
in any way, decryption fails loudly instead of silently returning garbage —
this is the core guarantee that GCM's authentication tag provides.

## Architecture

AegisCrypt is intentionally a single translation unit (`main.c`) split into
clearly separated concerns, since the tool is small enough that extra files
would add indirection rather than clarity:

| Component            | Responsibility                                              |
|-----------------------|--------------------------------------------------------------|
| `derive_key()`        | Turns a human passphrase into a 256-bit key via **PBKDF2-HMAC-SHA256** (200,000 iterations), so a random salt defeats rainbow-table and shared-key attacks. |
| `encrypt_file()`      | Reads plaintext, generates a random salt + IV, runs the AES-256-GCM EVP encrypt loop, and writes the container file. |
| `decrypt_file()`      | Parses the container, re-derives the key from the stored salt, and runs the EVP decrypt loop, verifying the GCM tag before trusting the output. |
| `read_whole_file()`   | Small I/O helper shared by both directions. |

### On-disk container format

Every file produced by AegisCrypt has this exact layout:

```
+------------+-----------+---------------+-------------+-------------------------+
| MAGIC (4B) | SALT (16B)| IV/Nonce (12B)| TAG (16B)   | CIPHERTEXT (N bytes)    |
+------------+-----------+---------------+-------------+-------------------------+
```

- **MAGIC** — `"AEG1"`, a format identifier so malformed files are rejected early.
- **SALT** — random per-file salt fed into PBKDF2 so the same passphrase never
  produces the same key twice.
- **IV / Nonce** — random 96-bit value required by GCM; never reused with the
  same key.
- **TAG** — the 128-bit GCM authentication tag, checked on decrypt.

No key material is ever written to disk — only the salt needed to
*re-derive* it from the passphrase at decryption time.

## Prerequisites

- GCC (or any C11-compliant compiler)
- OpenSSL development headers (`libssl-dev` on Debian/Ubuntu, `openssl-devel`
  on Fedora/RHEL, or `openssl` via Homebrew on macOS)

```bash
# Debian / Ubuntu
sudo apt-get install build-essential libssl-dev

# macOS (Homebrew)
brew install openssl
```

## Build & Run

```bash
make                # builds the ./aegiscrypt binary
./aegiscrypt enc <input_file> <output_file> <passphrase>
./aegiscrypt dec <input_file> <output_file> <passphrase>
```

A built-in smoke test is provided:

```bash
make run-example     # encrypts and decrypts the Makefile itself, then diffs
```

Clean build artifacts with:

```bash
make clean
```

## Security Notes

- Passphrases are passed as a CLI argument for simplicity; in a
  production/CI setting they should instead be read from an environment
  variable, a prompt (`getpass`-style, no terminal echo), or a secrets
  manager, since CLI arguments are visible in process listings.
- PBKDF2 iteration count (200,000) follows current OWASP guidance for
  SHA-256-based PBKDF2 as of this writing; increase it over time as hardware
  gets faster.
- This project is written for **learning and portfolio purposes**. It has
  not undergone a third-party security audit — do not use it to protect
  data you cannot afford to lose or expose.

## License

Released under the [MIT License](https://opensource.org/licenses/MIT).

```
MIT License

Copyright (c) 2026 AegisCrypt Contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to
deal in the Software without restriction, including without limitation the
rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
sell copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```
