# Rabin Cryptosystem CLI

An educational C11 implementation of the Rabin cryptosystem supporting binary and hex encryption/decryption for files and standard streams (`stdin`/`stdout`).

## Features

- **Blum Prime Key Generation**: Generates 31-bit primes via deterministic Miller–Rabin testing and OS CSPRNGs (`getrandom`, `arc4random_buf`, `BCryptGenRandom`).
- **Root Disambiguation**: Embeds 24-bit redundancy into each 59-bit block to uniquely identify the original message among the 4 modular square roots.
- **Stream Masking & Integrity**: Masks blocks using a 64-bit random IV with a counter (preventing ECB patterns) and appends an encrypted FNV-1a MAC tag to detect tampering or truncation.
- **Safe File I/O**: Enforces `0600` permissions on private keys (POSIX), validates key parameters on load, prevents in-place overwrites, and uses atomic temp-file replacement.

## Requirements & Build

Requires **GCC** or **Clang** on a 64-bit platform (uses `__int128`, not supported by MSVC) and `make`.

```bash
make        # Build the binary (rabin / rabin.exe)
make debug  # Build with ASan and UBSan
make test   # Run keygen and binary/hex round-trip tests
make clean  # Remove build artifacts
```

## CLI Usage

```text
Usage:
  ./rabin genkey <pub.key> <priv.key>
  ./rabin enc <pub.key> [input] [output.bin]
  ./rabin dec <priv.key> [input.bin] [output]
  ./rabin hexenc <pub.key> [input] [output.txt]
  ./rabin hexdec <priv.key> [input.txt] [output]
  ./rabin -h | --help
```

Omit `[input]` / `[output]` or pass `-` to use `stdin` / `stdout`.

### Examples

```bash
./rabin genkey pub.key priv.key
./rabin enc pub.key input.bin encrypted.bin
./rabin dec priv.key encrypted.bin output.bin
echo "Hello" | ./rabin hexenc pub.key | ./rabin hexdec priv.key
```

## Security Disclaimer

**For educational use only.** The 62-bit modulus `n` can be factored in milliseconds, and FNV-1a is non-cryptographic. Production systems require 2048-bit keys (e.g., via GMP), OAEP padding, and HMAC-SHA256.

## Project Structure

- `rabin.h` — Public API declarations
- `rabin.c` — Cryptographic primitives, stream framing, and file I/O
- `main.c` — CLI entry point
- `Makefile` — Build and test targets
