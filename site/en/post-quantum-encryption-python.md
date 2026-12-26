---
key: python-tutorial
slug: post-quantum-encryption-python
requires: pypi
headline: Post-quantum encryption in Python: a step-by-step tutorial
title: Post-quantum encryption in Python: step-by-step tutorial
description: Encrypt and sign data in Python with post-quantum cryptography. Install pqc-vault, seal a record with ML-KEM-768, handle errors and sign with ML-DSA-65.
tagline: From pip install to encrypted records and signed messages, with code you can paste and run.
about: Python | https://en.wikipedia.org/wiki/Python_(programming_language)
---

## What you will build {#goal}

A small Python program that encrypts a record so that only the holder of a secret key can read it, refuses a record that was moved or modified, and signs a message. The encryption is hybrid post-quantum: X25519 and ML-KEM-768 agree on the key, and AES-256-GCM encrypts the data. You need Python 3.9 or newer.

## Step 1: install {#install}

```bash
pip install pqc-vault
```

The package is imported as `pqc_vault`. It ships prebuilt wheels for Linux (glibc and musl, so Alpine works), macOS and Windows, on x64 and arm64, so nothing is compiled during the install. It has no dependencies and it includes type hints.

## Step 2: create a key pair {#keys}

A key pair has a public key, which encrypts, and a secret key, which decrypts. Create it once and store the two halves in different places.

```python
import base64

import pqc_vault

public_key, secret_key = pqc_vault.generate_keypair()
print(len(public_key), len(secret_key))  # 1222 2438

# Keys are bytes. Store them as base64 text, for example in a secret manager.
stored = base64.b64encode(secret_key).decode()
restored = base64.b64decode(stored)

# The public key can always be recomputed from the secret key.
print(pqc_vault.public_key_from_secret(restored) == public_key)  # True
```

Give the public key to every service that writes data. Keep the secret key only where data is read, in a secret manager or a key management service, and never in the repository.

## Step 3: encrypt and decrypt a record {#encrypt}

`seal` encrypts to the public key and `open` decrypts with the secret key. The associated data, `aad`, says where the record belongs. It is not stored in the result, but the record only opens with the same value.

```python
import json

import pqc_vault

public_key, secret_key = pqc_vault.generate_keypair()

record = json.dumps({"name": "Ada Lovelace", "iban": "ES9121000418450200051332"}).encode()
aad = b"customers/842"

sealed = pqc_vault.seal(record, public_key, aad=aad)
print(len(sealed) - len(record))  # 1155

# Store `sealed` in a binary column, or as base64 text.
opened = pqc_vault.open(sealed, secret_key, aad=aad)
print(json.loads(opened)["name"])  # Ada Lovelace
```

The functions take `bytes`, `bytearray` or `memoryview` and return `bytes`. Call them as `pqc_vault.open`, with the module name: importing `open` on its own would hide the built-in function that opens files.

![The bytes of a message sealed by pqc-vault. The fixed overhead is 1155 bytes.](figure:sealed-message)

## Step 4: handle failures {#errors}

Every failure is a subclass of `PqcVaultError` with a stable `code`. `open` raises the same error for a wrong key, a modified message and different associated data, so an attacker learns nothing from the difference.

```python
import pqc_vault

public_key, secret_key = pqc_vault.generate_keypair()
sealed = pqc_vault.seal(b"balance 1250.00", public_key, aad=b"accounts/7")

try:
    # The record was copied to another account.
    pqc_vault.open(sealed, secret_key, aad=b"accounts/8")
except pqc_vault.DecryptionFailedError as error:
    print("refused", error.code)  # refused ERR_PQC_DECRYPTION_FAILED
```

An argument of the wrong type raises `TypeError` and an option with a value that does not exist raises `ValueError`, as in the rest of Python.

## Step 5: sign and verify {#sign}

Signatures use a separate key pair. They are hybrid as well: Ed25519 and ML-DSA-65, and both must verify.

```python
import json

import pqc_vault

public_key, secret_key = pqc_vault.generate_signing_keypair()
message = json.dumps({"event": "payout.approved", "id": "po_3301"}).encode()

signature = pqc_vault.sign(message, secret_key, context=b"webhook")
print(len(signature))  # 3379

print(pqc_vault.verify(message, signature, public_key, context=b"webhook"))  # True
print(pqc_vault.verify(message, signature, public_key, context=b"invoice"))  # False
```

`verify` returns `False` when a signature does not verify. It does not raise, so check its result.

## Threads and asyncio {#async}

The functions are ordinary blocking functions, and they release the global interpreter lock while they work, so several threads encrypt at the same time. In asynchronous code, run them in a thread so that the event loop keeps serving other requests.

```python
import asyncio

import pqc_vault


async def main():
    public_key, secret_key = await asyncio.to_thread(pqc_vault.generate_keypair)
    sealed = await asyncio.to_thread(pqc_vault.seal, b"hello", public_key)
    print(await asyncio.to_thread(pqc_vault.open, sealed, secret_key))  # b'hello'


asyncio.run(main())
```

## The same format in Node.js and Rust {#interop}

The Python package, the npm package and the Rust crate are the same Rust code underneath and write the same bytes. A record sealed in Python opens in Node.js and in Rust, and a signature made in one verifies in the others. The repository tests this with fixed vectors that every package must read.

The steps are the same in the other two languages: [Post-quantum encryption in Node.js]({{page:node-tutorial}}) and [Post-quantum encryption in Rust]({{page:rust-tutorial}}).

## What about the standard library? {#builtin}

Python's standard library has no functions for ML-KEM or ML-DSA. Its `ssl` module uses the OpenSSL that Python is linked with, and OpenSSL 3.5 and newer offer the hybrid key exchange X25519MLKEM768 in TLS 1.3 by default. That protects a connection while it lasts.

It does not protect what you store. To encrypt a record that will sit in a database or a file for years, you need the construction of this tutorial: a post-quantum key encapsulation combined with a classical exchange, a derived key, an authenticated cipher and a format that says what is what.

## Before production {#production}

- **Separate the keys.** Services that only write data need the public key. Only the service that reads holds the secret key.
- **Name your keys.** Store a key identifier next to each sealed record, so that keys can be rotated.
- **Bind records to their place.** Use the associated data for the tenant, the table and the row.
- **Mind the sizes.** A sealed record is 1155 bytes longer than the data, and a signature is 3379 bytes.
- **Do not log secrets.** Never write secret keys or decrypted data to logs. A key pair prints its secret half as redacted, but the bytes themselves are yours to guard.

## Frequently asked questions {#faq}

### Does Python support post-quantum cryptography?

Not in the standard library, which has no ML-KEM or ML-DSA functions. Packages add it. pqc-vault gives a complete encryption and signature construction with `pip install pqc-vault`, on Python 3.9 and newer.

### Which Python versions and platforms does pqc-vault support?

CPython 3.9 and newer, on Linux (glibc and musl), macOS and Windows, on x64 and arm64. One prebuilt wheel per platform works with every supported Python version.

### Do I need Rust or a C compiler to install it?

No. The wheels are already compiled. Only a platform without a wheel builds from the source distribution, and that needs a Rust toolchain.

### Can I call it from threads and from asyncio?

Yes. The functions release the global interpreter lock, so threads run them in parallel. They are blocking functions, so in asynchronous code call them with `asyncio.to_thread`.

### Can Python open data that Node.js, Java or Rust encrypted?

Yes. The Node.js, Python, Java and Rust packages write the same format, so data sealed by any of them opens in the others with the same keys, and signatures verify across them.

### Is the data safe against quantum computers?

The key is agreed with X25519 and ML-KEM-768 together, and no quantum attack is known against ML-KEM-768. An attacker has to break both to read the data.

## Sources {#sources}

- [pqc-vault documentation]({{page:index}}): the full API, sizes and error codes
- [pqc-vault on PyPI](https://pypi.org/project/pqc-vault/)
- Python, [asyncio.to_thread](https://docs.python.org/3/library/asyncio-task.html#asyncio.to_thread)
- OpenSSL, [release notes of OpenSSL 3.5](https://github.com/openssl/openssl/blob/openssl-3.5/NEWS.md)
- NIST, [FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard](https://csrc.nist.gov/pubs/fips/203/final)
- NIST, [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://csrc.nist.gov/pubs/fips/204/final)
