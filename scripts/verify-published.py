#!/usr/bin/env python3
"""Uses an installed pqc-vault the way a user would, and checks its version.

After a release, in an environment where `pip install pqc-vault==<version>` ran:

    python scripts/verify-published.py 0.2.0

It must not be run from the directory of the package sources, or Python would
import those instead of the installed package.
"""

from __future__ import annotations

import importlib.metadata
import platform
import sys

import pqc_vault


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("usage: python scripts/verify-published.py <version>")
    expected = sys.argv[1]

    assert pqc_vault.__version__ == expected, pqc_vault.__version__
    assert importlib.metadata.version("pqc-vault") == expected
    assert "site-packages" in pqc_vault.__file__, pqc_vault.__file__
    # Published wheels never carry the test hooks.
    assert not hasattr(pqc_vault._native, "_panic_for_tests")

    public_key, secret_key = pqc_vault.generate_keypair()
    data = b"installed from PyPI"
    aad = b"record-42"

    sealed = pqc_vault.seal(data, public_key, aad=aad)
    assert sealed[5] == 2, "suite 2 is the default"
    assert len(sealed) == len(data) + 1155
    assert pqc_vault.open(sealed, secret_key, aad=aad) == data
    assert pqc_vault.public_key_from_secret(secret_key) == public_key

    for wrong in (
        lambda: pqc_vault.open(sealed, secret_key),
        lambda: pqc_vault.open(sealed, pqc_vault.generate_keypair().secret_key, aad=aad),
    ):
        try:
            wrong()
        except pqc_vault.DecryptionFailedError as error:
            assert error.code == "ERR_PQC_DECRYPTION_FAILED"
        else:
            raise AssertionError("a message opened that had to be refused")

    legacy = pqc_vault.seal(data, public_key, suite=1)
    assert legacy[5] == 1
    assert pqc_vault.open(legacy, secret_key) == data

    signing_public, signing_secret = pqc_vault.generate_signing_keypair()
    signature = pqc_vault.sign(data, signing_secret, context=b"purpose")
    assert len(signature) == 3379
    assert pqc_vault.verify(data, signature, signing_public, context=b"purpose") is True
    assert pqc_vault.verify(data + b"!", signature, signing_public, context=b"purpose") is False
    assert pqc_vault.verify(data, signature, signing_public, context=b"other") is False

    machine = f"{platform.system().lower()}-{platform.machine().lower()}"
    print(f"pqc-vault {expected} works on {machine}, Python {platform.python_version()}")


if __name__ == "__main__":
    main()
