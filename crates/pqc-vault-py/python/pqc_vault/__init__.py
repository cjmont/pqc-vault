"""pqc-vault: hybrid post-quantum encryption and signatures for Python.

Encryption combines X25519 with ML-KEM-768; signatures combine Ed25519 with
ML-DSA-65. In both cases an attacker has to break the classical and the
post-quantum scheme. The post-quantum primitives come from the formally
verified libcrux backend.

Keys, sealed messages and signatures are ``bytes``, in the same format the
Node.js package and the Rust crate write: what one seals, the others open.

    import pqc_vault

    public_key, secret_key = pqc_vault.generate_keypair()
    sealed = pqc_vault.seal(b"account 42", public_key, aad=b"customers/842")
    data = pqc_vault.open(sealed, secret_key, aad=b"customers/842")

Every function takes ``bytes``, ``bytearray`` or ``memoryview`` and releases the
interpreter while it works, so other threads keep running. A wrong argument
type raises ``TypeError`` and a wrong option value ``ValueError``; every other
failure is a :class:`PqcVaultError` with a stable ``code``.
"""

from __future__ import annotations

from typing import NamedTuple, Optional, Union

from . import _native
from ._native import (
    ContextTooLongError,
    DecryptionFailedError,
    InternalError,
    InvalidCiphertextError,
    InvalidKeyError,
    MessageTooLargeError,
    PqcVaultError,
    RandomnessUnavailableError,
    UnsupportedError,
)

__version__: str = _native.__version__

__all__ = [
    "BytesLike",
    "ContextTooLongError",
    "DecryptionFailedError",
    "InternalError",
    "InvalidCiphertextError",
    "InvalidKeyError",
    "KeyPair",
    "MessageTooLargeError",
    "PqcVaultError",
    "RandomnessUnavailableError",
    "UnsupportedError",
    "__version__",
    "generate_keypair",
    "generate_signing_keypair",
    "open",
    "public_key_from_secret",
    "seal",
    "sign",
    "verify",
]

BytesLike = Union[bytes, bytearray, memoryview]
"""What every function accepts where bytes are expected."""


class KeyPair(NamedTuple):
    """A key pair. Both fields are self-describing binary blobs.

    It unpacks as ``public_key, secret_key = generate_keypair()``.
    """

    public_key: bytes
    """Public key, safe to share."""
    secret_key: bytes
    """Secret key. Keep secret."""

    def __repr__(self) -> str:
        # The default repr of a tuple would print the secret key into any log
        # or traceback that shows this object.
        return f"KeyPair(public_key=<{len(self.public_key)} bytes>, secret_key=<redacted>)"


def _bytes(name: str, value: object) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError(
        f"{name} must be bytes, bytearray or memoryview, not {type(value).__name__}"
    )


def _optional_bytes(name: str, value: object) -> Optional[bytes]:
    return None if value is None else _bytes(name, value)


# ---- Encryption (X25519 + ML-KEM-768) ----


def generate_keypair() -> KeyPair:
    """Generate a fresh hybrid encryption key pair (X25519 + ML-KEM-768)."""
    return KeyPair(*_native.generate_keypair())


def seal(
    data: BytesLike,
    public_key: BytesLike,
    *,
    aad: Optional[BytesLike] = None,
    suite: int = 2,
) -> bytes:
    """Hybrid-encrypt ``data`` for the holder of ``public_key``.

    Internally: ephemeral X25519 and ML-KEM-768 encapsulation, combined with
    HKDF-SHA256, then AES-256-GCM over the data. The result is a versioned,
    self-describing message, 1155 bytes longer than ``data``.

    ``aad`` is associated data: authenticated together with the message but
    neither encrypted nor stored in it. :func:`open` must be given the same
    bytes. Use it to tie a sealed record to where it belongs (a tenant, a
    table, a row), so a record moved elsewhere fails to open.

    ``suite`` is the wire format. ``2`` (default) binds the recipient public key
    and supports ``aad``. ``1`` is the format of pqc-vault 0.1.x: use it only
    while readers older than 0.2.0 are still deployed. It cannot carry ``aad``.

    Raises :class:`InvalidKeyError` if the public key is malformed or fails
    validation (an ML-KEM key that fails the FIPS 203 input check, a low-order
    or non-canonical X25519 key).
    """
    message = _bytes("data", data)
    key = _bytes("public_key", public_key)
    associated = _optional_bytes("aad", aad)
    if type(suite) is not int:
        raise TypeError(f"suite must be an int, not {type(suite).__name__}")
    if suite not in (1, 2):
        raise ValueError("suite must be 1 or 2")
    if suite == 1 and associated:
        raise ValueError("aad needs suite 2: suite 1 cannot carry associated data")
    return _native.seal(message, key, associated, suite == 1)


def open(
    sealed: BytesLike,
    secret_key: BytesLike,
    *,
    aad: Optional[BytesLike] = None,
) -> bytes:
    """Decrypt a message produced by :func:`seal` with ``secret_key``.

    Opens both the current format and the one written by pqc-vault 0.1.x.

    Raises :class:`DecryptionFailedError` on any cryptographic failure (wrong
    key, modified message, different associated data) without distinguishing
    the cause, and :class:`InvalidCiphertextError` if the bytes are not a
    sealed message.
    """
    return _native.open(
        _bytes("sealed", sealed),
        _bytes("secret_key", secret_key),
        _optional_bytes("aad", aad),
    )


# ---- Signatures (Ed25519 + ML-DSA-65) ----


def generate_signing_keypair(*, algorithm: str = "hybrid") -> KeyPair:
    """Generate a fresh signing key pair.

    ``algorithm`` is ``"hybrid"`` (default): Ed25519 and ML-DSA-65, and a
    signature is valid only if both halves are. ``"ml-dsa-65"`` is ML-DSA-65
    alone, the keys pqc-vault 0.1.x produced; use it only for verifiers older
    than 0.2.0.
    """
    if not isinstance(algorithm, str):
        raise TypeError(f"algorithm must be a str, not {type(algorithm).__name__}")
    if algorithm not in ("hybrid", "ml-dsa-65"):
        raise ValueError('algorithm must be "hybrid" or "ml-dsa-65"')
    return KeyPair(*_native.generate_signing_keypair(algorithm == "ml-dsa-65"))


def sign(
    message: BytesLike,
    secret_key: BytesLike,
    *,
    context: Optional[BytesLike] = None,
) -> bytes:
    """Sign ``message`` with a signing secret key.

    Returns a versioned, self-describing signature. The scheme follows the key:
    a hybrid key gives a hybrid signature (3379 bytes), an ML-DSA-65 key gives
    the 0.1.x signature.

    ``context`` says what the signature is for, at most 255 bytes (for example
    ``b"login"``). A signature only verifies under the context it was made
    with, so it cannot be replayed for another purpose. It needs a hybrid key.
    """
    return _native.sign(
        _bytes("message", message),
        _bytes("secret_key", secret_key),
        _optional_bytes("context", context),
    )


def verify(
    message: BytesLike,
    signature: BytesLike,
    public_key: BytesLike,
    *,
    context: Optional[BytesLike] = None,
) -> bool:
    """Whether ``signature`` is valid for ``message`` under ``public_key``.

    Returns ``True`` or ``False``: always check the result. A malformed
    signature, a different message or a different context give ``False``; a
    malformed public key raises :class:`InvalidKeyError`.
    """
    return _native.verify(
        _bytes("message", message),
        _bytes("signature", signature),
        _bytes("public_key", public_key),
        _optional_bytes("context", context),
    )


# ---- Keys ----


def public_key_from_secret(secret_key: BytesLike) -> bytes:
    """Recompute the public key that belongs to a secret key.

    Works for encryption secret keys and hybrid signing secret keys. Use it to
    recover a lost public key or to check that a public key really pairs with
    a secret key you hold. Raises :class:`UnsupportedError` for an
    ML-DSA-65-only signing key, whose public key cannot be recomputed from the
    secret.
    """
    return _native.public_key_from_secret(_bytes("secret_key", secret_key))
