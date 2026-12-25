"""The public API of the Python package: sizes, round trips, options and errors."""

from __future__ import annotations

import os
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

import pqc_vault

# ---- Sizes: the same numbers the Node.js package and the Rust crate document ----

KEM_PUBLIC = 1222
KEM_SECRET = 2438
SEAL_OVERHEAD = 1155
SIGN_PUBLIC = 1990
SIGN_SECRET = 70
SIGNATURE = 3379


@pytest.fixture(scope="module")
def kem():
    return pqc_vault.generate_keypair()


@pytest.fixture(scope="module")
def signer():
    return pqc_vault.generate_signing_keypair()


@pytest.fixture(scope="module")
def ml_dsa_signer():
    return pqc_vault.generate_signing_keypair(algorithm="ml-dsa-65")


def test_version_is_the_workspace_version():
    manifest = Path(__file__).resolve().parents[3] / "Cargo.toml"
    if not manifest.is_file():
        pytest.skip("not running from the repository")
    workspace = manifest.read_text(encoding="utf-8").split("[workspace.package]")[1]
    assert pqc_vault.__version__ == re.search(r'^version\s*=\s*"([^"]+)"', workspace, re.M)[1]


def test_everything_in_all_exists():
    for name in pqc_vault.__all__:
        assert hasattr(pqc_vault, name), name


# ---- Keys ----


def test_key_pair_sizes(kem, signer):
    assert (len(kem.public_key), len(kem.secret_key)) == (KEM_PUBLIC, KEM_SECRET)
    assert (len(signer.public_key), len(signer.secret_key)) == (SIGN_PUBLIC, SIGN_SECRET)


def test_key_pair_unpacks_public_first(kem):
    public_key, secret_key = kem
    assert public_key is kem.public_key and secret_key is kem.secret_key
    assert isinstance(kem, tuple)
    assert type(public_key) is bytes and type(secret_key) is bytes


def test_key_pair_repr_does_not_show_the_secret(kem):
    shown = repr(kem) + str(kem) + f"{kem}"
    assert "redacted" in shown
    assert kem.secret_key.hex()[:16] not in shown
    assert repr(kem.secret_key)[2:12] not in shown


def test_key_pairs_are_fresh():
    first, second = pqc_vault.generate_keypair(), pqc_vault.generate_keypair()
    assert first.public_key != second.public_key
    assert first.secret_key != second.secret_key


def test_public_key_from_secret(kem, signer):
    assert pqc_vault.public_key_from_secret(kem.secret_key) == kem.public_key
    assert pqc_vault.public_key_from_secret(signer.secret_key) == signer.public_key


def test_public_key_from_secret_is_unsupported_for_ml_dsa_only_keys(ml_dsa_signer):
    with pytest.raises(pqc_vault.UnsupportedError) as raised:
        pqc_vault.public_key_from_secret(ml_dsa_signer.secret_key)
    assert raised.value.code == "ERR_PQC_UNSUPPORTED"


def test_public_key_from_secret_refuses_other_bytes(kem):
    with pytest.raises(pqc_vault.InvalidKeyError):
        pqc_vault.public_key_from_secret(kem.public_key)
    with pytest.raises(pqc_vault.InvalidKeyError):
        pqc_vault.public_key_from_secret(b"")


# ---- Encryption ----


@pytest.mark.parametrize("size", [0, 1, 31, 32, 1000, 1 << 20])
def test_seal_open_round_trip(kem, size):
    data = bytes(i % 251 for i in range(size))
    sealed = pqc_vault.seal(data, kem.public_key)
    assert type(sealed) is bytes
    assert len(sealed) == size + SEAL_OVERHEAD
    assert pqc_vault.open(sealed, kem.secret_key) == data


def test_sealing_twice_gives_different_messages(kem):
    assert pqc_vault.seal(b"same", kem.public_key) != pqc_vault.seal(b"same", kem.public_key)


@pytest.mark.parametrize("convert", [bytes, bytearray, memoryview])
def test_bytes_like_inputs(kem, convert):
    sealed = pqc_vault.seal(
        convert(b"data"), convert(kem.public_key), aad=convert(b"where")
    )
    opened = pqc_vault.open(convert(sealed), convert(kem.secret_key), aad=convert(b"where"))
    assert opened == b"data"


def test_associated_data_must_match(kem):
    sealed = pqc_vault.seal(b"balance", kem.public_key, aad=b"accounts/7")
    assert pqc_vault.open(sealed, kem.secret_key, aad=b"accounts/7") == b"balance"
    for other in (b"accounts/8", b"", None):
        with pytest.raises(pqc_vault.DecryptionFailedError) as raised:
            pqc_vault.open(sealed, kem.secret_key, aad=other)
        assert raised.value.code == "ERR_PQC_DECRYPTION_FAILED"


def test_no_associated_data_is_the_same_as_empty(kem):
    sealed = pqc_vault.seal(b"x", kem.public_key)
    assert pqc_vault.open(sealed, kem.secret_key, aad=b"") == b"x"
    with pytest.raises(pqc_vault.DecryptionFailedError):
        pqc_vault.open(sealed, kem.secret_key, aad=b"something")


def test_wrong_key_fails(kem):
    other = pqc_vault.generate_keypair()
    sealed = pqc_vault.seal(b"secret", kem.public_key)
    with pytest.raises(pqc_vault.DecryptionFailedError):
        pqc_vault.open(sealed, other.secret_key)


def test_every_modified_message_is_refused(kem):
    sealed = pqc_vault.seal(b"do not touch", kem.public_key, aad=b"a")
    # One bit in every region: header, ML-KEM ciphertext, X25519 key, nonce,
    # encrypted data and tag.
    positions = sorted({*range(0, 8), 40, 600, 1100, 1120, 1135, len(sealed) - 20, len(sealed) - 1})
    for position in positions:
        modified = bytearray(sealed)
        modified[position] ^= 0x01
        with pytest.raises(pqc_vault.PqcVaultError):
            pqc_vault.open(modified, kem.secret_key, aad=b"a")
    for cut in (0, 1, 100, len(sealed) - 1):
        with pytest.raises(pqc_vault.PqcVaultError):
            pqc_vault.open(sealed[:cut], kem.secret_key, aad=b"a")
    with pytest.raises(pqc_vault.PqcVaultError):
        pqc_vault.open(sealed + b"\x00", kem.secret_key, aad=b"a")


def test_bytes_that_are_not_a_sealed_message(kem):
    for junk in (b"", b"not a sealed message", bytes(2000)):
        with pytest.raises(pqc_vault.InvalidCiphertextError) as raised:
            pqc_vault.open(junk, kem.secret_key)
        assert raised.value.code == "ERR_PQC_INVALID_CIPHERTEXT"


def test_seal_refuses_what_is_not_an_encryption_public_key(kem, signer):
    for not_a_key in (b"", bytes(KEM_PUBLIC), kem.secret_key, signer.public_key, kem.public_key[:-1]):
        with pytest.raises(pqc_vault.InvalidKeyError) as raised:
            pqc_vault.seal(b"x", not_a_key)
        assert raised.value.code == "ERR_PQC_INVALID_KEY"


def test_open_refuses_what_is_not_an_encryption_secret_key(kem, signer):
    sealed = pqc_vault.seal(b"x", kem.public_key)
    for not_a_key in (b"", kem.public_key, signer.secret_key, kem.secret_key[:-1]):
        with pytest.raises(pqc_vault.InvalidKeyError):
            pqc_vault.open(sealed, not_a_key)


def test_suite_1_is_the_format_of_0_1_x(kem):
    sealed = pqc_vault.seal(b"for an old reader", kem.public_key, suite=1)
    assert len(sealed) == len(b"for an old reader") + SEAL_OVERHEAD
    assert pqc_vault.open(sealed, kem.secret_key) == b"for an old reader"
    # The suite is read from the message: the two formats differ.
    assert sealed[:8] != pqc_vault.seal(b"for an old reader", kem.public_key)[:8]


def test_suite_1_cannot_carry_associated_data(kem):
    with pytest.raises(ValueError):
        pqc_vault.seal(b"x", kem.public_key, aad=b"a", suite=1)
    # Empty associated data is no associated data.
    assert pqc_vault.open(pqc_vault.seal(b"x", kem.public_key, aad=b"", suite=1), kem.secret_key) == b"x"


def test_suite_must_be_1_or_2(kem):
    for value in (0, 3, -1):
        with pytest.raises(ValueError):
            pqc_vault.seal(b"x", kem.public_key, suite=value)
    for value in ("2", 2.0, True, None):
        with pytest.raises(TypeError):
            pqc_vault.seal(b"x", kem.public_key, suite=value)


# ---- Signatures ----


def test_sign_and_verify(signer):
    signature = pqc_vault.sign(b"transfer 100 EUR", signer.secret_key)
    assert type(signature) is bytes and len(signature) == SIGNATURE
    assert pqc_vault.verify(b"transfer 100 EUR", signature, signer.public_key) is True
    assert pqc_vault.verify(b"transfer 9999 EUR", signature, signer.public_key) is False


def test_a_signature_only_verifies_under_its_context(signer):
    signature = pqc_vault.sign(b"m", signer.secret_key, context=b"payments")
    assert pqc_vault.verify(b"m", signature, signer.public_key, context=b"payments") is True
    assert pqc_vault.verify(b"m", signature, signer.public_key, context=b"login") is False
    assert pqc_vault.verify(b"m", signature, signer.public_key) is False
    plain = pqc_vault.sign(b"m", signer.secret_key)
    assert pqc_vault.verify(b"m", plain, signer.public_key, context=b"payments") is False
    assert pqc_vault.verify(b"m", plain, signer.public_key, context=b"") is True


def test_verify_with_another_key_is_false(signer):
    other = pqc_vault.generate_signing_keypair()
    signature = pqc_vault.sign(b"m", signer.secret_key)
    assert pqc_vault.verify(b"m", signature, other.public_key) is False


def test_every_modified_signature_is_false(signer):
    signature = pqc_vault.sign(b"m", signer.secret_key)
    for position in (0, 5, 6, 40, 69, 70, 2000, len(signature) - 1):
        modified = bytearray(signature)
        modified[position] ^= 0x01
        assert pqc_vault.verify(b"m", modified, signer.public_key) is False
    for junk in (b"", b"not a signature", signature[:-1], signature + b"\x00"):
        assert pqc_vault.verify(b"m", junk, signer.public_key) is False


def test_verify_refuses_what_is_not_a_signing_public_key(kem, signer):
    signature = pqc_vault.sign(b"m", signer.secret_key)
    for not_a_key in (b"", kem.public_key, signer.secret_key, signer.public_key[:-1]):
        with pytest.raises(pqc_vault.InvalidKeyError):
            pqc_vault.verify(b"m", signature, not_a_key)


def test_sign_refuses_what_is_not_a_signing_secret_key(kem, signer):
    for not_a_key in (b"", kem.secret_key, signer.public_key):
        with pytest.raises(pqc_vault.InvalidKeyError):
            pqc_vault.sign(b"m", not_a_key)


def test_context_is_at_most_255_bytes(signer):
    longest = bytes(255)
    signature = pqc_vault.sign(b"m", signer.secret_key, context=longest)
    assert pqc_vault.verify(b"m", signature, signer.public_key, context=longest) is True
    with pytest.raises(pqc_vault.ContextTooLongError) as raised:
        pqc_vault.sign(b"m", signer.secret_key, context=bytes(256))
    assert raised.value.code == "ERR_PQC_CONTEXT_TOO_LONG"


def test_ml_dsa_only_keys_of_0_1_x(ml_dsa_signer):
    signature = pqc_vault.sign(b"m", ml_dsa_signer.secret_key)
    assert len(signature) < SIGNATURE
    assert pqc_vault.verify(b"m", signature, ml_dsa_signer.public_key) is True
    assert pqc_vault.verify(b"other", signature, ml_dsa_signer.public_key) is False
    with pytest.raises(pqc_vault.UnsupportedError):
        pqc_vault.sign(b"m", ml_dsa_signer.secret_key, context=b"payments")


def test_algorithm_must_be_known():
    with pytest.raises(ValueError):
        pqc_vault.generate_signing_keypair(algorithm="rsa")
    with pytest.raises(TypeError):
        pqc_vault.generate_signing_keypair(algorithm=None)
    with pytest.raises(TypeError):
        pqc_vault.generate_signing_keypair("hybrid")  # keyword only


# ---- Arguments ----


def test_text_is_refused_where_bytes_are_expected(kem, signer):
    sealed = pqc_vault.seal(b"x", kem.public_key)
    signature = pqc_vault.sign(b"m", signer.secret_key)
    calls = [
        lambda: pqc_vault.seal("x", kem.public_key),
        lambda: pqc_vault.seal(b"x", "key"),
        lambda: pqc_vault.seal(b"x", kem.public_key, aad="a"),
        lambda: pqc_vault.open("sealed", kem.secret_key),
        lambda: pqc_vault.open(sealed, "key"),
        lambda: pqc_vault.open(sealed, kem.secret_key, aad="a"),
        lambda: pqc_vault.sign("m", signer.secret_key),
        lambda: pqc_vault.sign(b"m", None),
        lambda: pqc_vault.sign(b"m", signer.secret_key, context="c"),
        lambda: pqc_vault.verify("m", signature, signer.public_key),
        lambda: pqc_vault.verify(b"m", [1, 2], signer.public_key),
        lambda: pqc_vault.verify(b"m", signature, 7),
        lambda: pqc_vault.verify(b"m", signature, signer.public_key, context="c"),
        lambda: pqc_vault.public_key_from_secret("key"),
    ]
    for call in calls:
        with pytest.raises(TypeError, match="must be bytes, bytearray or memoryview"):
            call()


def test_options_are_keyword_only_and_known(kem, signer):
    sealed = pqc_vault.seal(b"x", kem.public_key)
    with pytest.raises(TypeError):
        pqc_vault.seal(b"x", kem.public_key, b"aad")
    with pytest.raises(TypeError):
        pqc_vault.open(sealed, kem.secret_key, b"aad")
    with pytest.raises(TypeError):
        pqc_vault.seal(b"x", kem.public_key, context=b"c")
    with pytest.raises(TypeError):
        pqc_vault.sign(b"m", signer.secret_key, aad=b"a")


# ---- Errors ----

CODES = {
    pqc_vault.InvalidKeyError: "ERR_PQC_INVALID_KEY",
    pqc_vault.InvalidCiphertextError: "ERR_PQC_INVALID_CIPHERTEXT",
    pqc_vault.DecryptionFailedError: "ERR_PQC_DECRYPTION_FAILED",
    pqc_vault.MessageTooLargeError: "ERR_PQC_MESSAGE_TOO_LARGE",
    pqc_vault.ContextTooLongError: "ERR_PQC_CONTEXT_TOO_LONG",
    pqc_vault.UnsupportedError: "ERR_PQC_UNSUPPORTED",
    pqc_vault.RandomnessUnavailableError: "ERR_PQC_RANDOMNESS_UNAVAILABLE",
    pqc_vault.InternalError: "ERR_PQC_INTERNAL",
}


def test_every_error_class_has_its_code_and_one_base():
    for error_class, code in CODES.items():
        assert error_class.code == code
        assert issubclass(error_class, pqc_vault.PqcVaultError)
        assert error_class.__module__ == "pqc_vault"
        assert error_class.__doc__
    assert issubclass(pqc_vault.PqcVaultError, Exception)
    assert len(set(CODES.values())) == len(CODES)


def test_error_messages_are_generic(kem):
    other = pqc_vault.generate_keypair()
    sealed = pqc_vault.seal(b"a very secret message", kem.public_key)
    with pytest.raises(pqc_vault.PqcVaultError) as raised:
        pqc_vault.open(sealed, other.secret_key)
    assert str(raised.value) == "decryption failed"
    assert raised.value.args == ("decryption failed",)


def test_a_panic_is_an_internal_error():
    hook = getattr(pqc_vault._native, "_panic_for_tests", None)
    if hook is None:
        # CI sets this where it builds with the hooks, so the test cannot be
        # skipped there by a build that lost them.
        assert not os.environ.get("PQC_VAULT_REQUIRE_TEST_HOOKS"), "built without test-hooks"
        pytest.skip("built without the test-hooks feature")
    with pytest.raises(pqc_vault.InternalError) as raised:
        hook()
    assert raised.value.code == "ERR_PQC_INTERNAL"
    assert str(raised.value) == "internal error"
    # The library still works afterwards.
    keys = pqc_vault.generate_keypair()
    assert pqc_vault.open(pqc_vault.seal(b"x", keys.public_key), keys.secret_key) == b"x"


# ---- Threads ----


def test_many_threads_at_once(kem, signer):
    def work(index: int) -> bool:
        data = f"record {index}".encode()
        aad = f"rows/{index}".encode()
        sealed = pqc_vault.seal(data, kem.public_key, aad=aad)
        signature = pqc_vault.sign(sealed, signer.secret_key, context=b"rows")
        return (
            pqc_vault.open(sealed, kem.secret_key, aad=aad) == data
            and pqc_vault.verify(sealed, signature, signer.public_key, context=b"rows")
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        assert all(pool.map(work, range(64)))
