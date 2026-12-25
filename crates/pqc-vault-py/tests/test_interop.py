"""Keys, sealed messages and signatures written by the Rust crate and the Node.js
package must work here, and the other way round.

The vectors are the ones the Rust core tests against (`interop.rs`): test-only
keys generated with pqc-vault 0.1.4 and 0.2.0. Never use them elsewhere.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import pqc_vault

VECTORS = Path(__file__).resolve().parents[2] / "pqc-vault-core" / "tests" / "vectors"


def load(name: str):
    path = VECTORS / name
    if not path.is_file():
        pytest.skip("not running from the repository")
    vector = json.loads(path.read_text(encoding="utf-8"))
    return lambda key: bytes.fromhex(vector[key])


@pytest.fixture(scope="module")
def v014():
    return load("interop-0.1.4.json")


@pytest.fixture(scope="module")
def v020():
    return load("interop-0.2.0.json")


# ---- pqc-vault 0.1.4 ----


def test_opens_what_0_1_4_sealed(v014):
    assert pqc_vault.open(v014("sealed"), v014("kem_secret")) == v014("message_hex")


def test_verifies_what_0_1_4_signed(v014):
    message, signature, public = v014("message_hex"), v014("signature"), v014("sign_public")
    assert pqc_vault.verify(message, signature, public) is True
    assert pqc_vault.verify(message + b"!", signature, public) is False


def test_seals_to_a_key_of_0_1_4(v014):
    sealed = pqc_vault.seal(b"new build to old key", v014("kem_public"))
    assert pqc_vault.open(sealed, v014("kem_secret")) == b"new build to old key"
    legacy = pqc_vault.seal(b"old format", v014("kem_public"), suite=1)
    assert pqc_vault.open(legacy, v014("kem_secret")) == b"old format"


def test_signs_with_a_key_of_0_1_4(v014):
    signature = pqc_vault.sign(b"signed here", v014("sign_secret"))
    assert pqc_vault.verify(b"signed here", signature, v014("sign_public")) is True


# ---- pqc-vault 0.2.0 ----


def test_opens_what_0_2_0_sealed(v020):
    secret, message = v020("kem_secret"), v020("message_hex")
    assert pqc_vault.open(v020("sealed_v2"), secret) == message
    assert pqc_vault.open(v020("sealed_v1"), secret) == message
    assert pqc_vault.open(v020("sealed_v2_aad"), secret, aad=v020("aad_hex")) == message


def test_associated_data_of_0_2_0_must_match(v020):
    with pytest.raises(pqc_vault.DecryptionFailedError):
        pqc_vault.open(v020("sealed_v2_aad"), v020("kem_secret"))
    with pytest.raises(pqc_vault.DecryptionFailedError):
        pqc_vault.open(v020("sealed_v2"), v020("kem_secret"), aad=v020("aad_hex"))


def test_verifies_what_0_2_0_signed(v020):
    message = v020("message_hex")
    hybrid_public = v020("hybrid_sign_public")
    assert pqc_vault.verify(message, v020("hybrid_signature"), hybrid_public) is True
    assert (
        pqc_vault.verify(
            message, v020("hybrid_signature_context"), hybrid_public, context=v020("context_hex")
        )
        is True
    )
    assert pqc_vault.verify(message, v020("hybrid_signature_context"), hybrid_public) is False
    assert pqc_vault.verify(message, v020("ml_dsa_signature"), v020("ml_dsa_sign_public")) is True


def test_a_signature_does_not_verify_under_the_other_scheme(v020):
    message = v020("message_hex")
    assert pqc_vault.verify(message, v020("ml_dsa_signature"), v020("hybrid_sign_public")) is False
    assert pqc_vault.verify(message, v020("hybrid_signature"), v020("ml_dsa_sign_public")) is False


def test_public_keys_of_0_2_0_are_recomputed(v020):
    assert pqc_vault.public_key_from_secret(v020("kem_secret")) == v020("kem_public")
    assert pqc_vault.public_key_from_secret(v020("hybrid_sign_secret")) == v020("hybrid_sign_public")


def test_seals_and_signs_with_keys_of_0_2_0(v020):
    sealed = pqc_vault.seal(b"from python", v020("kem_public"), aad=b"where")
    assert pqc_vault.open(sealed, v020("kem_secret"), aad=b"where") == b"from python"
    signature = pqc_vault.sign(b"from python", v020("hybrid_sign_secret"), context=b"purpose")
    assert (
        pqc_vault.verify(b"from python", signature, v020("hybrid_sign_public"), context=b"purpose")
        is True
    )
