"""
tests/test_jwe_input_types.py — `decrypt_compact` types its caller's mistakes (#392).

A *token* that is no ``str`` (a framework that hands over ``bytes``) and a *key* that is no
``KeyAgreementKey`` are refused as :class:`~openvc.jwe.JweMalformed`, never as a bare
``TypeError`` / ``AttributeError``, both directly and through
``openvc.verify_encrypted_vp_response``. The bad key is always paired with a real,
decryptable JWE, and the bad token with a real key, so only the check under test can fail.
"""
from __future__ import annotations

import base64
import json
import os

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from openvc import verify_encrypted_vp_response
from openvc.jwe import JweMalformed, _concat_kdf, decrypt_compact
from openvc.keys import P256KeyAgreementKey, P256SigningKey

_PLAINTEXT = b'{"vp_token":{}}'


def _b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _b64u_d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _encrypt(recipient_jwk, plaintext):
    """Test-only JWE producer (direct ECDH-ES + A128GCM): the wallet side."""
    eph = ec.generate_private_key(ec.SECP256R1())
    rx = int.from_bytes(_b64u_d(recipient_jwk["x"]), "big")
    ry = int.from_bytes(_b64u_d(recipient_jwk["y"]), "big")
    z = eph.exchange(ec.ECDH(), ec.EllipticCurvePublicNumbers(rx, ry, ec.SECP256R1()).public_key())
    en = eph.public_key().public_numbers()
    header = {"alg": "ECDH-ES", "enc": "A128GCM",
              "epk": {"kty": "EC", "crv": "P-256",
                      "x": _b64u(en.x.to_bytes(32, "big")), "y": _b64u(en.y.to_bytes(32, "big"))}}
    cek = _concat_kdf(z, 128, b"A128GCM", b"", b"")
    protected = _b64u(json.dumps(header, separators=(",", ":")).encode())
    iv = os.urandom(12)
    ct_tag = AESGCM(cek).encrypt(iv, plaintext, protected.encode())
    return f"{protected}..{_b64u(iv)}.{_b64u(ct_tag[:-16])}.{_b64u(ct_tag[-16:])}"


class _CustomBackend:
    """A caller's own backend with the three documented members."""
    crv = "P-256"

    def __init__(self, inner):
        self._inner = inner

    @property
    def kid(self):
        return self._inner.kid

    def agree(self, peer_public_jwk):
        return self._inner.agree(peer_public_jwk)


class _AgreeOnly:
    """Would decrypt, but lacks ``crv`` and ``kid``."""

    def __init__(self, inner):
        self.agree = inner.agree


@pytest.fixture(scope="module")
def recipient():
    return P256KeyAgreementKey.generate(kid="verifier#enc")


def _direct(token, key):
    return decrypt_compact(token, key=key)


def _through_vp_response(token, key):
    return verify_encrypted_vp_response(
        token, key=key, nonce="n-0S6_WzA2Mj", client_id="https://verifier.example",
        dcql_query={"credentials": [{"id": "c", "format": "dc+sd-jwt"}]})


_ENTRY_POINTS = pytest.mark.parametrize(
    "call", [_direct, _through_vp_response], ids=["decrypt_compact", "vp_response"])


@_ENTRY_POINTS
@pytest.mark.parametrize("token", [
    b"SECRET.b.c.d.e", bytearray(b"SECRET.b.c.d.e"), None, ["SECRET"], 4242424242,
], ids=["bytes", "bytearray", "none", "list", "int"])
def test_non_str_token_is_typed(recipient, call, token):
    with pytest.raises(JweMalformed) as excinfo:
        call(token, recipient)
    assert excinfo.type is JweMalformed
    message = str(excinfo.value)
    assert f"JWE token must be a str, not {type(token).__name__}" == message
    assert "SECRET" not in message and "4242" not in message


@_ENTRY_POINTS
@pytest.mark.parametrize("make_key", [
    lambda r: P256SigningKey.generate(kid="signer"),
    lambda r: None,
    lambda r: r.public_jwk(),
    _AgreeOnly,
], ids=["signing-key", "none", "jwk-dict", "agree-only"])
def test_non_key_agreement_key_is_typed(recipient, call, make_key):
    token = _encrypt(recipient.public_jwk(), _PLAINTEXT)
    key = make_key(recipient)
    with pytest.raises(JweMalformed) as excinfo:
        call(token, key)
    assert excinfo.type is JweMalformed
    message = str(excinfo.value)
    assert "KeyAgreementKey (crv, kid and agree)" in message
    assert message.endswith(f"not {type(key).__name__}")


@pytest.mark.parametrize("wrap", [lambda r: r, _CustomBackend], ids=["p256", "custom"])
def test_key_agreement_backends_still_decrypt(recipient, wrap):
    token = _encrypt(recipient.public_jwk(), _PLAINTEXT)
    assert decrypt_compact(token, key=wrap(recipient)) == _PLAINTEXT
