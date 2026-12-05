"""
tests/test_pq_rfc9964_vectors.py — the official RFC 9964 Appendix A examples (ML-DSA-44/65/87
in JOSE and COSE), pinned against openvc's EXPERIMENTAL PQ lanes (ADR-0010 D3/D4).

Fixtures: ``tests/fixtures/rfc9964/`` (see its README for the figure each file comes from).
For every parameter set:

- JOSE: the JWK ``kid`` is the RFC 7638 / RFC 9964 §6 thumbprint; the seed derives the
  ``pub``; the private JWK loads; the compact JWS verifies over its signing input.
- COSE: the COSE_Key's ``kid`` (label 2) is its RFC 9679 COSE Key Thumbprint; its public
  part converts with ``cose_key_to_jwk(allow_pq=True)``; the tagged COSE_Sign1 verifies
  with ``verify_sign1(allow_pq=True)`` and is refused without the opt-in.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

from openvc import cbor, cose
from openvc.keys import (
    InvalidKey,
    MLDSASigningKey,
    jwk_thumbprint,
    mldsa_available,
    verify_signature,
)

pytestmark = pytest.mark.skipif(
    not mldsa_available(), reason="ML-DSA needs cryptography>=48 built against OpenSSL>=3.5")

FIXTURES = Path(__file__).parent / "fixtures" / "rfc9964"
ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
COSE_ALG = {"ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50}


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _load(lane: str, alg: str) -> dict:
    return json.loads((FIXTURES / f"{lane}_{alg.lower()}.json").read_text(encoding="utf-8"))


def _public(jwk: dict) -> dict:
    return {"kty": jwk["kty"], "alg": jwk["alg"], "pub": jwk["pub"]}


def _cose_key_thumbprint(cose_key: dict) -> bytes:
    """RFC 9679 §3 with the RFC 9964 §6 required AKP parameters (kty 1, alg 3, pub -1),
    deterministically encoded (openvc.cbor.encode is RFC 8949 §4.2.1), SHA-256."""
    return hashlib.sha256(cbor.encode({k: cose_key[k] for k in (1, 3, -1)})).digest()


# --------------------------------------------------------------------------- #
# JOSE (Appendix A.1)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("alg", ALGS)
def test_jose_jwk_thumbprint_is_the_kid(alg):
    jwk = _load("jose", alg)["jwk"]
    assert jwk["alg"] == alg and jwk["kty"] == "AKP"
    assert jwk_thumbprint(jwk) == jwk["kid"]
    assert jwk_thumbprint(_public(jwk)) == jwk["kid"]        # private and public agree


@pytest.mark.parametrize("alg", ALGS)
def test_jose_seed_derives_pub(alg):
    v = _load("jose", alg)
    seed = bytes.fromhex(v["priv"])
    assert _b64d(v["jwk"]["priv"]) == seed
    sk = MLDSASigningKey.from_seed(seed, "k", alg=alg)
    assert sk.public_jwk()["pub"] == v["jwk"]["pub"]
    assert _b64d(v["jwk"]["pub"]).hex() == v["raw_public_key"]
    # the RFC's private JWK (with its kid) loads, and its pub is consistent with the seed
    assert MLDSASigningKey.from_jwk(v["jwk"], "k").public_jwk() == _public(v["jwk"])


@pytest.mark.parametrize("alg", ALGS)
def test_jose_jws_verifies(alg):
    v = _load("jose", alg)
    jwk = v["jwk"]
    header_b64, payload_b64, sig_b64 = v["jws"].split(".")
    header = json.loads(_b64d(header_b64))
    assert header == {"alg": alg, "kid": jwk["kid"]}
    signing_input = f"{header_b64}.{payload_b64}".encode()
    signature = _b64d(sig_b64)
    assert signing_input.hex() == v["raw_to_be_signed"]
    assert signature.hex() == v["raw_signature"]
    assert verify_signature(
        alg=alg, public_jwk=_public(jwk), signing_input=signing_input, signature=signature)
    assert not verify_signature(
        alg=alg, public_jwk=_public(jwk), signing_input=signing_input + b"x",
        signature=signature)


@pytest.mark.parametrize("alg", ALGS)
def test_jose_jws_key_bound_to_its_alg(alg):
    v = _load("jose", alg)
    header_b64, payload_b64, sig_b64 = v["jws"].split(".")
    other = next(a for a in ALGS if a != alg)
    with pytest.raises(InvalidKey):
        verify_signature(alg=other, public_jwk=_public(v["jwk"]),
                         signing_input=f"{header_b64}.{payload_b64}".encode(),
                         signature=_b64d(sig_b64))


# --------------------------------------------------------------------------- #
# COSE (Appendix A.2)
# --------------------------------------------------------------------------- #

def _cose(alg: str) -> tuple[dict, dict]:
    v = _load("cose", alg)
    return v, cbor.decode(bytes.fromhex(v["key"]))


@pytest.mark.parametrize("alg", ALGS)
def test_cose_key_shape_and_seed(alg):
    v, key = _cose(alg)
    assert key[1] == 7 and key[3] == COSE_ALG[alg]
    assert key[-1].hex() == v["raw_public_key"]
    assert key[-2] == bytes.fromhex(v["priv"])
    sk = MLDSASigningKey.from_seed(key[-2], "k", alg=alg)
    assert _b64d(sk.public_jwk()["pub"]) == key[-1]


@pytest.mark.parametrize("alg", ALGS)
def test_cose_key_thumbprint_is_the_kid(alg):
    _, key = _cose(alg)
    assert _cose_key_thumbprint(key) == key[2]


@pytest.mark.parametrize("alg", ALGS)
def test_cose_key_converts_to_akp_jwk(alg):
    v, key = _cose(alg)
    public = {k: val for k, val in key.items() if k != -2}
    jwk = cose.cose_key_to_jwk(public, allow_pq=True)
    assert jwk == {"kty": "AKP", "alg": alg, "pub": _b64e(key[-1])}
    # the COSE and JOSE examples are the same all-zeros-seed key
    assert jwk_thumbprint(jwk) == _load("jose", alg)["jwk"]["kid"]
    with pytest.raises(cose.CoseMalformed):                  # the RFC key carries priv (-2)
        cose.cose_key_to_jwk(key, allow_pq=True)
    with pytest.raises(cose.CoseUnsupportedAlgorithm):
        cose.cose_key_to_jwk(public)


@pytest.mark.parametrize("alg", ALGS)
def test_cose_sign1_verifies_with_opt_in(alg):
    v, key = _cose(alg)
    raw = bytes.fromhex(v["sign1"])
    assert raw[0] == 0xD2                                    # tag 18, COSE_Sign1
    sign1 = cose.parse_sign1(cbor.decode(raw))
    assert sign1.alg == COSE_ALG[alg]
    assert sign1.protected_header.get(4) == key[2]           # kid = the COSE key thumbprint
    assert sign1.signature.hex() == v["raw_signature"]
    jwk = cose.cose_key_to_jwk({k: val for k, val in key.items() if k != -2}, allow_pq=True)
    assert cose.verify_sign1(sign1, public_jwk=jwk, allow_pq=True) is True
    assert cose._tbs("Signature1", sign1.protected, b"", sign1.payload).hex() == \
        v["raw_to_be_signed"]
    assert cose.verify_sign1(sign1, public_jwk=jwk, external_aad=b"x", allow_pq=True) is False


@pytest.mark.parametrize("alg", ALGS)
def test_cose_sign1_refused_without_opt_in(alg):
    v, key = _cose(alg)
    sign1 = cose.parse_sign1(cbor.decode(bytes.fromhex(v["sign1"])))
    jwk = {"kty": "AKP", "alg": alg, "pub": _b64e(key[-1])}
    with pytest.raises(cose.CoseUnsupportedAlgorithm):
        cose.verify_sign1(sign1, public_jwk=jwk)
