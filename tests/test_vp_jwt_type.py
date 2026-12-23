"""
tests/test_vp_jwt_type.py — the VP-JWT lane requires `vp.type` to include
`VerifiablePresentation` (VCDM 2.0 §4.13, #403), as the ldp_vc lane does. Every token is
really signed and valid in all other respects, so a refusal is the type check. All offline.
"""
from __future__ import annotations

import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from openvc import VerificationPolicy, verify_vp_token
from openvc.keys import P256SigningKey
from openvc.multibase import encode_multibase
from openvc.openid4vp import FORMAT_JWT_VC
from openvc.proof._jws import sign_compact
from openvc.proof.vc_jwt import ClaimsInvalid, VcJwtProofSuite
from openvc.proof.vp_jwt import VpJwtProofSuite

V2 = "https://www.w3.org/ns/credentials/v2"
CLIENT_ID, NONCE = "https://verifier.example", "chal-403"
VP = "VerifiablePresentation"
_ABSENT = object()
_MC_P256 = bytes([0x80, 0x24])                     # multicodec p256-pub (0x1200) varint

_REFUSED = [
    pytest.param(_ABSENT, id="no-type"),
    pytest.param(None, id="null"),
    pytest.param("", id="empty-string"),
    pytest.param([], id="empty-list"),
    pytest.param("VerifiableCredential", id="credential-string"),
    pytest.param(["VerifiableCredential"], id="credential-list"),
    pytest.param(7, id="number"),
    pytest.param({VP: True}, id="object-key"),
    pytest.param([[VP]], id="nested-list"),
    pytest.param("verifiablepresentation", id="other-case"),
    pytest.param("X" + VP, id="superstring"),
]
_ACCEPTED = [
    pytest.param(VP, id="string"),
    pytest.param([VP], id="list"),
    pytest.param([VP, "VerifiableCredential"], id="list-with-one-more"),
]


def _did_key() -> tuple[P256SigningKey, str]:
    """(signing key named by its did:key verification method, did) — resolvable offline."""
    priv = ec.generate_private_key(ec.SECP256R1())
    raw = P256SigningKey(priv, kid="_").public_key_raw(compressed=True)
    mb = encode_multibase(_MC_P256 + raw)
    return P256SigningKey(priv, kid=f"did:key:{mb}#{mb}"), f"did:key:{mb}"


def _presentation(vp_type) -> tuple[str, str]:
    """A signed VP-JWT with one real credential and `vp.type` = *vp_type*; also the holder."""
    issuer_key, issuer_did = _did_key()
    holder_key, holder_did = _did_key()
    vc = VcJwtProofSuite().sign(
        {"@context": [V2], "type": ["VerifiableCredential"], "issuer": issuer_did,
         "credentialSubject": {"id": holder_did}},
        signing_key=issuer_key)
    vp = {"@context": [V2], "holder": holder_did, "verifiableCredential": [vc]}
    if vp_type is not _ABSENT:
        vp["type"] = vp_type
    now = int(time.time())
    token = sign_compact(
        {"alg": holder_key.alg, "typ": "JWT", "kid": holder_key.kid},
        {"iss": holder_did, "aud": CLIENT_ID, "nonce": NONCE,
         "iat": now, "nbf": now, "exp": now + 300, "vp": vp},
        signing_key=holder_key)
    return token, holder_did


def _verify(token):
    return VpJwtProofSuite().verify(
        token, audience=CLIENT_ID, nonce=NONCE,
        policy=VerificationPolicy(require_status=False))


def _verify_token(token):
    return verify_vp_token(
        {"q": [token]}, dcql_query={"credentials": [{"id": "q", "format": FORMAT_JWT_VC}]},
        nonce=NONCE, client_id=CLIENT_ID)


@pytest.mark.parametrize("vp_type", _REFUSED)
def test_vp_type_is_refused(vp_type):
    token, _ = _presentation(vp_type)
    with pytest.raises(ClaimsInvalid, match=r"vp\.type must include VerifiablePresentation"):
        _verify(token)


@pytest.mark.parametrize("vp_type", _ACCEPTED)
def test_vp_type_is_accepted(vp_type):
    token, holder = _presentation(vp_type)
    result = _verify(token)
    assert result.holder == holder
    assert len(result.credentials) == 1


def test_verify_vp_token_refuses_an_untyped_presentation():
    token, _ = _presentation(_ABSENT)
    with pytest.raises(ClaimsInvalid, match=r"vp\.type must include VerifiablePresentation"):
        _verify_token(token)


def test_verify_vp_token_accepts_a_typed_presentation():
    token, holder = _presentation([VP])
    (presentation,) = _verify_token(token).for_query("q")
    assert presentation.holder == holder


def test_a_presentation_signed_by_the_suite_verifies():
    holder_key, holder_did = _did_key()
    token = VpJwtProofSuite().sign(
        [], holder_key=holder_key, audience=CLIENT_ID, nonce=NONCE)
    assert _verify(token).holder == holder_did
