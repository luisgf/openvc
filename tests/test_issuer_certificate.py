"""
tests/test_issuer_certificate.py — ``VerificationResult.issuer_certificate_pem``: the leaf of the
``x5c`` chain that vouched for the issuer's key (#127).

draft-ietf-oauth-sd-jwt-vc-28 §2.5 takes the subject of that certificate as the issuer. openvc
reports the ``iss`` that the certificate is bound to, and nothing on the result said which
certificate it was: a caller had to go back to the header, where nothing is validated.

So the field must hold the leaf that passed the checks, and ``None`` whenever the key came from
anywhere else, an ``x5c`` header that was not used included. It is text: a result can be pickled
and dumped to JSON, and a certificate object can be neither.

Self-contained (tests/ is not a package): the PKI, the web key and the DIDs are made here, and
nothing touches the network. ``test_interop_vectors.py`` has the same check on a real capture.
"""
from __future__ import annotations

import asyncio
import base64
import dataclasses
import datetime as dt
import json
import pickle

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from openvc import (
    verify_credential,
    verify_credential_async,
    verify_many,
    verify_many_async,
    verify_vp_token,
)
from openvc.keys import P256SigningKey
from openvc.multibase import encode_multibase
from openvc.proof.di_jcs import EcdsaJcsProofSuite
from openvc.proof.sd_jwt import SdJwtVcProofSuite
from openvc.proof.vp_jwt import VpJwtProofSuite

ISS, OTHER_ISS = "https://issuer.example", "https://other.example"
V2 = "https://www.w3.org/ns/credentials/v2"
NONCE, CLIENT_ID = "n-0S6_WzA2Mj", "x509_san_dns:verifier.example"
_NOW = dt.datetime.now(dt.timezone.utc)

MODES = pytest.mark.parametrize("mode", ["sync", "async"])


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


# --------------------------------------------------------------------------- #
# root -> intermediate -> two leaves, a web key and two did:key
# --------------------------------------------------------------------------- #

def _cert(subject, issuer, public_key, signer, *, ca=False, iss=None):
    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
        .public_key(public_key).serial_number(x509.random_serial_number())
        .not_valid_before(_NOW - dt.timedelta(days=1))
        .not_valid_after(_NOW + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False),
                       critical=True))
    if iss:
        builder = builder.add_extension(x509.SubjectAlternativeName(
            [x509.UniformResourceIdentifier(iss)]), critical=False)
    return builder.sign(signer, hashes.SHA256())


_root, _inter, _leaf, _other = (ec.generate_private_key(ec.SECP256R1()) for _ in range(4))
ROOT = _cert("root", "root", _root.public_key(), _root, ca=True)
INTERMEDIATE = _cert("intermediate", "root", _inter.public_key(), _root, ca=True)
LEAF = _cert("University One", "intermediate", _leaf.public_key(), _inter, iss=ISS)
OTHER_LEAF = _cert("University Two", "intermediate", _other.public_key(), _inter, iss=OTHER_ISS)


def _x5c(*chain):
    return [base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode() for c in chain]


def _did_key():
    private = ec.generate_private_key(ec.SECP256R1())
    raw = P256SigningKey(private, kid="_").public_key_raw(compressed=True)
    mb = encode_multibase(bytes([0x80, 0x24]) + raw)
    return P256SigningKey(private, kid=f"did:key:{mb}#{mb}"), f"did:key:{mb}"


LEAF_SK, OTHER_SK = P256SigningKey(_leaf, kid="leaf"), P256SigningKey(_other, kid="other")
WEB = P256SigningKey.generate(kid="web")
SELF, SELF_DID = _did_key()
HOLDER, HOLDER_DID = _did_key()


def _jws(header, payload, key) -> str:
    signed = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(payload).encode())}"
    return f"{signed}.{_b64(key.sign(signed.encode('ascii')))}"


def _sd_jwt_vc(iss, key, **header) -> str:
    return _jws({"alg": "ES256", "typ": "dc+sd-jwt", **header},
                {"iss": iss, "vct": "urn:example:pid", "cnf": {"jwk": HOLDER.public_jwk()}},
                key) + "~"


def _vc_jwt(iss, key, **header) -> str:
    vc = {"@context": [V2], "type": ["VerifiableCredential"], "issuer": iss,
          "credentialSubject": {"id": HOLDER_DID}}
    return _jws({"alg": "ES256", "typ": "JWT", **header}, {"iss": iss, "vc": vc}, key)


LANES = pytest.mark.parametrize("mint", [_sd_jwt_vc, _vc_jwt], ids=["sd-jwt-vc", "vc-jwt"])


def _metadata(_url):
    return {"issuer": ISS, "jwks": {"keys": [{**WEB.public_jwk(), "kid": "web"}]}}


async def _metadata_async(url):
    return _metadata(url)


def _verify(mode, credential, *, anchors=(ROOT,)):
    if mode == "sync":
        return verify_credential(credential, x5c_trust_anchors=anchors,
                                 jwt_vc_issuer_fetch=_metadata)
    return asyncio.run(verify_credential_async(
        credential, x5c_trust_anchors=anchors, jwt_vc_issuer_fetch=_metadata_async))


def _enveloped(token):
    media = "dc+sd-jwt" if "~" in token else "vc+jwt"
    return {"@context": [V2], "type": "EnvelopedVerifiableCredential",
            "id": f"data:application/{media},{token}"}


def _is(result, certificate) -> bool:
    return x509.load_pem_x509_certificate(result.issuer_certificate_pem.encode()) == certificate


# --------------------------------------------------------------------------- #
# the certificate that vouched for the key
# --------------------------------------------------------------------------- #

@MODES
@LANES
@pytest.mark.parametrize("wrap", [lambda token: token, _enveloped], ids=["bare", "enveloped"])
def test_the_leaf_of_the_validated_chain_is_reported(mode, mint, wrap):
    result = _verify(mode, wrap(mint(ISS, LEAF_SK, x5c=_x5c(LEAF, INTERMEDIATE))))
    assert _is(result, LEAF)
    assert result.issuer == ISS                            # the iss, not the subject


@MODES
@LANES
@pytest.mark.parametrize("key, iss, header, anchors", [
    (SELF, SELF_DID, {"kid": SELF.kid}, [ROOT]),
    (WEB, ISS, {"kid": "web"}, [ROOT]),
    (WEB, ISS, {"kid": "web", "x5c": []}, [ROOT]),
    (WEB, ISS, {"kid": "web", "x5c": _x5c(LEAF, INTERMEDIATE)}, None),
], ids=["did", "issuer-metadata", "empty-x5c", "x5c-that-was-not-used"])
def test_a_key_from_anywhere_else_reports_none(mode, mint, key, iss, header, anchors):
    # The last one has a chain in its header that would validate, for a key that did not sign.
    # No anchors were passed, so nothing read it, and nothing may present it as verified.
    result = _verify(mode, mint(iss, key, **header), anchors=anchors)
    assert result.issuer == iss
    assert result.issuer_certificate_pem is None


@MODES
def test_a_data_integrity_credential_reports_none(mode):
    credential = EcdsaJcsProofSuite().add_proof(
        {"@context": [V2], "type": ["VerifiableCredential"], "issuer": SELF_DID,
         "credentialSubject": {"id": HOLDER_DID}},
        signing_key=SELF, verification_method=SELF.kid)
    assert _verify(mode, credential).issuer_certificate_pem is None


@MODES
def test_each_item_of_a_batch_reports_its_own(mode):
    batch = [_sd_jwt_vc(ISS, LEAF_SK, x5c=_x5c(LEAF, INTERMEDIATE)),
             _vc_jwt(SELF_DID, SELF, kid=SELF.kid),
             _vc_jwt(OTHER_ISS, OTHER_SK, x5c=_x5c(OTHER_LEAF, INTERMEDIATE))]
    if mode == "sync":
        results = verify_many(batch, x5c_trust_anchors=[ROOT])
    else:
        results = asyncio.run(verify_many_async(batch, x5c_trust_anchors=[ROOT]))
    first, by_did, last = (item.result for item in results)
    assert _is(first, LEAF) and _is(last, OTHER_LEAF)
    assert by_did.issuer_certificate_pem is None


# --------------------------------------------------------------------------- #
# through OpenID4VP
# --------------------------------------------------------------------------- #

def _as_sd_jwt():
    token = _sd_jwt_vc(ISS, LEAF_SK, x5c=_x5c(LEAF, INTERMEDIATE))
    return {"format": "dc+sd-jwt"}, SdJwtVcProofSuite().create_presentation(
        token, holder_key=HOLDER, audience=CLIENT_ID, nonce=NONCE)


def _as_vp_jwt():
    token = _vc_jwt(ISS, LEAF_SK, x5c=_x5c(LEAF, INTERMEDIATE))
    return {"format": "jwt_vc_json"}, VpJwtProofSuite().sign(
        [token], holder_key=HOLDER, audience=CLIENT_ID, nonce=NONCE)


def _as_ldp_vp():
    token = _vc_jwt(ISS, LEAF_SK, x5c=_x5c(LEAF, INTERMEDIATE))
    vp = {"@context": [V2], "type": ["VerifiablePresentation"], "holder": HOLDER_DID,
          "verifiableCredential": [_enveloped(token)]}
    return {"format": "ldp_vc"}, EcdsaJcsProofSuite().add_proof(
        vp, signing_key=HOLDER, verification_method=HOLDER.kid,
        proof_purpose="authentication", challenge=NONCE, domain=CLIENT_ID)


def _as_bare_vc():
    return ({"format": "jwt_vc_json", "require_cryptographic_holder_binding": False},
            _vc_jwt(ISS, LEAF_SK, x5c=_x5c(LEAF, INTERMEDIATE)))


@pytest.mark.parametrize("present", [_as_sd_jwt, _as_vp_jwt, _as_ldp_vp, _as_bare_vc],
                         ids=["dc+sd-jwt", "jwt_vc_json", "ldp_vc", "bare-vc"])
def test_every_presentation_lane_reports_it(present):
    query, shown = present()
    (answer,) = verify_vp_token(
        {"q": [shown]}, dcql_query={"credentials": [{"id": "q", **query}]}, nonce=NONCE,
        client_id=CLIENT_ID, x5c_trust_anchors=[ROOT]).for_query("q")
    (credential,) = answer.credentials
    assert _is(credential, LEAF)


# --------------------------------------------------------------------------- #
# the shape of the result
# --------------------------------------------------------------------------- #

@LANES
def test_a_result_is_still_plain_data(mint):
    # Both worked for an x5c token before the field existed, and both fail on an
    # x509.Certificate: results cross process boundaries and go into JSON audit logs.
    result = _verify("sync", mint(ISS, LEAF_SK, x5c=_x5c(LEAF, INTERMEDIATE)))
    assert pickle.loads(pickle.dumps(result)) == result
    dumped = json.loads(json.dumps(dataclasses.asdict(result)))
    assert dumped["issuer_certificate_pem"] == LEAF.public_bytes(
        serialization.Encoding.PEM).decode()
