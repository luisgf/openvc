"""
tests/test_require_x5c.py — ``VerificationPolicy.require_x5c``: the issuer's key comes from an
``x5c`` chain or from nowhere (#127).

draft-ietf-oauth-sd-jwt-vc-28 §2.5 leaves the choice of how to find the issuer's key to the
policy of the recipient, not to the credential. With ``x5c_trust_anchors`` configured openvc
lets the token choose: one with no ``x5c`` is resolved from its ``iss``, so a self-issued DID
verifies on a verifier that only means to accept certificates. That stays the default.
``require_x5c=True`` refuses such a token before its key is looked up.

How the refusals are kept honest: every token that the flag refuses is first shown to verify
without it, with the same anchors and resolvers, and every way to look a key up is counted, so
"before any lookup" is measured.

Self-contained (tests/ is not a package): the PKI, the web key and the DIDs are made here, and
nothing touches the network.
"""
from __future__ import annotations

import asyncio
import base64
import datetime as dt
import json

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from openvc import (
    VerificationPolicy,
    verify_credential,
    verify_credential_async,
    verify_encrypted_vp_response,
    verify_many,
    verify_many_async,
    verify_vp_token,
)
from openvc.did.did_jwk import DidJwkResolver
from openvc.keys import P256KeyAgreementKey, P256SigningKey
from openvc.multibase import encode_multibase
from openvc.openid4vp import OpenID4VPError
from openvc.proof.di_jcs import EcdsaJcsProofSuite
from openvc.proof.sd_jwt import SdJwtVcProofSuite
from openvc.proof.vp_jwt import VpJwtProofSuite
from openvc.resolvers import default_status_list_token_resolver
from openvc.schema import SchemaResolutionError
from openvc.status import build_status_list_token
from openvc.verify import (
    _CRYPTOSUITE_FORMAT,
    _PQ_CRYPTOSUITE_FORMAT,
    InvalidPolicy,
    KeyResolutionFailed,
)

ISS = "https://issuer.example"
V2 = "https://www.w3.org/ns/credentials/v2"
NONCE, CLIENT_ID = "n-0S6_WzA2Mj", "x509_san_dns:verifier.example"
REFUSED = "require_x5c"
_NOW = dt.datetime.now(dt.timezone.utc)

MODES = pytest.mark.parametrize("mode", ["sync", "async"])


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


# --------------------------------------------------------------------------- #
# a PKI, a web key and self-issued DIDs
# --------------------------------------------------------------------------- #

def _cert(subject, issuer, public_key, signer, *, ca=False, san=None):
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
    if san:
        builder = builder.add_extension(x509.SubjectAlternativeName(san), critical=False)
    return builder.sign(signer, hashes.SHA256())


def _der(certificate) -> str:
    return base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode()


_root_key, _leaf_key, _other_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
_SAN = [x509.UniformResourceIdentifier(ISS)]
ROOT = _cert("root", "root", _root_key.public_key(), _root_key, ca=True)
LEAF = _der(_cert("leaf", "root", _leaf_key.public_key(), _root_key, san=_SAN))
LEAF_NO_SAN = _der(_cert("leaf", "root", _leaf_key.public_key(), _root_key))
LEAF_STRANGER = _der(_cert("leaf", "other root", _leaf_key.public_key(), _other_key, san=_SAN))

LEAF_SK = P256SigningKey(_leaf_key, kid="leaf")
WEB = P256SigningKey.generate(kid="web")


def _did_jwk():
    private = ec.generate_private_key(ec.SECP256R1())
    jwk = P256SigningKey(private, kid="_").public_jwk()
    jwk.pop("kid", None)
    did = "did:jwk:" + _b64(json.dumps(jwk).encode())
    return P256SigningKey(private, kid=f"{did}#0"), did


def _did_key():
    private = ec.generate_private_key(ec.SECP256R1())
    raw = P256SigningKey(private, kid="_").public_key_raw(compressed=True)
    mb = encode_multibase(bytes([0x80, 0x24]) + raw)
    return P256SigningKey(private, kid=f"did:key:{mb}#{mb}"), f"did:key:{mb}"


SELF, SELF_DID = _did_jwk()
HOLDER, HOLDER_DID = _did_key()


# --------------------------------------------------------------------------- #
# tokens, and the lookups a verifier could make for them
# --------------------------------------------------------------------------- #

def _jws(header, payload, key) -> str:
    signed = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(payload).encode())}"
    return f"{signed}.{_b64(key.sign(signed.encode('ascii')))}"


def _sd_jwt_vc(iss, key, *, claims=(), **header) -> str:
    return _jws({"alg": "ES256", "typ": "dc+sd-jwt", **header},
                {"iss": iss, "vct": "urn:example:pid", "cnf": {"jwk": HOLDER.public_jwk()},
                 **dict(claims)}, key) + "~"


def _vc_jwt(iss, key, *, claims=(), **header) -> str:
    vc = {"@context": [V2], "type": ["VerifiableCredential"], "issuer": iss,
          "credentialSubject": {"id": HOLDER_DID}, **dict(claims)}
    return _jws({"alg": "ES256", "typ": "JWT", **header}, {"iss": iss, "vc": vc}, key)


LANES = pytest.mark.parametrize("mint", [_sd_jwt_vc, _vc_jwt], ids=["sd-jwt-vc", "vc-jwt"])


class Lookups:
    """A DID resolver and an https fetch that both work, and count what is asked of them."""

    def __init__(self):
        self.calls = []

    def supports(self, did):
        return did.startswith("did:jwk:")

    def resolve(self, did):
        self.calls.append(did)
        return DidJwkResolver().resolve(did)

    def fetch(self, url):
        self.calls.append(url)
        return {"issuer": ISS, "jwks": {"keys": [{**WEB.public_jwk(), "kid": "web"}]}}


class _Async:
    def __init__(self, lookups):
        self._lookups = lookups

    def supports(self, did):
        return self._lookups.supports(did)

    async def resolve(self, did):
        return self._lookups.resolve(did)

    async def fetch(self, url):
        return self._lookups.fetch(url)


def _verify(mode, credential, lookups, *, require_x5c, anchors=(ROOT,), **kwargs):
    kwargs["policy"] = VerificationPolicy(require_x5c=require_x5c)
    kwargs["x5c_trust_anchors"] = anchors
    if mode == "sync":
        return verify_credential(credential, resolver=lookups,
                                 jwt_vc_issuer_fetch=lookups.fetch, **kwargs)
    twin = _Async(lookups)
    return asyncio.run(verify_credential_async(
        credential, resolver=twin, jwt_vc_issuer_fetch=twin.fetch, **kwargs))


def _assert_only_the_flag_refuses(mode, credential, *, error=KeyResolutionFailed, **kwargs):
    """*credential* verifies without the flag, after a lookup, and with it is refused before one."""
    without = Lookups()
    _verify(mode, credential, without, require_x5c=False, **kwargs)
    assert without.calls, "the control never looked a key up, so counting proves nothing"
    lookups = Lookups()
    with pytest.raises(error, match=REFUSED) as info:
        _verify(mode, credential, lookups, require_x5c=True, **kwargs)
    assert type(info.value) is error
    assert lookups.calls == []


# --------------------------------------------------------------------------- #
# the JOSE lanes
# --------------------------------------------------------------------------- #

@MODES
@LANES
def test_a_self_issued_did_is_refused_before_it_is_resolved(mode, mint):
    _assert_only_the_flag_refuses(mode, mint(SELF_DID, SELF, kid=SELF.kid))


@MODES
@LANES
def test_an_https_issuer_is_refused_before_its_metadata_is_fetched(mode, mint):
    _assert_only_the_flag_refuses(mode, mint(ISS, WEB, kid="web"))


@MODES
@LANES
@pytest.mark.parametrize("empty", [[], None, "", {}, 0, False],
                         ids=["array", "null", "string", "object", "zero", "false"])
def test_an_x5c_that_holds_nothing_counts_as_absent(mode, mint, empty):
    _assert_only_the_flag_refuses(mode, mint(ISS, WEB, kid="web", x5c=empty))


@MODES
@LANES
def test_a_chain_to_an_anchor_is_accepted_without_a_lookup(mode, mint):
    lookups = Lookups()
    result = _verify(mode, mint(ISS, LEAF_SK, x5c=[LEAF]), lookups, require_x5c=True)
    assert result.issuer == ISS
    assert lookups.calls == []


@MODES
@LANES
@pytest.mark.parametrize("x5c, iss", [
    ([LEAF_STRANGER], ISS),
    ([LEAF_NO_SAN], ISS),
    ([LEAF], "https://other.example"),
    (["bm90IGEgY2VydA=="], ISS),
    (LEAF, ISS),
], ids=["stranger-root", "no-san", "iss-not-in-san", "not-a-certificate", "not-an-array"])
def test_a_chain_that_fails_is_not_replaced_by_a_lookup(mode, mint, x5c, iss):
    # Signed by the web key: if the check fell through to `iss`, the token would verify.
    token = mint(iss, WEB, kid="web", x5c=x5c)
    for require_x5c in (False, True):
        lookups = Lookups()
        with pytest.raises(KeyResolutionFailed, match="x5c key resolution failed"):
            _verify(mode, token, lookups, require_x5c=require_x5c)
        assert lookups.calls == []


# --------------------------------------------------------------------------- #
# credentials that cannot carry an x5c, and credentials inside others
# --------------------------------------------------------------------------- #

def _data_integrity(key, did):
    return EcdsaJcsProofSuite().add_proof(
        {"@context": [V2], "type": ["VerifiableCredential"], "issuer": did,
         "credentialSubject": {"id": HOLDER_DID}},
        signing_key=key, verification_method=key.kid)


@MODES
def test_a_data_integrity_credential_is_refused_before_its_key_is_resolved(mode):
    _assert_only_the_flag_refuses(mode, _data_integrity(SELF, SELF_DID))


@MODES
@pytest.mark.parametrize("cryptosuite", [*_CRYPTOSUITE_FORMAT, *_PQ_CRYPTOSUITE_FORMAT])
def test_every_data_integrity_format_is_refused(mode, cryptosuite):
    credential = {"type": ["VerifiableCredential"], "issuer": SELF_DID,
                  "proof": {"type": "DataIntegrityProof", "cryptosuite": cryptosuite,
                            "verificationMethod": SELF.kid}}
    policy = VerificationPolicy(require_x5c=True, allow_pq=True)
    lookups = Lookups()
    with pytest.raises(KeyResolutionFailed, match=REFUSED):
        if mode == "sync":
            verify_credential(credential, policy=policy, resolver=lookups,
                              x5c_trust_anchors=[ROOT])
        else:
            asyncio.run(verify_credential_async(credential, policy=policy,
                                                resolver=_Async(lookups),
                                                x5c_trust_anchors=[ROOT]))
    assert lookups.calls == []


def _enveloped(token):
    media = "dc+sd-jwt" if "~" in token else "vc+jwt"
    return {"@context": [V2], "type": "EnvelopedVerifiableCredential",
            "id": f"data:application/{media},{token}"}


@MODES
@LANES
def test_an_envelope_does_not_hide_the_missing_x5c(mode, mint):
    _assert_only_the_flag_refuses(mode, _enveloped(mint(SELF_DID, SELF, kid=SELF.kid)))
    accepted = _verify(mode, _enveloped(mint(ISS, LEAF_SK, x5c=[LEAF])), Lookups(),
                       require_x5c=True)
    assert accepted.issuer == ISS


@MODES
def test_the_credential_that_holds_the_schema_needs_an_x5c_too(mode):
    pytest.importorskip("jsonschema")
    url = "https://schemas.example/person"
    subject = {"credentialSubject": {"id": url, "type": "JsonSchema", "jsonSchema": {
        "$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object"}},
        "id": url, "type": ["VerifiableCredential", "JsonSchemaCredential"]}
    outer = _vc_jwt(ISS, LEAF_SK, x5c=[LEAF], claims={
        "credentialSchema": {"id": url, "type": "JsonSchemaCredential"}})

    def serve(schema_vc):
        if mode == "sync":
            return lambda _url: schema_vc.encode()

        async def fetch(_url):
            return schema_vc.encode()
        return fetch

    by_did = _vc_jwt(SELF_DID, SELF, kid=SELF.kid, claims=subject)
    # The schema layer reports whatever is wrong with that credential as its own error.
    _assert_only_the_flag_refuses(mode, outer, error=SchemaResolutionError,
                                  resolve_credential_schema=serve(by_did))
    by_x5c = _vc_jwt(ISS, LEAF_SK, x5c=[LEAF], claims=subject)
    lookups = Lookups()
    result = _verify(mode, outer, lookups, require_x5c=True,
                     resolve_credential_schema=serve(by_x5c))
    assert result.schema.validated is True and lookups.calls == []


# --------------------------------------------------------------------------- #
# what the flag leaves alone
# --------------------------------------------------------------------------- #

def test_the_key_of_a_status_list_belongs_to_its_resolver():
    # The resolver is built by the caller and has no policy: a list signed by a DID still
    # resolves. The docs say so; this keeps them true.
    uri = "https://status.example/1"
    status_list = build_status_list_token(
        signing_key=SELF, uri=uri, status_list=bytes(16), bits=1, issuer=SELF_DID)
    lookups = Lookups()
    resolver = default_status_list_token_resolver(
        fetch=lambda _url: status_list, resolver=lookups)
    token = _sd_jwt_vc(ISS, LEAF_SK, x5c=[LEAF],
                       claims={"status": {"status_list": {"uri": uri, "idx": 1}}})
    result = _verify("sync", token, lookups, require_x5c=True, resolve_status_list_token=resolver)
    assert result.status is not None
    assert lookups.calls == [SELF_DID]


# --------------------------------------------------------------------------- #
# configuration
# --------------------------------------------------------------------------- #

def test_the_flag_is_off_by_default():
    assert VerificationPolicy().require_x5c is False


@pytest.mark.parametrize("value", ["true", "false", "", 1, 0, None, [True]])
def test_the_flag_is_exactly_true_or_false(value):
    with pytest.raises(InvalidPolicy, match="require_x5c must be True or False"):
        VerificationPolicy(require_x5c=value)


NO_ANCHORS = pytest.mark.parametrize("anchors", [None, [], ()], ids=["none", "list", "tuple"])


@MODES
@NO_ANCHORS
def test_the_flag_without_anchors_is_a_configuration_error(mode, anchors):
    # Before the credential is read: this one is no credential in any format.
    with pytest.raises(InvalidPolicy, match="x5c_trust_anchors") as info:
        _verify(mode, object(), Lookups(), require_x5c=True, anchors=anchors)
    assert type(info.value) is InvalidPolicy


@MODES
@NO_ANCHORS
def test_a_batch_reports_the_configuration_error_once(mode, anchors):
    # Not as an error of each item, and also when there is no item to carry it.
    policy = VerificationPolicy(require_x5c=True)
    for batch in ([], [_vc_jwt(ISS, LEAF_SK, x5c=[LEAF])] * 2):
        with pytest.raises(InvalidPolicy, match="x5c_trust_anchors"):
            if mode == "sync":
                verify_many(batch, policy=policy, x5c_trust_anchors=anchors)
            else:
                asyncio.run(verify_many_async(batch, policy=policy, x5c_trust_anchors=anchors))


@MODES
def test_a_batch_refuses_only_the_items_without_x5c(mode):
    batch = [_vc_jwt(ISS, LEAF_SK, x5c=[LEAF]), _vc_jwt(SELF_DID, SELF, kid=SELF.kid),
             _sd_jwt_vc(ISS, LEAF_SK, x5c=[LEAF])]
    policy = VerificationPolicy(require_x5c=True)
    if mode == "sync":
        results = verify_many(batch, policy=policy, x5c_trust_anchors=[ROOT])
    else:
        results = asyncio.run(verify_many_async(batch, policy=policy, x5c_trust_anchors=[ROOT]))
    assert [r.ok for r in results] == [True, False, True]
    assert type(results[1].error) is KeyResolutionFailed and REFUSED in str(results[1].error)


# --------------------------------------------------------------------------- #
# OpenID4VP: each lane builds its own policy
# --------------------------------------------------------------------------- #

def _as_sd_jwt(issuer):
    shown = SdJwtVcProofSuite().create_presentation(
        _sd_jwt_vc(*issuer[:2], **issuer[2]), holder_key=HOLDER, audience=CLIENT_ID, nonce=NONCE)
    return shown, {"format": "dc+sd-jwt"}


def _as_vp_jwt(issuer):
    shown = VpJwtProofSuite().sign([_vc_jwt(*issuer[:2], **issuer[2])], holder_key=HOLDER,
                                   audience=CLIENT_ID, nonce=NONCE)
    return shown, {"format": "jwt_vc_json"}


def _as_ldp_vp(issuer):
    vp = {"@context": [V2], "type": ["VerifiablePresentation"], "holder": HOLDER_DID,
          "verifiableCredential": [_enveloped(_vc_jwt(*issuer[:2], **issuer[2]))]}
    shown = EcdsaJcsProofSuite().add_proof(
        vp, signing_key=HOLDER, verification_method=HOLDER.kid,
        proof_purpose="authentication", challenge=NONCE, domain=CLIENT_ID)
    return shown, {"format": "ldp_vc"}


def _as_bare_vc(issuer):
    return _vc_jwt(*issuer[:2], **issuer[2]), {
        "format": "jwt_vc_json", "require_cryptographic_holder_binding": False}


BY_WEB_KEY = (ISS, WEB, {"kid": "web"})
BY_X5C = (ISS, LEAF_SK, {"x5c": [LEAF]})
VP_LANES = pytest.mark.parametrize("present", [_as_sd_jwt, _as_vp_jwt, _as_ldp_vp, _as_bare_vc],
                                   ids=["dc+sd-jwt", "jwt_vc_json", "ldp_vc", "bare-vc"])


def _answer(present, issuer, lookups, *, entry=verify_vp_token, **kwargs):
    # The holder is a did:key, resolved by the default resolver; only the issuer's metadata
    # goes through the counted fetch.
    shown, query = present(issuer)
    first = {"q": [shown]}
    if entry is verify_encrypted_vp_response:
        first, kwargs["key"] = "a.b.c.d.e", P256KeyAgreementKey.generate(kid="enc")
    kwargs.setdefault("x5c_trust_anchors", [ROOT])
    return entry(first, dcql_query={"credentials": [{"id": "q", **query}]}, nonce=NONCE,
                 client_id=CLIENT_ID, jwt_vc_issuer_fetch=lookups.fetch, **kwargs)


@VP_LANES
def test_every_presentation_lane_carries_the_flag(present):
    lookups = Lookups()
    assert _answer(present, BY_WEB_KEY, lookups).for_query("q")
    assert len(lookups.calls) == 1                         # without the flag: the web key
    lookups = Lookups()
    with pytest.raises(KeyResolutionFailed, match=REFUSED):
        _answer(present, BY_WEB_KEY, lookups, require_x5c=True)
    (answer,) = _answer(present, BY_X5C, lookups, require_x5c=True).for_query("q")
    assert answer.credentials[0].issuer == ISS
    assert lookups.calls == []


@VP_LANES
def test_the_encrypted_response_carries_the_flag(present, monkeypatch):
    def decrypt(_token, *, key):
        return json.dumps({"vp_token": {"q": [present(issuer)[0]]}}).encode()
    monkeypatch.setattr("openvc.jwe.decrypt_compact", decrypt)

    issuer, lookups = BY_WEB_KEY, Lookups()
    with pytest.raises(KeyResolutionFailed, match=REFUSED):
        _answer(present, issuer, lookups, entry=verify_encrypted_vp_response, require_x5c=True)
    issuer = BY_X5C
    assert _answer(present, issuer, lookups, entry=verify_encrypted_vp_response,
                   require_x5c=True).for_query("q")
    assert lookups.calls == []


ENTRIES = pytest.mark.parametrize("entry", [verify_vp_token, verify_encrypted_vp_response])


@ENTRIES
@NO_ANCHORS
def test_openid4vp_reports_missing_anchors_before_the_response_is_read(entry, anchors):
    # "a.b.c.d.e" cannot be decrypted, so a JweError here would mean that it was tried first.
    # trust_anchors are the IACA roots of an mdoc: they are no x5c anchors.
    with pytest.raises(OpenID4VPError, match="x5c_trust_anchors") as info:
        _answer(_as_sd_jwt, BY_X5C, Lookups(), entry=entry, require_x5c=True,
                x5c_trust_anchors=anchors, trust_anchors=[ROOT])
    assert type(info.value) is OpenID4VPError


@ENTRIES
@pytest.mark.parametrize("value", ["false", 1, None])
def test_openid4vp_takes_exactly_true_or_false(entry, value):
    with pytest.raises(OpenID4VPError, match="require_x5c must be True or False"):
        _answer(_as_sd_jwt, BY_X5C, Lookups(), entry=entry, require_x5c=value)


def test_the_vp_jwt_suite_hands_the_policy_to_the_embedded_credentials():
    def verify(issuer, **kwargs):
        return VpJwtProofSuite().verify(
            _as_vp_jwt(issuer)[0], audience=CLIENT_ID, nonce=NONCE,
            policy=VerificationPolicy(require_x5c=True), **kwargs)
    assert verify(BY_X5C, x5c_trust_anchors=[ROOT]).credentials[0].issuer == ISS
    with pytest.raises(KeyResolutionFailed, match=REFUSED):
        verify(BY_WEB_KEY, x5c_trust_anchors=[ROOT], jwt_vc_issuer_fetch=Lookups().fetch)
    with pytest.raises(InvalidPolicy, match="x5c_trust_anchors"):
        verify(BY_X5C)
