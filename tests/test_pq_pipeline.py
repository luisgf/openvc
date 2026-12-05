"""
tests/test_pq_pipeline.py — ``VerificationPolicy(allow_pq=True)`` wired end to end
(ADR-0010, integration phase). EXPERIMENTAL.

One switch reaches every lane of :func:`openvc.verify_credential` (sync and async) and of
:func:`openvc.openid4vp.verify_vp_token`:

  * VC-JWT and SD-JWT VC (issuer JWT and ML-DSA KB-JWT), with a ``did:key:u…`` ML-DSA issuer
    resolved by the default resolver the pipeline builds, a ``did:jwk`` AKP issuer, and an
    ML-DSA ``x5c`` leaf;
  * the ``mldsa44-jcs-2024`` and ``mldsa65-rdfc-2024`` Data Integrity cryptosuites;
  * an ML-DSA status-list token (through the blessed resolver, built with its own flag);
  * OpenID4VP: a VP-JWT with an ML-DSA holder wrapping an ML-DSA credential, an ``ldp_vc``
    VP with an ML-DSA holder proof, and an ML-DSA ``mso_mdoc``.

With the default policy every one of them fails closed with the typed error it raised
before the switch existed. Skipped unless ML-DSA is usable here.
"""
from __future__ import annotations

import asyncio
import base64
import datetime as dt
import json

import pytest

from openvc.aio import verify_credential_async
from openvc.keys import MLDSASigningKey, P256SigningKey, mldsa_available
from openvc.multibase import encode_multibase, encode_varint
from openvc.proof.errors import ProofError, UnsupportedAlgorithm
from openvc.verify import (
    InvalidPolicy,
    KeyResolutionFailed,
    UnknownCredentialFormat,
    VerificationPolicy,
    detect_format,
    verify_credential,
)

pytestmark = pytest.mark.skipif(
    not mldsa_available(), reason="ML-DSA needs cryptography>=48 built against OpenSSL>=3.5")

PQ = VerificationPolicy(allow_pq=True)
VCT = "https://credentials.example/pq"
AUD = "https://verifier.example"
NONCE = "pq-nonce-0123456789"
CLIENT_ID = "x509_san_dns:verifier.example"
STATUS_URI = "https://status.example/lists/1"
_MC = {"ML-DSA-44": 0x1210, "ML-DSA-65": 0x1211, "ML-DSA-87": 0x1212}
_KEYS: dict[tuple[str, str], MLDSASigningKey] = {}


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _did_key_key(alg: str, role: str = "issuer") -> MLDSASigningKey:
    """An ML-DSA key whose kid is its own ``did:key:u…#u…`` (one per alg/role: keygen is
    the slow part)."""
    if (alg, role) not in _KEYS:
        tmp = MLDSASigningKey.generate(kid="tmp", alg=alg)
        raw = base64.urlsafe_b64decode(tmp.public_jwk()["pub"] + "==")
        mb = encode_multibase(encode_varint(_MC[alg]) + raw, base="u")
        seed = base64.urlsafe_b64decode(tmp.private_jwk()["priv"] + "==")
        _KEYS[(alg, role)] = MLDSASigningKey.from_seed(
            seed, kid=f"did:key:{mb}#{mb}", alg=alg)
    return _KEYS[(alg, role)]


def _did_jwk_key(alg: str = "ML-DSA-65") -> MLDSASigningKey:
    tmp = MLDSASigningKey.generate(kid="tmp", alg=alg)
    did = "did:jwk:" + _b64u(json.dumps(tmp.public_jwk(), separators=(",", ":")).encode())
    seed = base64.urlsafe_b64decode(tmp.private_jwk()["priv"] + "==")
    return MLDSASigningKey.from_seed(seed, kid=f"{did}#0", alg=alg)


def _p256_did_jwk() -> P256SigningKey:
    from cryptography.hazmat.primitives.asymmetric import ec
    sk = ec.generate_private_key(ec.SECP256R1())
    pub = P256SigningKey(sk, kid="tmp").public_jwk()
    did = "did:jwk:" + _b64u(json.dumps(pub, separators=(",", ":")).encode())
    return P256SigningKey(sk, kid=f"{did}#0")


def _did(key) -> str:
    return key.kid.split("#", 1)[0]


def _vc(issuer: str, subject: str = "did:example:subject") -> dict:
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": issuer,
        "validFrom": "2026-01-01T00:00:00Z",
        "credentialSubject": {"id": subject, "name": "Ada"},
    }


def _vc_jwt(key) -> str:
    from openvc.proof.vc_jwt import VcJwtProofSuite
    return VcJwtProofSuite(allow_pq=True).sign(_vc(_did(key)), signing_key=key)


def _run(coro):
    return asyncio.run(coro)


def _both(credential, **kw):
    """Verify sync and async; both must agree."""
    sync = verify_credential(credential, **kw)
    async_ = _run(verify_credential_async(credential, **kw))
    assert (sync.format, sync.issuer, sync.subject) == (
        async_.format, async_.issuer, async_.subject)
    return sync


def _both_raise(exc, credential, **kw):
    with pytest.raises(exc):
        verify_credential(credential, **kw)
    with pytest.raises(exc):
        _run(verify_credential_async(credential, **kw))


# --------------------------------------------------------------------------- #
# The policy field
# --------------------------------------------------------------------------- #

def test_policy_default_is_off():
    assert VerificationPolicy().allow_pq is False


@pytest.mark.parametrize("flag", ["false", "0", 0, 1, None, "True"])
def test_policy_allow_pq_must_be_exactly_bool(flag):
    with pytest.raises(InvalidPolicy, match="allow_pq"):
        VerificationPolicy(allow_pq=flag)


def test_pipeline_suite_names_match_di_mldsa():
    from openvc import openid4vp
    from openvc.proof.di_mldsa import MLDSA_CRYPTOSUITES
    from openvc.verify import _PQ_CRYPTOSUITE_FORMAT
    assert frozenset(_PQ_CRYPTOSUITE_FORMAT) == MLDSA_CRYPTOSUITES
    assert openid4vp._LDP_VP_CRYPTOSUITES_PQ == MLDSA_CRYPTOSUITES


# --------------------------------------------------------------------------- #
# VC-JWT
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("alg", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_vc_jwt_did_key_issuer(alg):
    key = _did_key_key(alg)
    result = _both(_vc_jwt(key), policy=PQ)
    assert result.format == "vc-jwt" and result.issuer == _did(key)


def test_vc_jwt_did_key_default_policy_fails_closed():
    # the default resolver does not decode an ML-DSA did:key, as before the switch
    _both_raise(KeyResolutionFailed, _vc_jwt(_did_key_key("ML-DSA-65")))


def test_vc_jwt_did_jwk_issuer_and_default_rejects_alg():
    key = _did_jwk_key()
    token = _vc_jwt(key)
    assert _both(token, policy=PQ).issuer == _did(key)
    _both_raise(UnsupportedAlgorithm, token)


def test_vc_jwt_with_user_resolver_keeps_its_own_flag():
    """The pipeline never flips a resolver it did not build."""
    from openvc.did.base import DidResolverRegistry
    from openvc.did.did_key import DidKeyResolver
    token = _vc_jwt(_did_key_key("ML-DSA-44"))
    with pytest.raises(KeyResolutionFailed):
        verify_credential(token, policy=PQ, resolver=DidResolverRegistry([DidKeyResolver()]))
    reg = DidResolverRegistry([DidKeyResolver(allow_pq=True)])
    assert verify_credential(token, policy=PQ, resolver=reg).format == "vc-jwt"


def test_enveloped_vc_jwt_carries_the_flag():
    token = _vc_jwt(_did_key_key("ML-DSA-44"))
    env = {"@context": ["https://www.w3.org/ns/credentials/v2"],
           "type": ["EnvelopedVerifiableCredential"],
           "id": f"data:application/vc+jwt,{token}"}
    assert _both(env, policy=PQ).format == "vc-jwt"
    _both_raise(KeyResolutionFailed, env)


def test_verify_many_builds_a_pq_default_resolver():
    from openvc.verify import verify_many
    token = _vc_jwt(_did_key_key("ML-DSA-44"))
    [ok] = verify_many([token], policy=PQ)
    assert ok.ok
    [bad] = verify_many([token])
    assert isinstance(bad.error, KeyResolutionFailed)


# --------------------------------------------------------------------------- #
# SD-JWT VC (issuer JWT + KB-JWT)
# --------------------------------------------------------------------------- #

def _sd_jwt(issuer, holder, *, status: dict | None = None) -> str:
    from openvc.proof.sd_jwt import SdJwtVcProofSuite
    suite = SdJwtVcProofSuite(allow_pq=True)
    claims = {"iss": _did(issuer), "given_name": "Ada"}
    if status is not None:
        claims["status"] = status
    sd = suite.issue(claims, signing_key=issuer, vct=VCT, disclosable=["given_name"],
                     holder_jwk=holder.public_jwk())
    return suite.create_presentation(sd, holder_key=holder, audience=AUD, nonce=NONCE)


KB_POLICY = dict(audience=AUD, nonce=NONCE, require_key_binding=True)


def test_sd_jwt_mldsa_issuer_and_mldsa_kb_jwt():
    presentation = _sd_jwt(_did_key_key("ML-DSA-65"), _did_key_key("ML-DSA-44", "holder"))
    result = _both(presentation, policy=VerificationPolicy(allow_pq=True, **KB_POLICY))
    assert result.key_bound is True and result.credential["given_name"] == "Ada"
    _both_raise(KeyResolutionFailed, presentation, policy=VerificationPolicy(**KB_POLICY))


def test_sd_jwt_classical_issuer_with_mldsa_kb_jwt():
    """Only the KB-JWT is ML-DSA: the default policy refuses it at the allow-list."""
    issuer = _p256_did_jwk()
    presentation = _sd_jwt(issuer, _did_key_key("ML-DSA-65", "holder"))
    assert _both(presentation, policy=VerificationPolicy(allow_pq=True, **KB_POLICY)).key_bound
    _both_raise(UnsupportedAlgorithm, presentation, policy=VerificationPolicy(**KB_POLICY))


# --------------------------------------------------------------------------- #
# x5c: an ML-DSA leaf
# --------------------------------------------------------------------------- #

def _x5c_chain(alg="ML-DSA-65", iss="https://issuer.example"):
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from cryptography.x509.oid import NameOID

    cls = {"ML-DSA-44": mldsa.MLDSA44PrivateKey, "ML-DSA-65": mldsa.MLDSA65PrivateKey}[alg]
    now = dt.datetime.now(dt.timezone.utc)

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def cert(subject, issuer, pub, signer, *, ca):
        b = (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
             .public_key(pub).serial_number(x509.random_serial_number())
             .not_valid_before(now - dt.timedelta(days=1))
             .not_valid_after(now + dt.timedelta(days=30))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if ca:
            b = b.add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
        else:
            b = b.add_extension(x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(iss)]), critical=False)
        return b.sign(signer, None)

    root_key, leaf_key = cls.generate(), cls.generate()
    root = cert("pq root", "pq root", root_key.public_key(), root_key, ca=True)
    leaf = cert("pq leaf", "pq root", leaf_key.public_key(), root_key, ca=False)
    signer = MLDSASigningKey.from_seed(leaf_key.private_bytes_raw(), kid="leaf", alg=alg)
    x5c = [base64.b64encode(leaf.public_bytes(serialization.Encoding.DER)).decode()]
    return root, signer, x5c


def test_sd_jwt_x5c_mldsa_leaf():
    from openvc.proof.sd_jwt import SdJwtVcProofSuite
    root, signer, x5c = _x5c_chain()
    sd = SdJwtVcProofSuite(allow_pq=True).issue(
        {"iss": "https://issuer.example", "given_name": "Ada"}, signing_key=signer, vct=VCT,
        x5c=x5c)
    result = _both(sd, policy=PQ, x5c_trust_anchors=[root])
    assert result.issuer == "https://issuer.example"
    # default: the ML-DSA leaf is refused at x5c key resolution, as before the switch
    _both_raise(KeyResolutionFailed, sd, x5c_trust_anchors=[root])


# --------------------------------------------------------------------------- #
# Data Integrity: mldsa44-jcs-2024, mldsa65-rdfc-2024
# --------------------------------------------------------------------------- #

def _di(cls_name: str, alg: str, *, purpose="assertionMethod", subject=None, **kw) -> dict:
    from openvc.proof import di_mldsa
    key = _did_key_key(alg)
    suite = getattr(di_mldsa, cls_name)(allow_pq=True)
    return suite.add_proof(_vc(_did(key), subject or "did:example:subject"), signing_key=key,
                           verification_method=key.kid, proof_purpose=purpose, **kw)


@pytest.mark.parametrize("cls_name,alg,suite", [
    ("MldsaJcsProofSuite", "ML-DSA-44", "mldsa44-jcs-2024"),
    ("MldsaRdfcProofSuite", "ML-DSA-65", "mldsa65-rdfc-2024"),
    ("MldsaJcsProofSuite", "ML-DSA-65", "mldsa65-jcs-2024"),
    ("MldsaRdfcProofSuite", "ML-DSA-44", "mldsa44-rdfc-2024"),
])
def test_data_integrity_mldsa(cls_name, alg, suite):
    if "Rdfc" in cls_name:
        pytest.importorskip("pyld")
    secured = _di(cls_name, alg)
    assert secured["proof"]["cryptosuite"] == suite
    result = _both(secured, policy=PQ)
    assert result.format == f"data-integrity:{suite}"
    assert result.issuer == secured["issuer"]
    # default: the cryptosuite is as unknown as it always was
    _both_raise(UnknownCredentialFormat, secured)
    with pytest.raises(UnknownCredentialFormat):
        detect_format(secured)
    assert detect_format(secured, allow_pq=True) == f"data-integrity:{suite}"


def test_data_integrity_expected_types_on_pq_formats():
    from openvc.verify import TypeMismatch
    secured = _di("MldsaJcsProofSuite", "ML-DSA-44")
    pol = VerificationPolicy(allow_pq=True, expected_types=["VerifiableCredential"])
    assert verify_credential(secured, policy=pol).format.endswith("mldsa44-jcs-2024")
    with pytest.raises(TypeMismatch):
        verify_credential(secured, policy=VerificationPolicy(
            allow_pq=True, expected_types=["OtherCredential"]))


def test_data_integrity_tampered_still_fails_under_opt_in():
    secured = _di("MldsaJcsProofSuite", "ML-DSA-44")
    secured["credentialSubject"]["name"] = "Mallory"
    with pytest.raises(ProofError):
        verify_credential(secured, policy=PQ)


# --------------------------------------------------------------------------- #
# Status list token signed with ML-DSA
# --------------------------------------------------------------------------- #

def _status_token(key) -> str:
    from openvc.status import build_status_list_token
    from openvc.status.token_status_list import new_status_list, set_status
    lst = new_status_list(16)
    set_status(lst, 5, 1)
    return build_status_list_token(signing_key=key, uri=STATUS_URI, status_list=lst,
                                   issuer=_did(key), expires=None, allow_pq=True)


def _status_case(idx):
    issuer = _did_jwk_key("ML-DSA-44")
    token = _status_token(issuer)
    presentation = _sd_jwt(issuer, _did_key_key("ML-DSA-44", "holder"),
                           status={"status_list": {"idx": idx, "uri": STATUS_URI}})
    return token, presentation


def test_status_list_token_mldsa_valid_and_revoked():
    from openvc.resolvers import (
        default_status_list_token_resolver,
        default_status_list_token_resolver_async,
    )
    from openvc.status import CredentialRevoked

    token, ok = _status_case(4)
    pol = VerificationPolicy(allow_pq=True, **KB_POLICY)
    sync_res = default_status_list_token_resolver(allow_pq=True, fetch=lambda uri: token)

    async def afetch(uri):
        return token
    async_res = default_status_list_token_resolver_async(allow_pq=True, fetch=afetch)

    result = verify_credential(ok, policy=pol, resolve_status_list_token=sync_res)
    assert result.status is not None and not result.status.revoked
    result = _run(verify_credential_async(ok, policy=pol, resolve_status_list_token=async_res))
    assert result.status is not None and not result.status.revoked

    token5, revoked = _status_case(5)
    res5 = default_status_list_token_resolver(allow_pq=True, fetch=lambda uri: token5)
    with pytest.raises(CredentialRevoked):
        verify_credential(revoked, policy=pol, resolve_status_list_token=res5)


def test_status_list_token_mldsa_needs_the_resolvers_own_flag():
    """The policy does not reach a status resolver the caller built: without its own
    ``allow_pq`` it refuses the ML-DSA token at the allow-list, as before."""
    from openvc.resolvers import default_status_list_token_resolver
    token, presentation = _status_case(4)
    res = default_status_list_token_resolver(fetch=lambda uri: token)
    with pytest.raises(UnsupportedAlgorithm):
        verify_credential(presentation, policy=VerificationPolicy(allow_pq=True, **KB_POLICY),
                          resolve_status_list_token=res)


@pytest.mark.parametrize("flag", ["false", 0, None])
def test_status_resolver_allow_pq_must_be_bool(flag):
    from openvc.resolvers import default_status_list_resolver, default_status_list_token_resolver
    from openvc.status import StatusListError
    for factory in (default_status_list_resolver, default_status_list_token_resolver):
        with pytest.raises(StatusListError, match="allow_pq"):
            factory(allow_pq=flag)


# --------------------------------------------------------------------------- #
# did:web / did:webvh resolvers
# --------------------------------------------------------------------------- #

def test_did_web_resolver_allow_pq():
    from openvc.did.base import DidError
    from openvc.did.did_web import DidWebResolver
    key = _did_key_key("ML-DSA-44")
    mb = key.kid.split("#", 1)[1]
    did = "did:web:issuer.example"
    doc = {"id": did, "verificationMethod": [{
        "id": f"{did}#pq", "type": "Multikey", "controller": did, "publicKeyMultibase": mb}],
        "assertionMethod": [f"{did}#pq"]}
    assert DidWebResolver(lambda url: doc).resolve(did).verification_methods == []
    [vm] = DidWebResolver(lambda url: doc, allow_pq=True).resolve(did).verification_methods
    assert vm.public_key_jwk == key.public_jwk()
    with pytest.raises(DidError, match="allow_pq"):
        DidWebResolver(lambda url: doc, allow_pq="true")


def test_did_webvh_resolver_allow_pq_is_strict():
    from openvc.did.did_webvh import DidWebvhError, DidWebvhResolver
    assert DidWebvhResolver(lambda url: "", allow_pq=True)._allow_pq is True
    with pytest.raises(DidWebvhError, match="allow_pq"):
        DidWebvhResolver(lambda url: "", allow_pq=1)


# --------------------------------------------------------------------------- #
# OpenID4VP
# --------------------------------------------------------------------------- #

def _dcql(fmt, **extra):
    return {"credentials": [{"id": "q", "format": fmt, **extra}]}


def test_openid4vp_jwt_vp_mldsa_holder_and_credential():
    from openvc.openid4vp import verify_vp_token
    from openvc.proof.vp_jwt import VpJwtProofSuite
    holder = _did_key_key("ML-DSA-65", "holder")
    issuer = _did_key_key("ML-DSA-44")
    from openvc.proof.vc_jwt import VcJwtProofSuite
    vc = VcJwtProofSuite(allow_pq=True).sign(_vc(_did(issuer), _did(holder)), signing_key=issuer)
    vp = VpJwtProofSuite(allow_pq=True).sign(
        [vc], holder_key=holder, audience=CLIENT_ID, nonce=NONCE)
    kw = dict(dcql_query=_dcql("jwt_vc_json"), nonce=NONCE, client_id=CLIENT_ID)
    out = verify_vp_token({"q": [vp]}, allow_pq=True, **kw)
    [p] = out.presentations
    assert p.holder == _did(holder) and p.credentials[0].issuer == _did(issuer)
    with pytest.raises(UnsupportedAlgorithm):
        verify_vp_token({"q": [vp]}, **kw)


def test_openid4vp_jwt_vp_classical_holder_pq_credential_default_fails():
    """A classical VP wrapping an ML-DSA credential: the nested policy carries the flag."""
    from openvc.openid4vp import verify_vp_token
    from openvc.proof.vc_jwt import VcJwtProofSuite
    from openvc.proof.vp_jwt import VpJwtProofSuite
    holder = _p256_did_jwk()
    did = _did(holder)
    issuer = _did_key_key("ML-DSA-44")
    vc = VcJwtProofSuite(allow_pq=True).sign(_vc(_did(issuer), did), signing_key=issuer)
    vp = VpJwtProofSuite().sign([vc], holder_key=holder, audience=CLIENT_ID, nonce=NONCE)
    kw = dict(dcql_query=_dcql("jwt_vc_json"), nonce=NONCE, client_id=CLIENT_ID)
    assert verify_vp_token({"q": [vp]}, allow_pq=True, **kw).presentations[0].holder == did
    with pytest.raises(KeyResolutionFailed):
        verify_vp_token({"q": [vp]}, **kw)


def test_openid4vp_ldp_vp_mldsa_holder_proof():
    from openvc.openid4vp import UnsupportedPresentationFormat, verify_vp_token
    from openvc.proof.di_mldsa import MldsaJcsProofSuite
    holder = _did_key_key("ML-DSA-44", "holder")
    vc = _di("MldsaJcsProofSuite", "ML-DSA-65", subject=_did(holder))
    vp = {"@context": ["https://www.w3.org/ns/credentials/v2"],
          "type": ["VerifiablePresentation"], "holder": _did(holder),
          "verifiableCredential": [vc]}
    vp = MldsaJcsProofSuite(allow_pq=True).add_proof(
        vp, signing_key=holder, verification_method=holder.kid,
        proof_purpose="authentication", challenge=NONCE, domain=CLIENT_ID)
    kw = dict(dcql_query=_dcql("ldp_vc"), nonce=NONCE, client_id=CLIENT_ID)
    [p] = verify_vp_token({"q": [vp]}, allow_pq=True, **kw).presentations
    assert p.holder == _did(holder)
    assert p.credentials[0].format == "data-integrity:mldsa65-jcs-2024"
    with pytest.raises(UnsupportedPresentationFormat):
        verify_vp_token({"q": [vp]}, **kw)


def test_openid4vp_bare_mldsa_di_credential():
    from openvc.openid4vp import verify_vp_token
    vc = _di("MldsaJcsProofSuite", "ML-DSA-44")
    kw = dict(dcql_query=_dcql("ldp_vc", require_cryptographic_holder_binding=False),
              nonce=NONCE, client_id=CLIENT_ID)
    [p] = verify_vp_token({"q": [vc]}, allow_pq=True, **kw).presentations
    assert p.credentials[0].format == "data-integrity:mldsa44-jcs-2024"
    with pytest.raises(UnknownCredentialFormat):
        verify_vp_token({"q": [vc]}, **kw)


def test_openid4vp_dc_sd_jwt_mldsa_kb():
    from openvc.openid4vp import verify_vp_token
    from openvc.proof.sd_jwt import SdJwtVcProofSuite
    issuer, holder = _did_key_key("ML-DSA-65"), _did_key_key("ML-DSA-44", "holder")
    suite = SdJwtVcProofSuite(allow_pq=True)
    sd = suite.issue({"iss": _did(issuer)}, signing_key=issuer, vct=VCT,
                     holder_jwk=holder.public_jwk())
    pres = suite.create_presentation(sd, holder_key=holder, audience=CLIENT_ID, nonce=NONCE)
    kw = dict(dcql_query=_dcql("dc+sd-jwt"), nonce=NONCE, client_id=CLIENT_ID)
    [p] = verify_vp_token({"q": [pres]}, allow_pq=True, **kw).presentations
    assert p.credentials[0].key_bound is True
    with pytest.raises(KeyResolutionFailed):
        verify_vp_token({"q": [pres]}, **kw)


def test_openid4vp_mso_mdoc_mldsa():
    from test_pq_mdoc_mldsa import NOW as MDOC_NOW
    from test_pq_mdoc_mldsa import _build

    from openvc import mdoc
    from openvc.openid4vp import verify_vp_token
    dr, iaca = _build()                    # ML-DSA IACA, DS, IssuerAuth and DeviceAuth
    kw = dict(dcql_query=_dcql("mso_mdoc"), nonce=NONCE, expected_origins=[AUD],
              trust_anchors=[iaca], now=MDOC_NOW)
    [p] = verify_vp_token({"q": [_b64u(dr)]}, allow_pq=True, **kw).presentations
    assert p.credentials[0].device_signed is True
    assert p.credentials[0].issuer_key["kty"] == "AKP"
    with pytest.raises(mdoc.MdocUnsupportedAlgorithm, match="allow_pq"):
        verify_vp_token({"q": [_b64u(dr)]}, **kw)


@pytest.mark.parametrize("flag", ["false", 0, None])
def test_openid4vp_allow_pq_must_be_bool(flag):
    from openvc.openid4vp import OpenID4VPError, verify_vp_token
    with pytest.raises(OpenID4VPError, match="allow_pq"):
        verify_vp_token({"q": ["x"]}, dcql_query=_dcql("jwt_vc_json"), nonce=NONCE,
                        client_id=CLIENT_ID, allow_pq=flag)
