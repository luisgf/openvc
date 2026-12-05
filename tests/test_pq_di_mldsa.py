"""
tests/test_pq_di_mldsa.py — round trips and negatives for the EXPERIMENTAL ML-DSA Data
Integrity cryptosuites (:mod:`openvc.proof.di_mldsa`, ADR-0010 D6): the opt-in gate before
any crypto, the cryptosuite-pinned key (AKP, same alg), tampering, the ``u`` proofValue
header, and the suite's hash.
"""
from __future__ import annotations

import base64
import copy
import hashlib
from datetime import datetime, timezone

import pytest

from openvc.did.base import parse_did_document
from openvc.keys import Ed25519SigningKey, MLDSASigningKey, mldsa_available
from openvc.multibase import b58btc_encode, encode_multibase, encode_varint
from openvc.proof import di_mldsa
from openvc.proof._jcs import canonicalize
from openvc.proof.data_integrity import DataIntegrityProofSuite
from openvc.proof.di_jcs import EddsaJcsProofSuite
from openvc.proof.di_mldsa import (
    MLDSA_CRYPTOSUITES,
    MldsaJcsProofSuite,
    MldsaRdfcProofSuite,
)
from openvc.proof.errors import (
    KeyResolutionError,
    MalformedTimestamp,
    ProofError,
    ProofMalformed,
    SignatureInvalid,
    UnsupportedCryptosuite,
)

pytestmark = pytest.mark.skipif(
    not mldsa_available(), reason="ML-DSA needs cryptography>=48 built against OpenSSL>=3.5")

NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)
CRED = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    "type": ["VerifiableCredential"],
    "issuer": "did:example:issuer",
    "validFrom": "2026-01-01T00:00:00Z",
    "credentialSubject": {"id": "did:example:subject", "name": "Alice"},
}
_MC = {"ML-DSA-44": 0x1210, "ML-DSA-65": 0x1211, "ML-DSA-87": 0x1212}


def _did_key(sk: MLDSASigningKey) -> str:
    raw = base64.urlsafe_b64decode(sk.public_jwk()["pub"] + "==")
    mb = encode_multibase(encode_varint(_MC[sk.alg]) + raw, base="u")
    return f"did:key:{mb}#{mb}"


@pytest.fixture(scope="module", params=["ML-DSA-44", "ML-DSA-65"])
def key(request):
    return MLDSASigningKey.generate("k", alg=request.param)


@pytest.fixture(params=["jcs", "rdfc"])
def suite_cls(request):
    if request.param == "rdfc":
        pytest.importorskip("pyld")
        return MldsaRdfcProofSuite
    return MldsaJcsProofSuite


def _sign(suite_cls, key, **kw):
    return suite_cls(allow_pq=True).add_proof(
        CRED, signing_key=key, verification_method=_did_key(key), **kw)


# --------------------------------------------------------------------------- #
# round trips
# --------------------------------------------------------------------------- #

def test_round_trip_via_did_key(suite_cls, key):
    secured = _sign(suite_cls, key)
    proof = secured["proof"]
    canon = "rdfc" if suite_cls is MldsaRdfcProofSuite else "jcs"
    assert proof["cryptosuite"] == f"mldsa{key.alg[-2:]}-{canon}-2024"
    assert proof["cryptosuite"] in MLDSA_CRYPTOSUITES
    assert proof["proofValue"].startswith("u")
    assert "proof" not in CRED                                   # input not mutated
    result = suite_cls(allow_pq=True).verify(secured, now=NOW)
    assert result.issuer == "did:example:issuer" and result.subject == "did:example:subject"


def test_round_trip_with_injected_akp_jwk(suite_cls, key):
    secured = _sign(suite_cls, key)
    suite_cls(allow_pq=True).verify(secured, public_key_jwk=key.public_jwk(), now=NOW)


def test_round_trip_presentation_binding(suite_cls, key):
    secured = _sign(suite_cls, key, proof_purpose="authentication",
                    challenge="n-0S6", domain="https://verifier.example")
    suite_cls(allow_pq=True).verify(
        secured, expected_proof_purpose="authentication", expected_challenge="n-0S6",
        expected_domain="https://verifier.example", now=NOW)


def test_round_trip_multikey_did_document(suite_cls, key):
    """A did:web-style document whose method is an ML-DSA ``u`` Multikey (spec §2.1.1)."""
    raw = base64.urlsafe_b64decode(key.public_jwk()["pub"] + "==")
    mb = encode_multibase(encode_varint(_MC[key.alg]) + raw, base="u")
    vm_id = "did:example:issuer#pq"
    doc_json = {"id": "did:example:issuer", "verificationMethod": [{
        "id": vm_id, "type": "Multikey", "controller": "did:example:issuer",
        "publicKeyMultibase": mb}], "assertionMethod": [vm_id]}

    class Resolver:
        def __init__(self, allow_pq):
            self.allow_pq = allow_pq

        def supports(self, did):
            return did == "did:example:issuer"

        def resolve(self, did):
            return parse_did_document(doc_json, allow_pq=self.allow_pq)

    secured = suite_cls(allow_pq=True).add_proof(
        CRED, signing_key=key, verification_method=vm_id)
    suite_cls(allow_pq=True).verify(secured, resolver=Resolver(True), now=NOW)
    # without the opt-in the parser skips the PQ method, as any undecodable Multikey
    with pytest.raises(KeyResolutionError):
        suite_cls(allow_pq=True).verify(secured, resolver=Resolver(False), now=NOW)


# --------------------------------------------------------------------------- #
# opt-in gate (before any crypto)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("cls", [MldsaJcsProofSuite, MldsaRdfcProofSuite])
def test_opt_out_refuses_before_any_crypto(cls, key, monkeypatch):
    secured = _sign(MldsaJcsProofSuite, key)

    def boom(*a, **k):                                          # pragma: no cover
        raise AssertionError("crypto reached without the opt-in")

    monkeypatch.setattr(di_mldsa, "verify_signature", boom)
    monkeypatch.setattr(di_mldsa, "resolve_verification_key", boom)
    monkeypatch.setattr(di_mldsa, "prepare_di_proof", boom)
    with pytest.raises(UnsupportedCryptosuite):
        cls().verify(secured, now=NOW)
    with pytest.raises(UnsupportedCryptosuite):
        cls(allow_pq=False).verify(secured, now=NOW)

    class NoSign:
        alg, kid = key.alg, "k"

        def sign(self, data):                                  # pragma: no cover
            raise AssertionError("signed without the opt-in")

    with pytest.raises(UnsupportedCryptosuite):
        cls().add_proof(CRED, signing_key=NoSign(), verification_method="did:example:x#k")


@pytest.mark.parametrize("bad", ["true", "1", 1, 0, None])
def test_allow_pq_must_be_a_real_bool(bad):
    with pytest.raises(ProofError):
        MldsaJcsProofSuite(allow_pq=bad)
    with pytest.raises(ProofError):
        MldsaRdfcProofSuite(allow_pq=bad)


def test_ml_dsa_unavailable_is_typed(monkeypatch, key):
    monkeypatch.setattr(di_mldsa, "mldsa_available", lambda: False)
    with pytest.raises(UnsupportedCryptosuite, match="not available"):
        MldsaJcsProofSuite(allow_pq=True).add_proof(
            CRED, signing_key=key, verification_method="did:example:x#k")


def test_classical_suites_refuse_mldsa_cryptosuites(key):
    secured = _sign(MldsaJcsProofSuite, key)
    with pytest.raises(UnsupportedCryptosuite):
        EddsaJcsProofSuite().verify(secured, now=NOW)
    with pytest.raises(UnsupportedCryptosuite):
        DataIntegrityProofSuite().verify(secured, now=NOW)


# --------------------------------------------------------------------------- #
# the key is pinned by the cryptosuite
# --------------------------------------------------------------------------- #

def test_wrong_parameter_set_key_refused(suite_cls, key):
    other_alg = "ML-DSA-65" if key.alg == "ML-DSA-44" else "ML-DSA-44"
    other = MLDSASigningKey.generate("o", alg=other_alg)
    secured = _sign(suite_cls, key)
    with pytest.raises(ProofMalformed, match="alg"):
        suite_cls(allow_pq=True).verify(secured, public_key_jwk=other.public_jwk(), now=NOW)
    # an AKP key relabelled with the suite's alg still fails (the bytes are the other set)
    relabelled = dict(other.public_jwk(), alg=key.alg)
    with pytest.raises(SignatureInvalid):
        suite_cls(allow_pq=True).verify(secured, public_key_jwk=relabelled, now=NOW)


def test_cryptosuite_swap_44_to_65_refused(suite_cls):
    k44 = MLDSASigningKey.generate("k", alg="ML-DSA-44")
    secured = _sign(suite_cls, k44)
    secured["proof"]["cryptosuite"] = secured["proof"]["cryptosuite"].replace("44", "65")
    with pytest.raises(ProofMalformed, match="ML-DSA-65"):
        suite_cls(allow_pq=True).verify(secured, public_key_jwk=k44.public_jwk(), now=NOW)


def test_same_alg_other_key_fails(suite_cls, key):
    secured = _sign(suite_cls, key)
    other = MLDSASigningKey.generate("o", alg=key.alg)
    with pytest.raises(SignatureInvalid):
        suite_cls(allow_pq=True).verify(secured, public_key_jwk=other.public_jwk(), now=NOW)


@pytest.mark.parametrize("jwk", [
    {"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
    {"kty": "AKP", "pub": "AAAA"},                                       # alg missing
    {"kty": "AKP", "alg": "ML-DSA-87", "pub": "AAAA"},
    {"kty": "AKP", "alg": "ML-DSA-44", "pub": 7},
])
def test_non_matching_keys_refused(jwk):
    k44 = MLDSASigningKey.generate("k", alg="ML-DSA-44")
    secured = _sign(MldsaJcsProofSuite, k44)
    with pytest.raises(ProofMalformed):
        MldsaJcsProofSuite(allow_pq=True).verify(secured, public_key_jwk=jwk, now=NOW)


def test_private_akp_jwk_refused_as_public_key(key):
    secured = _sign(MldsaJcsProofSuite, key)
    with pytest.raises(ProofMalformed, match="priv"):
        MldsaJcsProofSuite(allow_pq=True).verify(
            secured, public_key_jwk=key.private_jwk(), now=NOW)


def test_wrong_length_akp_pub_is_signature_invalid(key):
    secured = _sign(MldsaJcsProofSuite, key)
    jwk = {"kty": "AKP", "alg": key.alg, "pub": "AAAA"}
    with pytest.raises(SignatureInvalid):
        MldsaJcsProofSuite(allow_pq=True).verify(secured, public_key_jwk=jwk, now=NOW)


def test_signing_keys_outside_the_suites_refused(suite_cls):
    for sk in (Ed25519SigningKey.generate(kid="k"), MLDSASigningKey.generate("k", alg="ML-DSA-87")):
        with pytest.raises(UnsupportedCryptosuite):
            suite_cls(allow_pq=True).add_proof(
                CRED, signing_key=sk, verification_method="did:example:x#k")


# --------------------------------------------------------------------------- #
# tampering, encoding, hash
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("where", ["document", "proof", "context"])
def test_tampered_document_fails(suite_cls, key, where):
    secured = _sign(suite_cls, key)
    if where == "document":
        secured["credentialSubject"]["name"] = "Mallory"
    elif where == "proof":
        secured["proof"]["created"] = "2020-01-01T00:00:00Z"
    else:
        # redefines a term the signature covered (refused under RDFC: v2 protects it)
        secured["@context"] = secured["@context"] + [{"name": "https://evil.example/name"}]
    with pytest.raises(ProofError):
        suite_cls(allow_pq=True).verify(secured, public_key_jwk=key.public_jwk(), now=NOW)


def test_tampered_signature_fails(suite_cls, key):
    secured = _sign(suite_cls, key)
    sig = bytearray(base64.urlsafe_b64decode(secured["proof"]["proofValue"][1:] + "=="))
    sig[10] ^= 1
    secured["proof"]["proofValue"] = encode_multibase(bytes(sig), base="u")
    with pytest.raises(SignatureInvalid):
        suite_cls(allow_pq=True).verify(secured, public_key_jwk=key.public_jwk(), now=NOW)


def test_z_proof_value_refused(suite_cls, key):
    """The same signature re-encoded base58btc (``z``) is not an ML-DSA proofValue."""
    secured = _sign(suite_cls, key)
    sig = base64.urlsafe_b64decode(secured["proof"]["proofValue"][1:] + "==")
    secured["proof"]["proofValue"] = "z" + b58btc_encode(sig)
    with pytest.raises(ProofMalformed, match="proofValue"):
        suite_cls(allow_pq=True).verify(secured, public_key_jwk=key.public_jwk(), now=NOW)


@pytest.mark.parametrize("pv", ["u" + "A" * 5, "uAAA=", "uAA+/", "U" + "A" * 8, ""])
def test_malformed_u_proof_values(pv, key):
    secured = _sign(MldsaJcsProofSuite, key)
    secured["proof"]["proofValue"] = pv
    with pytest.raises(ProofMalformed):
        MldsaJcsProofSuite(allow_pq=True).verify(secured, public_key_jwk=key.public_jwk(), now=NOW)


def test_wrong_hash_does_not_verify():
    """mldsa65-jcs-2024 hashes with SHA-384: an ML-DSA-65 signature over the SHA-256
    hashData (the mldsa44 rule) is refused, and the right one is 96 bytes."""
    k65 = MLDSASigningKey.generate("k", alg="ML-DSA-65")
    proof = {"type": "DataIntegrityProof", "cryptosuite": "mldsa65-jcs-2024",
             "created": "2026-12-01T00:00:00Z", "verificationMethod": "did:example:x#k",
             "proofPurpose": "assertionMethod"}
    cfg = dict(proof, **{"@context": CRED["@context"]})
    wrong = hashlib.sha256(canonicalize(cfg)).digest() + hashlib.sha256(canonicalize(CRED)).digest()
    right = hashlib.sha384(canonicalize(cfg)).digest() + hashlib.sha384(canonicalize(CRED)).digest()
    assert len(right) == 96
    suite = MldsaJcsProofSuite(allow_pq=True)
    for data, ok in ((wrong, False), (right, True)):
        secured = dict(copy.deepcopy(CRED), proof=dict(
            proof, proofValue=encode_multibase(k65.sign(data), base="u")))
        if ok:
            suite.verify(secured, public_key_jwk=k65.public_jwk(), now=NOW)
        else:
            with pytest.raises(SignatureInvalid):
                suite.verify(secured, public_key_jwk=k65.public_jwk(), now=NOW)


def test_rdfc_suite_refuses_jcs_cryptosuite_and_back(key):
    pytest.importorskip("pyld")
    jcs = _sign(MldsaJcsProofSuite, key)
    with pytest.raises(UnsupportedCryptosuite):
        MldsaRdfcProofSuite(allow_pq=True).verify(jcs, public_key_jwk=key.public_jwk(), now=NOW)
    rdfc = _sign(MldsaRdfcProofSuite, key)
    with pytest.raises(UnsupportedCryptosuite):
        MldsaJcsProofSuite(allow_pq=True).verify(rdfc, public_key_jwk=key.public_jwk(), now=NOW)


@pytest.mark.parametrize("bad", ["yesterday", 12, ["2026-01-01T00:00:00Z"]])
def test_invalid_created_refused(key, bad):
    secured = _sign(MldsaJcsProofSuite, key)
    secured["proof"]["created"] = bad
    with pytest.raises(MalformedTimestamp):
        MldsaJcsProofSuite(allow_pq=True).verify(secured, public_key_jwk=key.public_jwk(), now=NOW)


def test_policy_checks_still_apply(key):
    secured = _sign(MldsaJcsProofSuite, key)
    suite = MldsaJcsProofSuite(allow_pq=True)
    with pytest.raises(ProofError):
        suite.verify(secured, expected_proof_purpose="authentication", now=NOW)
    with pytest.raises(ProofError):
        suite.verify(secured, now=datetime(2025, 1, 1, tzinfo=timezone.utc))


# --------------------------------------------------------------------------- #
# INVALID_PROOF_DATETIME: strict XSD 1.1 dateTime on signed-valid proofs (§3.1.2)
# --------------------------------------------------------------------------- #

def _sign_with_field(monkeypatch, suite_cls, key, field, value):
    """Sign a proof whose *field* carries *value* verbatim, so the signature covers it and
    only the dateTime check can fail."""
    if field == "created":
        monkeypatch.setattr(di_mldsa, "utc_iso", lambda *a, **k: value)
        try:
            return _sign(suite_cls, key)
        finally:
            monkeypatch.undo()
    # expires: sign the proof config by hand through the suite's own hashData
    suite = suite_cls(allow_pq=True)
    cryptosuite = di_mldsa._suite_for(suite._canon, key.alg)
    _, _, hash_name = di_mldsa._PROFILE[cryptosuite]
    proof = {"type": "DataIntegrityProof", "cryptosuite": cryptosuite,
             "created": "2026-12-01T00:00:00Z", "expires": value,
             "verificationMethod": _did_key(key), "proofPurpose": "assertionMethod"}
    loader = (di_mldsa.document_loader(None) if suite._canon == di_mldsa._RDFC else None)
    data = suite._hash_data(copy.deepcopy(CRED), dict(proof, **{"@context": CRED["@context"]}),
                            hash_name, loader)
    secured = copy.deepcopy(CRED)
    secured["proof"] = dict(proof, proofValue=encode_multibase(key.sign(data), base="u"))
    return secured


_BAD_DATETIMES = [
    "", "  ", "2026-12-01", "2026-12-01 00:00:00Z", "20261201T000000Z",
    "2026-12-01T00:00:00+0000", " 2026-12-01T00:00:00Z", "2026-12-01T00:00:00Z\n",
    "2026-02-30T00:00:00Z", "2025-02-29T00:00:00Z", "2026-12-01T25:00:00Z",
    "2026-12-01T00:00Z", "2026-12-01T00:00:00.Z", "2026-12-01T00:00:00+15:00",
    "02026-12-01T00:00:00Z", "2026-12-01t00:00:00z", "\uff12026-12-01T00:00:00Z",
]
_GOOD_DATETIMES = [
    "2026-12-01T00:00:00Z", "2026-12-01T00:00:00.5Z", "2026-12-01T00:00:00.123456789Z",
    "2026-12-01T01:00:00+01:00", "2026-11-30T19:00:00.25-05:00", "2026-12-01T00:00:00",
    "2024-02-29T12:00:00Z",
]


@pytest.mark.parametrize("bad", _BAD_DATETIMES)
@pytest.mark.parametrize("field", ["created", "expires"])
def test_signed_proof_with_non_xsd_datetime_refused(monkeypatch, suite_cls, key, field, bad):
    secured = _sign_with_field(monkeypatch, suite_cls, key, field, bad)
    assert secured["proof"][field] == bad                    # the signature covers it
    with pytest.raises(MalformedTimestamp):
        suite_cls(allow_pq=True).verify(secured, public_key_jwk=key.public_jwk(), now=NOW)


@pytest.mark.parametrize("field", ["created", "expires"])
def test_signed_proof_with_null_datetime_refused(monkeypatch, key, field):
    """A present JSON null is not "absent" (JCS signs it; RDFC cannot express it)."""
    secured = _sign_with_field(monkeypatch, MldsaJcsProofSuite, key, field, None)
    with pytest.raises(MalformedTimestamp):
        MldsaJcsProofSuite(allow_pq=True).verify(secured, public_key_jwk=key.public_jwk(), now=NOW)


@pytest.mark.parametrize("good", _GOOD_DATETIMES)
def test_signed_proof_with_xsd_created_verifies(monkeypatch, suite_cls, key, good):
    secured = _sign_with_field(monkeypatch, suite_cls, key, "created", good)
    suite_cls(allow_pq=True).verify(secured, public_key_jwk=key.public_jwk(), now=NOW)


@pytest.mark.parametrize("good", ["2027-01-01T00:00:00.5Z", "2027-01-01T01:00:00+01:00"])
def test_signed_proof_with_xsd_expires_verifies(monkeypatch, suite_cls, key, good):
    secured = _sign_with_field(monkeypatch, suite_cls, key, "expires", good)
    suite_cls(allow_pq=True).verify(secured, public_key_jwk=key.public_jwk(), now=NOW)


def test_classical_created_parsing_unchanged():
    """The strict check is PQ-only: the classical bound parser still reads a date-only
    ``created`` and skips a blank one (no behaviour change for the classical suites)."""
    from openvc.proof._verify_common import _bound, is_xsd_datetime
    assert _bound({"created": "2026-12-01"}, "created") is not None
    assert _bound({"created": "  "}, "created") is None
    assert not is_xsd_datetime("2026-12-01")
    assert is_xsd_datetime("-0044-03-15T12:00:00Z") and is_xsd_datetime("12026-01-01T00:00:00Z")
    assert is_xsd_datetime("0000-02-29T00:00:00Z")           # XSD 1.1 year 0 is a leap year
    assert is_xsd_datetime("2026-12-01T24:00:00Z")
