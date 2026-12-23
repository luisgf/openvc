"""
tests/test_jcs_large_integers.py — the JCS canonicalizer refuses an integer whose digits are
not the ones it signs (#398).

RFC 8785 writes every JSON number as an IEEE 754 double. Past 2**53 several integers share one
double, so ``1234567890123456789`` and ``1234567890123456790`` had one canonical form,
``1234567890123456800``: a signature over either verified the other, and openvc handed the
caller the digits of the document, not the signed ones. An integer is now accepted only when
it is the number its canonical text spells. That rule is openvc's own: §3.1 recommends strings
for longer integers and allows every number that a double can express, 2**60 for one, which is
refused here because its text has other digits.

Negatives first. A document below is signed with the digits JCS writes and then served with
other digits of the same double, which is what another conformant signer, or anybody who
handles the document after the signature, can put there.
"""
from __future__ import annotations

import asyncio
import base64
import copy
import decimal
import hashlib
import json
from decimal import Decimal
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from openvc import verify_credential, verify_credential_async, verify_many
from openvc.did.did_webvh import (
    AsyncDidWebvhResolver,
    DidWebvhError,
    DidWebvhResolver,
    _jcs,
    _multihash_b58,
)
from openvc.keys import (
    Ed25519SigningKey,
    MLDSASigningKey,
    P256SigningKey,
    P384SigningKey,
    mldsa_available,
)
from openvc.multibase import encode_multibase, encode_varint
from openvc.proof._jcs import JcsError, canonicalize
from openvc.proof.di_jcs import EcdsaJcsProofSuite, EddsaJcsProofSuite
from openvc.proof.di_mldsa import MldsaJcsProofSuite
from openvc.proof.errors import ProofMalformed

SIGNED = 1234567890123456800          # the digits JCS writes for the double of the next two
SERVED = (1234567890123456789, 1234567890123456790)
MESSAGE_BOUND = 200

# (integer, the text JCS writes for its double): the digits differ.
_REFUSED = [
    (2**53 + 1, b"9007199254740992"),
    (12345678901234567, b"12345678901234568"),             # 17 digits
    (123456789012345678, b"123456789012345680"),           # 18 digits
    (2**60, b"1152921504606847000"),                       # a double holds it; the text does not
    (2**63 - 1, b"9223372036854776000"),                   # RFC 8785 Appendix D, "int64Max"
    (2**64 - 1, b"18446744073709552000"),
    (1234567890123456789, b"1234567890123456800"),
    (1234567890123456790, b"1234567890123456800"),
    (123456789012345678000, b"123456789012345680000"),     # a multiple of 1000
    (2**68, b"295147905179352830000"),                     # Appendix B lists the text on the right
    (10**21 + 1, b"1e+21"),
    (int(1e23), b"1e+23"),
    (10**30 + 1, b"1e+30"),
    (10**200 + 1, b"1e+200"),
]

# The digits are the ones JCS writes, or spell the same number as its exponent form.
_ACCEPTED = [
    (0, b"0"),
    (1, b"1"),
    (2**53 - 1, b"9007199254740991"),
    (2**53, b"9007199254740992"),                          # Appendix B, "Max pos int"
    (2**53 + 2, b"9007199254740994"),
    (1234567890123456800, b"1234567890123456800"),
    (295147905179352830000, b"295147905179352830000"),     # Appendix B, "~2**68"
    (999999999999999700000, b"999999999999999700000"),     # Appendix B
    (999999999999999900000, b"999999999999999900000"),     # Appendix B
    (10**21, b"1e+21"),                                    # Appendix B
    (10**23, b"1e+23"),                                    # Appendix B
    (17976931348623157 * 10**292, b"1.7976931348623157e+308"),   # Appendix B, "Max pos number"
]


# --------------------------------------------------------------------------- #
# signers
# --------------------------------------------------------------------------- #

_VARINT = {"Ed25519": 0xED, "P-256": 0x1200, "P-384": 0x1201,
           "ML-DSA-44": 0x1210, "ML-DSA-65": 0x1211}


def _signer(kind: str) -> tuple[Any, str]:
    """A signing key and the ``did:key`` verification method that names it."""
    if kind == "Ed25519":
        key: Any = Ed25519SigningKey.generate(kid="_")
        raw = key.public_key_raw()
    elif kind in ("P-256", "P-384"):
        key = (P256SigningKey if kind == "P-256" else P384SigningKey).generate(kid="_")
        raw = key.public_key_raw(compressed=True)
    else:
        key = MLDSASigningKey.generate("_", alg=kind)
        raw = base64.urlsafe_b64decode(key.public_jwk()["pub"] + "==")
    multikey = encode_multibase(encode_varint(_VARINT[kind]) + raw)
    return key, f"did:key:{multikey}#{multikey}"


def _credential(number: Any, issuer: str = "did:example:issuer") -> dict:
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": issuer,
        "credentialSubject": {"id": "did:example:s", "membership": {"numbers": [7, number]}},
    }


def _served(document: dict, number: Any) -> dict:
    """*document* with its last number replaced, the signature left as it is."""
    out = copy.deepcopy(document)
    out["credentialSubject"]["membership"]["numbers"][-1] = number
    return out


_SUITES = [
    pytest.param(EddsaJcsProofSuite, "Ed25519", id="eddsa-jcs-2022"),
    pytest.param(EcdsaJcsProofSuite, "P-256", id="ecdsa-jcs-2019-p256"),
    pytest.param(EcdsaJcsProofSuite, "P-384", id="ecdsa-jcs-2019-p384"),
    pytest.param(MldsaJcsProofSuite, "ML-DSA-44", id="mldsa44-jcs-2024", marks=pytest.mark.skipif(
        not mldsa_available(), reason="ML-DSA needs cryptography>=48 built against OpenSSL>=3.5")),
    pytest.param(MldsaJcsProofSuite, "ML-DSA-65", id="mldsa65-jcs-2024", marks=pytest.mark.skipif(
        not mldsa_available(), reason="ML-DSA needs cryptography>=48 built against OpenSSL>=3.5")),
]


def _suite(cls: Any) -> Any:
    return cls(allow_pq=True) if cls is MldsaJcsProofSuite else cls()


# --------------------------------------------------------------------------- #
# the canonicalizer
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("sign", [1, -1])
@pytest.mark.parametrize("value, text", _REFUSED)
def test_an_integer_with_other_digits_than_the_signed_ones_is_refused(value, text, sign):
    signed = text if sign == 1 else b"-" + text
    # the premise: the double of *value* is the double of the text, so JCS writes that text
    assert float(sign * value) == float(signed)
    with pytest.raises(JcsError, match="string"):
        canonicalize(sign * value)
    with pytest.raises(JcsError):
        canonicalize({"a": [{"b": sign * value}]})


@pytest.mark.parametrize("sign", [1, -1])
@pytest.mark.parametrize("value, text", _ACCEPTED)
def test_an_integer_with_the_signed_digits_is_accepted(value, text, sign):
    assert canonicalize(sign * value) == (text if sign == 1 or value == 0 else b"-" + text)


def test_the_message_names_the_signed_digits_and_stays_short():
    with pytest.raises(JcsError) as info:
        canonicalize(1234567890123456789)
    assert "1234567890123456800" in str(info.value)
    longest = 10**308 + 1                                  # 309 digits, inside the double range
    with pytest.raises(JcsError) as info:
        canonicalize(longest)
    assert "1e+308" in str(info.value) and len(str(info.value)) < MESSAGE_BOUND


def test_an_integer_past_the_double_range_is_still_refused():
    for value in (10**309, -(10**309)):
        with pytest.raises(JcsError, match="range"):
            canonicalize(value)


def test_a_string_carries_every_digit():
    first, second = (canonicalize({"n": str(n)}) for n in SERVED)
    assert first == b'{"n":"1234567890123456789"}' and first != second


def test_a_number_written_as_a_float_is_the_signed_double():
    """``json.loads`` has rounded it already, so the caller holds the double that was signed.
    ``int()`` of it is the exact value of that double, which is not what the text spells."""
    parsed = json.loads('{"n": 1234567890123456789.0}')
    assert canonicalize(parsed) == b'{"n":1234567890123456800}'
    assert parsed["n"] == float(SIGNED)
    assert int(parsed["n"]) == 1234567890123456768


def test_the_rule_does_not_depend_on_the_decimal_context_of_the_caller():
    # one that keeps one digit, and raises on whatever it rounds
    signals = list(decimal.getcontext().traps)
    with decimal.localcontext(decimal.Context(prec=1, Emax=9, Emin=-9, traps=signals)):
        for value, text in _ACCEPTED:
            assert canonicalize(value) == text
        for value, _text in _REFUSED:
            with pytest.raises(JcsError, match="string"):
                canonicalize(value)


_WIDE = st.one_of(
    st.integers(-2**70, 2**70),
    st.integers(-10**24, 10**24),
    st.integers(2**53 - 4, 2**53 + 4),
    st.integers(10**307, 10**308),
)


@settings(max_examples=400, deadline=None)
@given(value=_WIDE, step=st.integers(1, 4096))
def test_two_accepted_integers_never_share_their_signed_text(value, step):
    texts = []
    for number in (value, value + step):
        try:
            texts.append(canonicalize(number))
        except JcsError:
            texts.append(None)
            continue
        assert Decimal(texts[-1].decode()) == number       # the text spells the integer itself
    assert None in texts or texts[0] != texts[1]


@settings(max_examples=400, deadline=None)
@given(value=_WIDE)
def test_the_signed_text_is_always_accepted_as_an_integer(value):
    """The rule refuses other digits, never the number: the integer that the canonical text
    spells has that same text, so an issuer can always write the number JCS signs."""
    rounded = canonicalize(float(value))
    assert canonicalize(int(Decimal(rounded.decode()))) == rounded


# --------------------------------------------------------------------------- #
# the Data Integrity suites
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("suite_cls, kind", _SUITES)
def test_other_digits_of_the_signed_double_do_not_verify(suite_cls, kind):
    key, vm = _signer(kind)
    suite = _suite(suite_cls)
    signed = suite.add_proof(_credential(SIGNED), signing_key=key, verification_method=vm)
    suite.verify(signed, public_key_jwk=key.public_jwk())            # the signed digits do
    for number in SERVED:
        with pytest.raises(ProofMalformed, match="JCS"):
            suite.verify(_served(signed, number), public_key_jwk=key.public_jwk())


@pytest.mark.parametrize("suite_cls, kind", _SUITES)
def test_openvc_does_not_sign_digits_it_would_change(suite_cls, kind):
    key, vm = _signer(kind)
    for number in SERVED:
        with pytest.raises(ProofMalformed, match="JCS"):
            _suite(suite_cls).add_proof(
                _credential(number), signing_key=key, verification_method=vm)


def test_the_digits_are_checked_in_the_proof_options_too():
    """The proof options are signed as well, extra members included. ``add_proof`` takes
    none, so this proof is put together here, as another signer would."""
    key, vm = _signer("Ed25519")
    unsecured = _credential(1)
    options = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022",
               "created": "2026-01-01T00:00:00Z", "verificationMethod": vm,
               "proofPurpose": "assertionMethod", "sequence": SIGNED}
    data = b"".join(hashlib.sha256(canonicalize(part)).digest() for part in (
        {**options, "@context": unsecured["@context"]}, unsecured))
    proof = {**options, "proofValue": encode_multibase(key.sign(data))}
    suite = EddsaJcsProofSuite()
    suite.verify({**unsecured, "proof": proof}, public_key_jwk=key.public_jwk())
    for number in SERVED:
        with pytest.raises(ProofMalformed, match="JCS"):
            suite.verify({**unsecured, "proof": {**proof, "sequence": number}},
                         public_key_jwk=key.public_jwk())


def test_the_pipeline_refuses_other_digits_sync_async_and_in_a_batch():
    key, vm = _signer("Ed25519")
    signed = EddsaJcsProofSuite().add_proof(
        _credential(SIGNED, issuer=vm.partition("#")[0]), signing_key=key, verification_method=vm)
    subject = verify_credential(signed).credential["credentialSubject"]
    assert subject["membership"]["numbers"] == [7, SIGNED]
    for number in SERVED:
        forged = _served(signed, number)
        with pytest.raises(ProofMalformed):
            verify_credential(forged)
        with pytest.raises(ProofMalformed):
            asyncio.run(verify_credential_async(forged))
    batch = verify_many([_served(signed, SERVED[0]), signed])
    assert [item.ok for item in batch] == [False, True]
    assert isinstance(batch[0].error, ProofMalformed)


def test_a_jcs_presentation_holds_the_credentials_inside_it_to_the_rule():
    """The holder's proof signs the credentials it carries as well, so the rule reaches one
    that has an RDF proof and verifies on its own. An RDF presentation of it still works."""
    pytest.importorskip("pyld")
    from openvc.openid4vp import verify_vp_token
    from openvc.proof.data_integrity import DataIntegrityProofSuite

    (key, vm), (holder, holder_vm) = _signer("Ed25519"), _signer("Ed25519")
    holder_did = holder_vm.partition("#")[0]
    credential = _credential(SERVED[0], issuer=vm.partition("#")[0])
    credential["credentialSubject"]["id"] = holder_did
    credential["@context"].append({"@vocab": "https://issuer.example/terms#"})
    credential = DataIntegrityProofSuite().add_proof(
        credential, signing_key=key, verification_method=vm)
    verify_credential(credential)

    def present(suite: Any, inner: dict) -> dict:
        return suite.add_proof(
            {"@context": ["https://www.w3.org/ns/credentials/v2"],
             "type": ["VerifiablePresentation"], "holder": holder_did,
             "verifiableCredential": [inner]},
            signing_key=holder, verification_method=holder_vm,
            proof_purpose="authentication", challenge="nonce-1", domain="verifier.example")

    def verify(presentation: dict) -> Any:
        return verify_vp_token(
            {"q": [presentation]}, nonce="nonce-1", client_id="verifier.example",
            dcql_query={"credentials": [{"id": "q", "format": "ldp_vc", "meta": {}}]})

    accepted = verify(present(DataIntegrityProofSuite(), credential))
    assert accepted.presentations[0].credentials[0].credential == credential

    with pytest.raises(ProofMalformed, match="JCS"):                 # a wallet that uses openvc
        present(EddsaJcsProofSuite(), credential)
    # another wallet: it signs the text of the double, as openvc does for the number it spells
    presentation = present(EddsaJcsProofSuite(), _served(credential, SIGNED))
    presentation["verifiableCredential"] = [credential]
    with pytest.raises(ProofMalformed, match="JCS"):
        verify(presentation)


# --------------------------------------------------------------------------- #
# did:webvh, whose log hashes and proofs are JCS too
# --------------------------------------------------------------------------- #

def _webvh_log(number: int) -> tuple[str, str]:
    """A valid one-entry did:webvh log whose document carries *number*: its own SCID, its
    entry hash and an ``eddsa-jcs-2022`` proof by its ``updateKey``."""
    key, vm = _signer("Ed25519")
    multikey = vm.partition("#")[2]
    template = {
        "versionId": "{SCID}", "versionTime": "2026-01-01T00:00:00Z",
        "parameters": {"method": "did:webvh:1.0", "scid": "{SCID}", "updateKeys": [multikey]},
        "state": {"id": "did:webvh:{SCID}:issuer.example", "capacity": number,
                  "verificationMethod": [{
                      "id": "did:webvh:{SCID}:issuer.example#k", "type": "JsonWebKey2020",
                      "controller": "did:webvh:{SCID}:issuer.example",
                      "publicKeyJwk": key.public_jwk()}]}}
    scid = _multihash_b58(_jcs(template))
    entry = json.loads(json.dumps(template).replace("{SCID}", scid))
    entry["versionId"] = f"1-{_multihash_b58(_jcs({**entry, 'versionId': scid}))}"
    options = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022",
               "verificationMethod": vm, "created": "2026-01-01T00:00:00Z",
               "proofPurpose": "assertionMethod"}
    hash_data = (hashlib.sha256(_jcs(options)).digest() + hashlib.sha256(_jcs(entry)).digest())
    entry["proof"] = [{**options, "proofValue": encode_multibase(key.sign(hash_data))}]
    return f"did:webvh:{scid}:issuer.example", json.dumps(entry) + "\n"


def test_a_did_webvh_log_served_with_other_digits_is_refused():
    did, log = _webvh_log(SIGNED)
    assert DidWebvhResolver(fetch=lambda _url: log).resolve(did).id == did
    for number in SERVED:
        hostile = log.replace(str(SIGNED), str(number))
        assert hostile != log
        with pytest.raises(DidWebvhError, match="JCS"):
            DidWebvhResolver(fetch=lambda _url: hostile).resolve(did)

        async def fetch(_url: str) -> str:
            return hostile

        with pytest.raises(DidWebvhError, match="JCS"):
            asyncio.run(AsyncDidWebvhResolver(fetch=fetch).resolve(did))
