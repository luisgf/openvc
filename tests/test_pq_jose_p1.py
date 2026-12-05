"""
tests/test_pq_jose_p1.py — EXPERIMENTAL ML-DSA (RFC 9964) JOSE completion, ADR-0010 D3 (P1).

Pinned here, per parameter set where it matters:

  * ``keys.verify_signature`` binds an AKP key to the header ``alg``: kty ``AKP``, the
    REQUIRED ``alg`` member present and equal, no ``priv``, the parameter set's ``pub``
    length — each a typed ``InvalidKey`` before any signature is checked;
  * ``canonical_public_jwk`` / ``jwk_thumbprint`` accept AKP with the RFC 9964 §6 member
    set (``alg``, ``kty``, ``pub``), the thumbprint equal to a hand-built digest; a public
    AKP key carrying ``priv`` is refused by ``canonical_public_jwk``;
  * ``VpJwtProofSuite(allow_pq=...)``, the SD-JWT VC Key Binding JWT with an AKP
    ``cnf.jwk``, and the Token Status List (``allow_pq`` on build and verify): round-trip
    when opted in, ``UnsupportedAlgorithm`` before any crypto when not, and a non-bool
    ``allow_pq`` refused;
  * OpenID4VCI key proofs with an AKP header ``jwk`` once ``allowed_algs`` is widened.

Round-trip + negative paths; the RFC 9964 Appendix A.1 JOSE examples are pinned separately
in ``tests/test_pq_rfc9964_vectors.py``. Skipped unless ML-DSA is usable here.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json

import pytest

from openvc.keys import (
    InvalidKey,
    MLDSASigningKey,
    NonCanonicalKey,
    P256SigningKey,
    canonical_public_jwk,
    jwk_thumbprint,
    mldsa_available,
    verify_signature,
)
from openvc.proof.errors import ClaimsInvalid, ProofError, SignatureInvalid, UnsupportedAlgorithm
from openvc.proof.sd_jwt import SdJwtError, SdJwtVcProofSuite
from openvc.proof.vc_jwt import ALLOWED_ALGS, ALLOWED_ALGS_PQ
from openvc.proof.vp_jwt import VpJwtProofSuite
from openvc.status import StatusListError, build_status_list_token, verify_status_list_token

pytestmark = pytest.mark.skipif(
    not mldsa_available(), reason="ML-DSA needs cryptography>=50 built against OpenSSL>=3.5")

ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
PUB_BYTES = {"ML-DSA-44": 1312, "ML-DSA-65": 1952, "ML-DSA-87": 2592}
SIG_BYTES = {"ML-DSA-44": 2420, "ML-DSA-65": 3309, "ML-DSA-87": 4627}
OTHER = {"ML-DSA-44": "ML-DSA-65", "ML-DSA-65": "ML-DSA-87", "ML-DSA-87": "ML-DSA-44"}
VCT = "https://credentials.example/pq"
AUD = "https://verifier.example"
NONCE = "n-0S6_WzA2Mj"
NOT_BOOL = ["false", "0", 0, 1, None, "True"]

_KEYS: dict[str, MLDSASigningKey] = {}


def _key(alg: str) -> MLDSASigningKey:
    """One key per parameter set for the module (keygen is the slow part)."""
    if alg not in _KEYS:
        _KEYS[alg] = MLDSASigningKey.generate(kid=f"did:example:holder#{alg}", alg=alg)
    return _KEYS[alg]


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64u_json(obj) -> str:
    return _b64u(json.dumps(obj, separators=(",", ":")).encode())


def _forbid_crypto(monkeypatch):
    """Make every signature primitive fail the test if it is reached."""
    def boom(**_kw):
        raise AssertionError("signature verification reached despite the allow-list")
    monkeypatch.setattr("openvc.keys.verify_signature", boom)
    monkeypatch.setattr("openvc.proof.sd_jwt.verify_signature", boom)


# --------------------------------------------------------------------------- #
# keys.verify_signature — AKP key bound to the header alg
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("alg", ALGS)
def test_verify_signature_round_trip_and_sizes(alg):
    key = _key(alg)
    sig = key.sign(b"in")
    pub = key.public_jwk()
    assert len(sig) == SIG_BYTES[alg]
    assert len(base64.urlsafe_b64decode(pub["pub"] + "==")) == PUB_BYTES[alg]
    assert verify_signature(alg=alg, public_jwk=pub, signing_input=b"in", signature=sig)
    assert not verify_signature(alg=alg, public_jwk=pub, signing_input=b"out", signature=sig)


@pytest.mark.parametrize("alg", ALGS)
def test_verify_signature_refuses_key_of_another_parameter_set(alg):
    # an ML-DSA-44 key verified under an ML-DSA-65 header: refused on the key's alg member
    key = _key(alg)
    sig = key.sign(b"m")
    with pytest.raises(InvalidKey, match="does not match"):
        verify_signature(alg=OTHER[alg], public_jwk=key.public_jwk(),
                         signing_input=b"m", signature=sig)


@pytest.mark.parametrize("alg", ALGS)
def test_verify_signature_refuses_relabelled_key(alg):
    # relabel the key's own alg to the header's: now the pub length gives it away
    key = _key(alg)
    jwk = dict(key.public_jwk(), alg=OTHER[alg])
    # a longer key fails the cheap length bound, a shorter one the decoded-length check
    with pytest.raises(InvalidKey, match=f"(must decode to|base64url encoding of) "
                                         f"{PUB_BYTES[OTHER[alg]]} bytes"):
        verify_signature(alg=OTHER[alg], public_jwk=jwk, signing_input=b"m",
                         signature=key.sign(b"m"))


@pytest.mark.parametrize("mutate, expect", [
    (lambda j: {k: v for k, v in j.items() if k != "alg"}, "must carry its 'alg'"),
    (lambda j: dict(j, kty="OKP"), "must have kty 'AKP'"),
    (lambda j: {k: v for k, v in j.items() if k != "kty"}, "must have kty 'AKP'"),
    (lambda j: dict(j, priv=_b64u(b"\x00" * 32)), "must not carry 'priv'"),
    (lambda j: dict(j, pub=j["pub"][:-8]), "must decode to 1952 bytes"),
    (lambda j: dict(j, pub=_b64u(b"\x01" * 1953)), "must decode to 1952 bytes"),
    (lambda j: dict(j, pub=12), "string 'pub'"),
    (lambda j: {k: v for k, v in j.items() if k != "pub"}, "string 'pub'"),
    (lambda j: dict(j, alg=["ML-DSA-65"]), "does not match"),
], ids=["no-alg", "kty-okp", "no-kty", "priv", "short-pub", "long-pub", "int-pub", "no-pub",
        "list-alg"])
def test_verify_signature_refuses_malformed_akp_typed(mutate, expect):
    key = _key("ML-DSA-65")
    with pytest.raises(InvalidKey, match=expect):
        verify_signature(alg="ML-DSA-65", public_jwk=mutate(key.public_jwk()),
                         signing_input=b"m", signature=key.sign(b"m"))


def test_verify_signature_private_jwk_is_refused():
    key = _key("ML-DSA-44")
    with pytest.raises(InvalidKey, match="priv"):
        verify_signature(alg="ML-DSA-44", public_jwk=key.private_jwk(),
                         signing_input=b"m", signature=key.sign(b"m"))


def test_verify_signature_non_object_key_typed():
    with pytest.raises(InvalidKey, match="JWK object"):
        verify_signature(alg="ML-DSA-44", public_jwk=["AKP"],     # type: ignore[arg-type]
                         signing_input=b"m", signature=b"")


# --------------------------------------------------------------------------- #
# canonical_public_jwk / jwk_thumbprint — RFC 9964 §6
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("alg", ALGS)
def test_thumbprint_is_rfc9964_member_set(alg):
    pub = _key(alg).public_jwk()
    noisy = dict(pub, kid="wallet-1", use="sig", key_ops=["verify"])
    by_hand = ('{"alg":"' + alg + '","kty":"AKP","pub":"' + pub["pub"] + '"}').encode()
    expected = _b64u(hashlib.sha256(by_hand).digest())
    assert jwk_thumbprint(pub) == expected
    assert jwk_thumbprint(noisy) == expected
    assert jwk_thumbprint(canonical_public_jwk(noisy)) == expected


@pytest.mark.parametrize("alg", ALGS)
def test_canonical_public_jwk_akp(alg):
    pub = _key(alg).public_jwk()
    canonical = canonical_public_jwk(dict(pub, kid="x", use="sig"))
    assert canonical == {"alg": alg, "kty": "AKP", "pub": pub["pub"]}
    assert canonical_public_jwk(pub, strict=True) == canonical


def test_thumbprint_needs_alg_member():
    pub = _key("ML-DSA-65").public_jwk()
    del pub["alg"]
    with pytest.raises(InvalidKey, match="'alg'"):
        jwk_thumbprint(pub)


@pytest.mark.parametrize("mutate, expect", [
    (lambda j: dict(j, priv=_b64u(b"\x00" * 32)), "must not carry 'priv'"),
    (lambda j: {k: v for k, v in j.items() if k != "alg"}, "alg=NoneType"),
    (lambda j: dict(j, alg="ML-DSA-99"), "alg='ML-DSA-99'"),
    (lambda j: dict(j, alg="ES256"), "alg='ES256'"),
    (lambda j: dict(j, pub=j["pub"][:-4]), "must decode to 1952 bytes"),
    (lambda j: dict(j, pub="A"), "not base64url"),
    (lambda j: dict(j, pub="A" * 4 + "\ud800"), "lone UTF-16 surrogate"),
], ids=["priv", "no-alg", "unknown-alg", "classical-alg", "short", "junk", "surrogate"])
def test_canonical_public_jwk_akp_fails_closed(mutate, expect):
    with pytest.raises(InvalidKey, match=expect):
        canonical_public_jwk(mutate(_key("ML-DSA-65").public_jwk()))


def test_canonical_public_jwk_akp_strict_refuses_non_alphabet():
    pub = _key("ML-DSA-65").public_jwk()
    # the standard alphabet decodes to the same bytes: tolerated, but not canonical
    assert "-" in pub["pub"] or "_" in pub["pub"]
    std = dict(pub, pub=pub["pub"].replace("-", "+").replace("_", "/"))
    assert canonical_public_jwk(std) == canonical_public_jwk(pub)
    with pytest.raises(NonCanonicalKey, match="'pub'"):
        canonical_public_jwk(std, strict=True)
    # junk the tolerant decoder would drop no longer fits: the padded length is the bound
    junk = dict(pub, pub=pub["pub"] + "!=")
    for strict in (False, True):
        with pytest.raises(InvalidKey, match="longer than the base64url encoding"):
            canonical_public_jwk(junk, strict=strict)


@pytest.mark.parametrize("alg", ALGS)
def test_akp_pub_length_bounded_before_decoding(alg, monkeypatch):
    """A cheap len(pub) check refuses an over-long ``pub`` before any base64 work (DoS)."""
    pub = _key(alg).public_jwk()
    limit = {"ML-DSA-44": 1752, "ML-DSA-65": 2604, "ML-DSA-87": 3456}[alg]
    padded = pub["pub"] + "=" * (-len(pub["pub"]) % 4)
    assert len(padded) == limit
    assert canonical_public_jwk(dict(pub, pub=padded)) == canonical_public_jwk(pub)

    def no_decode(_s):
        raise AssertionError("base64 decoding ran on an over-long pub")
    monkeypatch.setattr("openvc.keys._b64url_decode", no_decode)
    for huge in ("A" * (limit + 1), "A" * 10_000_000):
        with pytest.raises(InvalidKey, match="longer than the base64url encoding"):
            verify_signature(alg=alg, public_jwk=dict(pub, pub=huge),
                             signing_input=b"m", signature=b"s")
        with pytest.raises(InvalidKey, match="longer than"):
            canonical_public_jwk(dict(pub, pub=huge))


# --------------------------------------------------------------------------- #
# MLDSASigningKey.from_jwk — RFC 9964 §7.4 mismatched AKP parameters
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("alg", ALGS)
def test_from_jwk_pub_must_match_the_seed(alg):
    key = _key(alg)
    priv = key.private_jwk()
    assert MLDSASigningKey.from_jwk(priv, "k").public_jwk() == key.public_jwk()
    seed_only = {k: v for k, v in priv.items() if k != "pub"}
    assert MLDSASigningKey.from_jwk(seed_only, "k").public_jwk() == key.public_jwk()
    other = MLDSASigningKey.generate("o", alg=alg).public_jwk()["pub"]
    for bad in (other, priv["pub"][:-4], "A" * 10_000, 12, None, "!!"):
        with pytest.raises(InvalidKey, match="does not match"):
            MLDSASigningKey.from_jwk(dict(priv, pub=bad), "k")


def test_from_jwk_pub_of_another_parameter_set_refused():
    priv44 = _key("ML-DSA-44").private_jwk()
    with pytest.raises(InvalidKey, match="does not match"):
        MLDSASigningKey.from_jwk(dict(priv44, pub=_key("ML-DSA-65").public_jwk()["pub"]), "k")
    # relabelling the alg derives another key from the same seed: its pub no longer matches
    with pytest.raises(InvalidKey, match="does not match"):
        MLDSASigningKey.from_jwk(dict(priv44, alg="ML-DSA-65"), "k")


@pytest.mark.parametrize("bad", [12, None, "A" * 45, "AAAA"])
def test_from_jwk_malformed_priv_typed(bad):
    priv = _key("ML-DSA-44").private_jwk()
    with pytest.raises(InvalidKey):
        MLDSASigningKey.from_jwk(dict(priv, priv=bad), "k")


def test_from_jwk_alg_required():
    priv = _key("ML-DSA-44").private_jwk()
    for bad in ({k: v for k, v in priv.items() if k != "alg"}, dict(priv, alg="ES256")):
        with pytest.raises(InvalidKey, match="unsupported AKP alg"):
            MLDSASigningKey.from_jwk(bad, "k")


def test_canonical_public_jwk_akp_strict_refuses_padding():
    pub = _key("ML-DSA-44").public_jwk()               # 1312 bytes: base64url needs padding
    padded = dict(pub, pub=pub["pub"] + "=" * (-len(pub["pub"]) % 4))
    assert padded["pub"] != pub["pub"]
    assert canonical_public_jwk(padded) == canonical_public_jwk(pub)
    with pytest.raises(NonCanonicalKey, match="'pub'"):
        canonical_public_jwk(padded, strict=True)


# --------------------------------------------------------------------------- #
# VP-JWT — allow_pq
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("alg", ALGS)
def test_vp_jwt_round_trip(alg):
    key = _key(alg)
    suite = VpJwtProofSuite(allow_pq=True)
    vp = suite.sign([], holder_key=key, audience=AUD, nonce=NONCE)
    result = suite.verify(vp, audience=AUD, nonce=NONCE, holder_key_jwk=key.public_jwk())
    assert result.holder == "did:example:holder"
    assert result.credentials == ()


def test_vp_jwt_default_refuses_to_sign_mldsa():
    with pytest.raises(UnsupportedAlgorithm):
        VpJwtProofSuite().sign([], holder_key=_key("ML-DSA-65"), audience=AUD, nonce=NONCE)


def test_vp_jwt_default_rejects_mldsa_before_crypto(monkeypatch):
    key = _key("ML-DSA-65")
    vp = VpJwtProofSuite(allow_pq=True).sign([], holder_key=key, audience=AUD, nonce=NONCE)
    _forbid_crypto(monkeypatch)
    with pytest.raises(UnsupportedAlgorithm):
        VpJwtProofSuite().verify(vp, audience=AUD, nonce=NONCE, holder_key_jwk=key.public_jwk())


def test_vp_jwt_default_allow_list_unchanged():
    key = P256SigningKey.generate(kid="did:example:holder#p256")
    for suite in (VpJwtProofSuite(), VpJwtProofSuite(allow_pq=True)):
        vp = suite.sign([], holder_key=key, audience=AUD, nonce=NONCE)
        assert suite.verify(vp, audience=AUD, nonce=NONCE,
                            holder_key_jwk=key.public_jwk()).holder == "did:example:holder"
    assert VpJwtProofSuite()._algs == ALLOWED_ALGS
    assert VpJwtProofSuite(allow_pq=True)._algs == ALLOWED_ALGS | ALLOWED_ALGS_PQ


@pytest.mark.parametrize("flag", NOT_BOOL)
def test_vp_jwt_allow_pq_must_be_bool(flag):
    with pytest.raises(ProofError, match="allow_pq must be True or False"):
        VpJwtProofSuite(allow_pq=flag)


def test_vp_jwt_key_of_another_parameter_set_rejected():
    key = _key("ML-DSA-44")
    vp = VpJwtProofSuite(allow_pq=True).sign([], holder_key=key, audience=AUD, nonce=NONCE)
    # an ML-DSA-65 key pinned for an ML-DSA-44 header, and a relabelled 44 key
    for jwk in (_key("ML-DSA-65").public_jwk(), dict(key.public_jwk(), alg="ML-DSA-65")):
        with pytest.raises(SignatureInvalid, match="could not verify"):
            VpJwtProofSuite(allow_pq=True).verify(
                vp, audience=AUD, nonce=NONCE, holder_key_jwk=jwk)


def test_vp_jwt_holder_key_with_priv_rejected():
    key = _key("ML-DSA-65")
    vp = VpJwtProofSuite(allow_pq=True).sign([], holder_key=key, audience=AUD, nonce=NONCE)
    with pytest.raises(SignatureInvalid, match="priv"):
        VpJwtProofSuite(allow_pq=True).verify(
            vp, audience=AUD, nonce=NONCE, holder_key_jwk=key.private_jwk())


def test_vp_jwt_wrong_pub_length_rejected():
    key = _key("ML-DSA-65")
    vp = VpJwtProofSuite(allow_pq=True).sign([], holder_key=key, audience=AUD, nonce=NONCE)
    short = dict(key.public_jwk(), pub=_b64u(b"\x01" * 1951))
    with pytest.raises(SignatureInvalid, match="1952 bytes"):
        VpJwtProofSuite(allow_pq=True).verify(
            vp, audience=AUD, nonce=NONCE, holder_key_jwk=short)


def test_vp_jwt_forged_signature_rejected():
    key = _key("ML-DSA-87")
    vp = VpJwtProofSuite(allow_pq=True).sign([], holder_key=key, audience=AUD, nonce=NONCE)
    head, body, sig = vp.split(".")
    with pytest.raises(SignatureInvalid):
        VpJwtProofSuite(allow_pq=True).verify(
            f"{head}.{body}.{'A' * len(sig)}", audience=AUD, nonce=NONCE,
            holder_key_jwk=key.public_jwk())


def test_vp_jwt_mldsa_header_over_classical_key_rejected():
    # an ML-DSA header pointing at an EC key: the AKP binding refuses it, typed
    key = _key("ML-DSA-65")
    vp = VpJwtProofSuite(allow_pq=True).sign([], holder_key=key, audience=AUD, nonce=NONCE)
    ec_jwk = P256SigningKey.generate(kid="x").public_jwk()
    with pytest.raises(SignatureInvalid, match="kty 'AKP'"):
        VpJwtProofSuite(allow_pq=True).verify(
            vp, audience=AUD, nonce=NONCE, holder_key_jwk=ec_jwk)


# --------------------------------------------------------------------------- #
# SD-JWT VC Key Binding JWT with an AKP cnf.jwk
# --------------------------------------------------------------------------- #

def _sd_with_kb(holder_alg: str, *, issuer_alg: str = "ES256", holder_jwk=None):
    suite = SdJwtVcProofSuite(allow_pq=True)
    issuer = P256SigningKey.generate(kid="did:example:iss#k")
    holder = _key(holder_alg)
    sd = suite.issue({"iss": "did:example:iss", "given_name": "Ada"}, signing_key=issuer,
                     vct=VCT, disclosable=["given_name"],
                     holder_jwk=holder.public_jwk() if holder_jwk is None else holder_jwk)
    return issuer, suite.create_presentation(sd, holder_key=holder, audience=AUD, nonce=NONCE)


@pytest.mark.parametrize("alg", ALGS)
def test_kb_jwt_akp_holder_round_trip(alg):
    issuer, presentation = _sd_with_kb(alg)
    result = SdJwtVcProofSuite(allow_pq=True).verify(
        presentation, public_key_jwk=issuer.public_jwk(), audience=AUD, nonce=NONCE,
        require_key_binding=True)
    assert result.key_bound is True
    assert result.confirmation == {"jwk": _key(alg).public_jwk()}


def test_kb_jwt_mldsa_issuer_and_holder_round_trip():
    suite = SdJwtVcProofSuite(allow_pq=True)
    issuer = MLDSASigningKey.generate(kid="did:example:iss#pq", alg="ML-DSA-87")
    holder = _key("ML-DSA-44")
    sd = suite.issue({"iss": "did:example:iss"}, signing_key=issuer, vct=VCT,
                     holder_jwk=holder.public_jwk())
    presentation = suite.create_presentation(sd, holder_key=holder, audience=AUD, nonce=NONCE)
    assert suite.verify(presentation, public_key_jwk=issuer.public_jwk(), audience=AUD,
                        nonce=NONCE, require_key_binding=True).key_bound is True


def test_kb_jwt_default_refuses_mldsa_holder_key():
    sd = SdJwtVcProofSuite().issue(
        {"iss": "did:example:iss"}, signing_key=P256SigningKey.generate(kid="k"), vct=VCT,
        holder_jwk=_key("ML-DSA-65").public_jwk())
    with pytest.raises(UnsupportedAlgorithm):
        SdJwtVcProofSuite().create_presentation(
            sd, holder_key=_key("ML-DSA-65"), audience=AUD, nonce=NONCE)


def test_kb_jwt_default_rejects_mldsa_before_crypto(monkeypatch):
    issuer, presentation = _sd_with_kb("ML-DSA-65")
    # verify the (ES256) issuer JWT for real, then forbid crypto for the KB-JWT
    import openvc.proof.sd_jwt as sd_mod
    real = sd_mod.verify_signature
    calls = []

    def guarded(**kw):
        calls.append(kw["alg"])
        if kw["alg"] in ALLOWED_ALGS_PQ:
            raise AssertionError("KB-JWT crypto reached despite the allow-list")
        return real(**kw)

    monkeypatch.setattr(sd_mod, "verify_signature", guarded)
    with pytest.raises(UnsupportedAlgorithm, match="KB-JWT"):
        SdJwtVcProofSuite().verify(presentation, public_key_jwk=issuer.public_jwk(),
                                   audience=AUD, nonce=NONCE)
    assert calls == ["ES256"]


@pytest.mark.parametrize("alg", ALGS)
def test_kb_jwt_cnf_alg_must_match_header(alg, monkeypatch):
    # cnf.jwk holds a key of another parameter set than the KB-JWT signer: refused on the
    # alg binding, before crypto
    issuer, presentation = _sd_with_kb(alg, holder_jwk=_key(OTHER[alg]).public_jwk())
    _forbid_crypto_kb(monkeypatch)
    with pytest.raises(ClaimsInvalid, match="does not match the cnf.jwk"):
        SdJwtVcProofSuite(allow_pq=True).verify(
            presentation, public_key_jwk=issuer.public_jwk(), audience=AUD, nonce=NONCE)


def _forbid_crypto_kb(monkeypatch):
    import openvc.proof.sd_jwt as sd_mod
    real = sd_mod.verify_signature

    def guarded(**kw):
        if kw["alg"] in ALLOWED_ALGS_PQ:
            raise AssertionError("KB-JWT crypto reached")
        return real(**kw)
    monkeypatch.setattr(sd_mod, "verify_signature", guarded)


def test_kb_jwt_relabelled_cnf_key_rejected():
    # cnf.jwk relabelled to the header's alg: the binding passes, the pub length does not
    relabelled = dict(_key("ML-DSA-44").public_jwk(), alg="ML-DSA-65")
    issuer, presentation = _sd_with_kb("ML-DSA-65", holder_jwk=relabelled)
    with pytest.raises(ProofError, match="1952 bytes"):
        SdJwtVcProofSuite(allow_pq=True).verify(
            presentation, public_key_jwk=issuer.public_jwk(), audience=AUD, nonce=NONCE)


def test_kb_jwt_cnf_without_alg_rejected():
    jwk = _key("ML-DSA-65").public_jwk()
    del jwk["alg"]
    issuer, presentation = _sd_with_kb("ML-DSA-65", holder_jwk=jwk)
    with pytest.raises(ClaimsInvalid, match="does not match the cnf.jwk"):
        SdJwtVcProofSuite(allow_pq=True).verify(
            presentation, public_key_jwk=issuer.public_jwk(), audience=AUD, nonce=NONCE)


def test_kb_jwt_cnf_with_priv_rejected():
    issuer, presentation = _sd_with_kb("ML-DSA-65", holder_jwk=_key("ML-DSA-65").private_jwk())
    with pytest.raises(ProofError, match="priv"):
        SdJwtVcProofSuite(allow_pq=True).verify(
            presentation, public_key_jwk=issuer.public_jwk(), audience=AUD, nonce=NONCE)


def test_kb_jwt_akp_cnf_under_classical_header_rejected():
    # a classical holder signs the KB-JWT, but cnf.jwk names an AKP key
    suite = SdJwtVcProofSuite(allow_pq=True)
    issuer = P256SigningKey.generate(kid="did:example:iss#k")
    sd = suite.issue({"iss": "did:example:iss"}, signing_key=issuer, vct=VCT,
                     holder_jwk=_key("ML-DSA-65").public_jwk())
    holder = P256SigningKey.generate(kid="h")
    presentation = suite.create_presentation(sd, holder_key=holder, audience=AUD, nonce=NONCE)
    with pytest.raises(ClaimsInvalid, match="does not match the cnf.jwk"):
        suite.verify(presentation, public_key_jwk=issuer.public_jwk(), audience=AUD,
                     nonce=NONCE)


@pytest.mark.parametrize("flag", NOT_BOOL)
def test_sd_jwt_allow_pq_must_be_bool(flag):
    with pytest.raises(SdJwtError, match="allow_pq must be True or False"):
        SdJwtVcProofSuite(allow_pq=flag)


# --------------------------------------------------------------------------- #
# Token Status List — allow_pq on build and verify
# --------------------------------------------------------------------------- #

_LIST_URI = "https://issuer.example/status/1"


@pytest.mark.parametrize("alg", ALGS)
def test_status_list_token_round_trip(alg):
    key = _key(alg)
    token = build_status_list_token(signing_key=key, uri=_LIST_URI, status_list=b"\x01\x00",
                                    issuer="did:example:iss", allow_pq=True)
    header = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
    assert header["alg"] == alg and header["typ"] == "statuslist+jwt"
    claims = verify_status_list_token(token, public_key_jwk=key.public_jwk(),
                                      expected_uri=_LIST_URI, allow_pq=True)
    assert claims["sub"] == _LIST_URI and claims["status_list"]["bits"] == 1


def test_status_list_token_default_refuses_to_sign_mldsa():
    with pytest.raises(UnsupportedAlgorithm):
        build_status_list_token(signing_key=_key("ML-DSA-65"), uri=_LIST_URI,
                                status_list=b"\x00")


def test_status_list_token_default_rejects_before_crypto(monkeypatch):
    key = _key("ML-DSA-65")
    token = build_status_list_token(signing_key=key, uri=_LIST_URI, status_list=b"\x00",
                                    allow_pq=True)
    _forbid_crypto(monkeypatch)
    with pytest.raises(UnsupportedAlgorithm):
        verify_status_list_token(token, public_key_jwk=key.public_jwk())


def test_status_list_token_key_of_another_parameter_set_rejected():
    token = build_status_list_token(signing_key=_key("ML-DSA-44"), uri=_LIST_URI,
                                    status_list=b"\x00", allow_pq=True)
    with pytest.raises(SignatureInvalid, match="does not match"):
        verify_status_list_token(token, public_key_jwk=_key("ML-DSA-65").public_jwk(),
                                 allow_pq=True)


def test_status_list_token_key_with_priv_rejected():
    key = _key("ML-DSA-65")
    token = build_status_list_token(signing_key=key, uri=_LIST_URI, status_list=b"\x00",
                                    allow_pq=True)
    with pytest.raises(SignatureInvalid, match="priv"):
        verify_status_list_token(token, public_key_jwk=key.private_jwk(), allow_pq=True)


def test_status_list_token_classical_unchanged_with_and_without_flag():
    key = P256SigningKey.generate(kid="did:example:iss#k")
    for flag in (False, True):
        token = build_status_list_token(signing_key=key, uri=_LIST_URI, status_list=b"\x00",
                                        allow_pq=flag)
        assert verify_status_list_token(token, public_key_jwk=key.public_jwk(),
                                        allow_pq=flag)["sub"] == _LIST_URI


@pytest.mark.parametrize("flag", NOT_BOOL)
def test_status_list_token_allow_pq_must_be_bool(flag):
    key = _key("ML-DSA-65")
    with pytest.raises(StatusListError, match="allow_pq must be True or False"):
        build_status_list_token(signing_key=key, uri=_LIST_URI, status_list=b"\x00",
                                allow_pq=flag)
    token = build_status_list_token(signing_key=key, uri=_LIST_URI, status_list=b"\x00",
                                    allow_pq=True)
    with pytest.raises(StatusListError, match="allow_pq must be True or False"):
        verify_status_list_token(token, public_key_jwk=key.public_jwk(), allow_pq=flag)


# --------------------------------------------------------------------------- #
# OpenID4VCI key proofs with AKP keys (allowed_algs widened)
# --------------------------------------------------------------------------- #

_CI_ISSUER = "https://issuer.example"
_CI_NONCE = "c-nonce-pq"
_CI_NOW = dt.datetime(2026, 12, 5, 12, 0, tzinfo=dt.timezone.utc)
_CI_PQ_ALGS = ALLOWED_ALGS | ALLOWED_ALGS_PQ


def _ci_proof(key, *, jwk=None, alg=None, extra=None):
    from openvc.proof._jws import sign_compact
    header = {"typ": "openid4vci-proof+jwt", "alg": alg or key.alg,
              "jwk": key.public_jwk() if jwk is None else jwk}
    header.update(extra or {})
    claims = {"aud": _CI_ISSUER, "iat": int(_CI_NOW.timestamp()), "nonce": _CI_NONCE}
    return sign_compact(header, claims, signing_key=key, allowed_algs=_CI_PQ_ALGS)


def _ci_verify(*proofs, **kw):
    from openvc.openid4vci import verify_credential_request_proofs
    kw.setdefault("allowed_algs", _CI_PQ_ALGS)
    return verify_credential_request_proofs(
        {"credential_configuration_id": "X", "proofs": {"jwt": list(proofs)}},
        credential_issuer=_CI_ISSUER, check_nonce=lambda n: n == _CI_NONCE, now=_CI_NOW, **kw)


@pytest.mark.parametrize("alg", ALGS)
def test_openid4vci_akp_proof_and_thumbprint(alg):
    key = _key(alg)
    (proof,) = _ci_verify(_ci_proof(key, jwk=dict(key.public_jwk(), kid="w-1")))
    assert proof.alg == alg
    assert proof.public_jwk == {"alg": alg, "kty": "AKP", "pub": key.public_jwk()["pub"]}
    assert proof.thumbprint == jwk_thumbprint(key.public_jwk())


def test_openid4vci_akp_batch_of_distinct_keys():
    a, b = _key("ML-DSA-44"), MLDSASigningKey.generate(kid="b", alg="ML-DSA-44")
    proofs = _ci_verify(_ci_proof(a), _ci_proof(b), batch_size=2)
    assert len({p.thumbprint for p in proofs}) == 2


def test_openid4vci_akp_rejected_with_default_algs(monkeypatch):
    proof = _ci_proof(_key("ML-DSA-65"))
    _forbid_crypto(monkeypatch)
    with pytest.raises(UnsupportedAlgorithm):
        _ci_verify(proof, allowed_algs=ALLOWED_ALGS)


def test_openid4vci_akp_header_jwk_with_priv_rejected():
    key = _key("ML-DSA-65")
    with pytest.raises(ClaimsInvalid, match="private members"):
        _ci_verify(_ci_proof(key, jwk=key.private_jwk()))


def test_openid4vci_akp_key_of_another_parameter_set_rejected():
    key = _key("ML-DSA-44")
    with pytest.raises(ClaimsInvalid, match="matching AKP key"):
        _ci_verify(_ci_proof(key, jwk=_key("ML-DSA-65").public_jwk()))


def test_openid4vci_akp_wrong_pub_length_rejected():
    key = _key("ML-DSA-65")
    jwk = dict(key.public_jwk(), pub=_b64u(b"\x01" * 1312))
    with pytest.raises(ClaimsInvalid, match="1952 bytes"):
        _ci_verify(_ci_proof(key, jwk=jwk))


def test_openid4vci_akp_attested_key_matches_in_canonical_form():
    from openvc.proof._jws import sign_compact
    key = _key("ML-DSA-44")
    pub = key.public_jwk()
    spelled = dict(pub, pub=pub["pub"] + "=" * (-len(pub["pub"]) % 4), kid="attested-0")
    provider = P256SigningKey.generate(kid="wallet-provider")
    now = int(_CI_NOW.timestamp())
    attestation = sign_compact(
        {"typ": "key-attestation+jwt", "alg": provider.alg},
        {"iss": "https://wp.example", "iat": now, "exp": now + 3600,
         "attested_keys": [spelled]}, signing_key=provider)
    (proof,) = _ci_verify(_ci_proof(key, extra={"key_attestation": attestation}))
    assert proof.thumbprint == jwk_thumbprint(pub)


@pytest.mark.parametrize("alg", [[], {}, ["ML-DSA-65"]])
def test_attested_akp_key_with_unhashable_alg_is_typed_not_typeerror(alg):
    # Review finding: an unhashable `alg` on an attested AKP key reached a frozenset lookup
    # and raised a bare TypeError on the default allow-list. It must fail closed, typed.
    from openvc.openid4vci import _attested_thumbprint
    from openvc.proof.errors import ClaimsInvalid

    with pytest.raises(ClaimsInvalid):
        _attested_thumbprint({"kty": "AKP", "alg": alg, "pub": "AA"})


@pytest.mark.parametrize("mutate, match", [
    (lambda j: {**j, "kty": "OKP"}, "must have kty 'AKP'"),
    (lambda j: {**j, "kty": "EC"}, "must have kty 'AKP'"),
    (lambda j: {k: v for k, v in j.items() if k != "kty"}, "must have kty 'AKP'"),
    (lambda j: {k: v for k, v in j.items() if k != "alg"}, "must carry its 'alg'"),
    (lambda j: {**j, "alg": "ML-DSA-44"}, "does not match"),
    (lambda j: {**j, "alg": "ES256"}, "does not match"),
])
def test_verify_signature_binds_akp_kty_and_alg_to_the_token_alg(mutate, match):
    # Externally reported against 1.38.1: verify_signature accepted an ML-DSA signature over
    # a JWK whose kty was not "AKP" or whose alg differed from the token's. RFC 9964 makes
    # kty AKP + a REQUIRED alg the key's identity, so both must bind before any crypto.
    key = MLDSASigningKey.generate(kid="k", alg="ML-DSA-65")
    msg = b"header.payload"
    sig = key.sign(msg)
    with pytest.raises(InvalidKey, match=match):
        verify_signature(alg="ML-DSA-65", public_jwk=mutate(key.public_jwk()),
                         signing_input=msg, signature=sig)
