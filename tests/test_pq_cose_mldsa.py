"""
tests/test_pq_cose_mldsa.py — EXPERIMENTAL ML-DSA in COSE (RFC 9964, ADR-0010 D4).

``verify_sign1(..., allow_pq=True)`` merges ``COSE_ALG_TO_JOSE_PQ`` (-48/-49/-50) into the
allow-list; ``cose_key_to_jwk(..., allow_pq=True)`` reads an ``AKP`` COSE_Key (kty 7).
Without the opt-in both refuse before any crypto. Round-trip + negative paths here; the
RFC 9964 Appendix A.2 COSE examples are pinned in ``tests/test_pq_rfc9964_vectors.py``.
"""
from __future__ import annotations

import base64
from unittest import mock

import pytest

from openvc import cbor, cose
from openvc.keys import MLDSASigningKey, mldsa_available

pytestmark = pytest.mark.skipif(
    not mldsa_available(), reason="ML-DSA needs cryptography>=48 built against OpenSSL>=3.5")

PARAMS = [("ML-DSA-44", -48, 1312, 2420), ("ML-DSA-65", -49, 1952, 3309),
          ("ML-DSA-87", -50, 2592, 4627)]
PAYLOAD = b"mso bytes"


def _b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _sign1(key, cose_alg, payload=PAYLOAD, *, detached=False, aad=b""):
    protected = cbor.encode({1: cose_alg})
    tbs = cbor.encode(["Signature1", protected, aad, payload])
    return cose.parse_sign1(
        [protected, {}, None if detached else payload, key.sign(tbs)])


def _akp_cose_key(key, cose_alg):
    return {1: 7, 3: cose_alg, -1: _b64d(key.public_jwk()["pub"])}


@pytest.fixture(scope="module")
def keys():
    return {alg: MLDSASigningKey.generate(kid=alg, alg=alg) for alg, *_ in PARAMS}


def test_pq_map_is_public_and_default_map_unchanged():
    assert cose.COSE_ALG_TO_JOSE_PQ == {-48: "ML-DSA-44", -49: "ML-DSA-65", -50: "ML-DSA-87"}
    assert cose.COSE_ALG_TO_JOSE == {-7: "ES256", -35: "ES384", -8: "EdDSA"}
    assert "COSE_ALG_TO_JOSE_PQ" in cose.__all__


@pytest.mark.parametrize("alg,cose_alg,pub_len,sig_len", PARAMS)
def test_sign1_roundtrip_per_parameter_set(keys, alg, cose_alg, pub_len, sig_len):
    key = keys[alg]
    sign1 = _sign1(key, cose_alg)
    assert len(sign1.signature) == sig_len                 # raw ML-DSA, no R||S transform
    jwk = cose.cose_key_to_jwk(_akp_cose_key(key, cose_alg), allow_pq=True)
    assert jwk == key.public_jwk() and len(_b64d(jwk["pub"])) == pub_len
    assert cose.verify_sign1(sign1, public_jwk=jwk, allow_pq=True) is True


@pytest.mark.parametrize("alg,cose_alg,_p,_s", PARAMS)
def test_sign1_detached_and_aad_roundtrip(keys, alg, cose_alg, _p, _s):
    key = keys[alg]
    sign1 = _sign1(key, cose_alg, detached=True, aad=b"aad")
    assert cose.verify_sign1(sign1, public_jwk=key.public_jwk(), detached_payload=PAYLOAD,
                             external_aad=b"aad", allow_pq=True) is True
    assert cose.verify_sign1(sign1, public_jwk=key.public_jwk(), detached_payload=b"other",
                             external_aad=b"aad", allow_pq=True) is False


def test_tampered_signature_is_false(keys):
    key = keys["ML-DSA-44"]
    sign1 = _sign1(key, -48)
    bad = bytearray(sign1.signature)
    bad[10] ^= 1
    tampered = cose.parse_sign1([sign1.protected, {}, sign1.payload, bytes(bad)])
    assert cose.verify_sign1(tampered, public_jwk=key.public_jwk(), allow_pq=True) is False


@pytest.mark.parametrize("cose_alg", [-48, -49, -50])
def test_opt_out_rejects_mldsa_before_crypto(keys, cose_alg):
    key = keys[cose.COSE_ALG_TO_JOSE_PQ[cose_alg]]
    sign1 = _sign1(key, cose_alg)
    with mock.patch.object(cose, "verify_signature") as spy:
        with pytest.raises(cose.CoseUnsupportedAlgorithm):
            cose.verify_sign1(sign1, public_jwk=key.public_jwk())
        with pytest.raises(cose.CoseUnsupportedAlgorithm):
            cose.verify_sign1(sign1, public_jwk=key.public_jwk(), allow_pq=False)
    spy.assert_not_called()


@pytest.mark.parametrize("flag", [1, 0, "true", "false", None, 1.0])
def test_allow_pq_must_be_exactly_bool(keys, flag):
    key = keys["ML-DSA-44"]
    sign1 = _sign1(key, -48)
    with pytest.raises(cose.CoseError, match="allow_pq"):
        cose.verify_sign1(sign1, public_jwk=key.public_jwk(), allow_pq=flag)
    with pytest.raises(cose.CoseError, match="allow_pq"):
        cose.cose_key_to_jwk(_akp_cose_key(key, -48), allow_pq=flag)


def test_header_alg_vs_key_parameter_set_mismatch_refused_before_crypto(keys):
    k44, k65 = keys["ML-DSA-44"], keys["ML-DSA-65"]
    sign1 = _sign1(k44, -49)                     # header says ML-DSA-65, key is ML-DSA-44
    with mock.patch.object(cose, "verify_signature") as spy:
        with pytest.raises(cose.CoseError, match="parameter-set mismatch"):
            cose.verify_sign1(sign1, public_jwk=k44.public_jwk(), allow_pq=True)
    spy.assert_not_called()
    # a key whose alg is relabelled to match the header still has the wrong-length pub
    forged = dict(k44.public_jwk(), alg="ML-DSA-65")
    with pytest.raises(cose.CoseError):
        cose.verify_sign1(sign1, public_jwk=forged, allow_pq=True)
    assert cose.verify_sign1(_sign1(k65, -49), public_jwk=k65.public_jwk(), allow_pq=True)


def test_mldsa_alg_with_classical_key_and_akp_with_classical_alg_refused(keys):
    key = keys["ML-DSA-44"]
    ec_jwk = {"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}
    with pytest.raises(cose.CoseError, match="needs an AKP key"):
        cose.verify_sign1(_sign1(key, -48), public_jwk=ec_jwk, allow_pq=True)
    es256 = cose.parse_sign1([cbor.encode({1: -7}), {}, PAYLOAD, b"\0" * 64])
    with pytest.raises(cose.CoseError, match="AKP"):
        cose.verify_sign1(es256, public_jwk=key.public_jwk(), allow_pq=True)
    with pytest.raises(cose.CoseError):
        cose.verify_sign1(_sign1(key, -48), public_jwk="not a jwk", allow_pq=True)


def test_public_jwk_with_priv_refused(keys):
    key = keys["ML-DSA-44"]
    with pytest.raises(cose.CoseError, match="priv"):
        cose.verify_sign1(_sign1(key, -48), public_jwk=key.private_jwk(), allow_pq=True)


def test_wrong_pub_length_in_jwk_is_typed(keys):
    key = keys["ML-DSA-44"]
    short = dict(key.public_jwk(), pub=key.public_jwk()["pub"][:-8])
    with pytest.raises(cose.CoseError):
        cose.verify_sign1(_sign1(key, -48), public_jwk=short, allow_pq=True)


# --------------------------------------------------------------------------- #
# COSE_Key kty 7 (AKP)
# --------------------------------------------------------------------------- #

def test_akp_cose_key_refused_without_opt_in(keys):
    ck = _akp_cose_key(keys["ML-DSA-44"], -48)
    with pytest.raises(cose.CoseUnsupportedAlgorithm):
        cose.cose_key_to_jwk(ck)


def test_akp_cose_key_requires_alg(keys):
    ck = _akp_cose_key(keys["ML-DSA-44"], -48)
    del ck[3]
    with pytest.raises(cose.CoseMalformed, match="alg"):
        cose.cose_key_to_jwk(ck, allow_pq=True)


@pytest.mark.parametrize("alg_label", [-7, -8, "ML-DSA-44", True, -51, None])
def test_akp_cose_key_non_mldsa_alg_refused(keys, alg_label):
    ck = _akp_cose_key(keys["ML-DSA-44"], -48)
    ck[3] = alg_label
    with pytest.raises(cose.CoseMalformed):
        cose.cose_key_to_jwk(ck, allow_pq=True)


def test_akp_cose_key_with_priv_refused(keys):
    ck = _akp_cose_key(keys["ML-DSA-44"], -48)
    ck[-2] = b"\x00" * 32
    with pytest.raises(cose.CoseMalformed, match="priv"):
        cose.cose_key_to_jwk(ck, allow_pq=True)


@pytest.mark.parametrize("cose_alg,other", [(-48, -49), (-49, -50), (-50, -48)])
def test_akp_cose_key_pub_length_must_match_alg(keys, cose_alg, other):
    # a pub of another parameter set's length (alg/key mismatch) is refused
    ck = _akp_cose_key(keys[cose.COSE_ALG_TO_JOSE_PQ[other]], other)
    ck[3] = cose_alg
    with pytest.raises(cose.CoseMalformed, match="bytes"):
        cose.cose_key_to_jwk(ck, allow_pq=True)


@pytest.mark.parametrize("pub", [None, "text", b"", b"\x00" * 1311])
def test_akp_cose_key_bad_pub_refused(pub):
    ck = {1: 7, 3: -48}
    if pub is not None:
        ck[-1] = pub
    with pytest.raises(cose.CoseMalformed):
        cose.cose_key_to_jwk(ck, allow_pq=True)


def test_classical_cose_keys_unchanged_with_opt_in():
    ok = {1: 1, -1: 6, -2: b"\x01" * 32}
    assert cose.cose_key_to_jwk(ok, allow_pq=True) == cose.cose_key_to_jwk(ok)
    with pytest.raises(cose.CoseMalformed):
        cose.cose_key_to_jwk({1: 3}, allow_pq=True)          # RSA still refused
