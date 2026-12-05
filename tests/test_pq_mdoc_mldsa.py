"""
tests/test_pq_mdoc_mldsa.py — EXPERIMENTAL ML-DSA mso_mdoc (ADR-0010 D4/D5).

A full online DeviceResponse with an ML-DSA IACA -> ML-DSA document signer (RFC 9881), an
ML-DSA ``IssuerAuth`` (COSE -48/-49/-50) and an ``AKP`` device key whose DeviceSignature is
ML-DSA. ``verify_device_response(..., allow_pq=True)`` accepts it; the default (ES256
profile) refuses every ML-DSA piece before any crypto.
"""
from __future__ import annotations

import datetime as dt
import hashlib
from unittest import mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from openvc import cbor, cose, mdoc
from openvc.keys import MLDSASigningKey, P256SigningKey, mldsa_available
from openvc.openid4vp import dcapi_session_transcript

pytestmark = pytest.mark.skipif(
    not mldsa_available(), reason="ML-DSA needs cryptography>=48 built against OpenSSL>=3.5")

DOCTYPE = "org.iso.18013.5.1.mDL"
NS = "org.iso.18013.5.1"
NOW = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
ST = dcapi_session_transcript("https://verifier.example", "pq-nonce-0123456789")
_COSE = {"ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50, "ES256": -7, "ES512": -36}
_CLS = {"ML-DSA-44": "MLDSA44PrivateKey", "ML-DSA-65": "MLDSA65PrivateKey",
        "ML-DSA-87": "MLDSA87PrivateKey"}
ALGS = list(_CLS)
_DS_EKU = x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.0.18013.5.1.2")])


def _crypto_key(alg):
    if alg == "ES256":
        return ec.generate_private_key(ec.SECP256R1())
    from cryptography.hazmat.primitives.asymmetric import mldsa
    return getattr(mldsa, _CLS[alg]).generate()


def _signer(alg, key):
    if alg == "ES256":
        return P256SigningKey(key, kid="k")
    return MLDSASigningKey.from_seed(key.private_bytes_raw(), kid="k", alg=alg)


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "UT"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, issuer, pub, signer_key, *, ca):
    b = (x509.CertificateBuilder().subject_name(_name(subject)).issuer_name(_name(issuer))
         .public_key(pub).serial_number(x509.random_serial_number())
         .not_valid_before(NOW - dt.timedelta(days=365))
         .not_valid_after(NOW + dt.timedelta(days=365))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        b = b.add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
    else:
        b = b.add_extension(_DS_EKU, critical=False)
    algo = hashes.SHA256() if isinstance(signer_key, ec.EllipticCurvePrivateKey) else None
    return b.sign(signer_key, algo)


def _sign1(payload, signer, cose_alg, *, x5chain=None, detached=False):
    protected = cbor.encode({1: cose_alg})
    tbs = cbor.encode(["Signature1", protected, b"", payload])
    return [protected, {} if x5chain is None else {33: x5chain},
            None if detached else payload, signer.sign(tbs)]


def _device_cose_key(alg, key, *, label_alg=None, add_priv=False):
    if alg == "ES256":
        n = key.public_key().public_numbers()
        return {1: 2, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")}
    ck = {1: 7, 3: _COSE[label_alg or alg], -1: key.public_key().public_bytes_raw()}
    if add_priv:
        ck[-2] = key.private_bytes_raw()
    return ck


def _tdate(when):
    return cbor.CborTag(0, when.replace(tzinfo=None).isoformat(timespec="seconds") + "Z")


def _build(*, iaca_alg="ML-DSA-65", ds_alg="ML-DSA-44", issuer_cose_alg=None,
           device_alg="ML-DSA-44", device_cose_alg=None, device_label_alg=None,
           device_priv=False, wrong_device_key=False):
    iaca_key = _crypto_key(iaca_alg)
    iaca = _cert("pq iaca", "pq iaca", iaca_key.public_key(), iaca_key, ca=True)
    ds_key = _crypto_key(ds_alg)
    ds_der = _cert("pq ds", "pq iaca", ds_key.public_key(), iaca_key, ca=False).public_bytes(
        serialization.Encoding.DER)
    device_key = _crypto_key(device_alg)

    raw = cbor.encode(cbor.CborTag(24, cbor.encode(
        {"digestID": 0, "random": b"\x07" * 16, "elementIdentifier": "family_name",
         "elementValue": "Doe"})))
    mso = {"version": "1.0", "digestAlgorithm": "SHA-256",
           "valueDigests": {NS: {0: hashlib.sha256(raw).digest()}},
           "deviceKeyInfo": {"deviceKey": _device_cose_key(
               device_alg, device_key, label_alg=device_label_alg, add_priv=device_priv)},
           "docType": DOCTYPE,
           "validityInfo": {"signed": _tdate(NOW), "validFrom": _tdate(NOW - dt.timedelta(1)),
                            "validUntil": _tdate(NOW + dt.timedelta(30))}}
    mso_tagged = cbor.encode(cbor.CborTag(24, cbor.encode(mso)))
    issuer_auth = _sign1(mso_tagged, _signer(ds_alg, ds_key),
                         _COSE[issuer_cose_alg or ds_alg], x5chain=ds_der)

    device_ns = cbor.encode(cbor.CborTag(24, cbor.encode({})))
    da = cbor.encode(cbor.CborTag(24, cbor.encode(
        ["DeviceAuthentication", cbor.CborRaw(ST), DOCTYPE, cbor.CborRaw(device_ns)])))
    dev_signing = _crypto_key(device_alg) if wrong_device_key else device_key
    device_sig = _sign1(da, _signer(device_alg, dev_signing),
                        _COSE[device_cose_alg or device_alg], detached=True)
    document = {"docType": DOCTYPE,
                "issuerSigned": {"nameSpaces": {NS: [cbor.decode(raw)]},
                                 "issuerAuth": issuer_auth},
                "deviceSigned": {"nameSpaces": cbor.decode(device_ns),
                                 "deviceAuth": {"deviceSignature": device_sig}}}
    return cbor.encode({"version": "1.0", "documents": [document], "status": 0}), iaca


def _verify(dr, iaca, **kw):
    return mdoc.verify_device_response(dr, trust_anchors=[iaca], session_transcript=ST,
                                       now=NOW, **kw)


@pytest.mark.parametrize("alg", ALGS)
def test_pq_mdoc_round_trip_per_parameter_set(alg):
    dr, iaca = _build(iaca_alg=alg, ds_alg=alg, device_alg=alg)
    [doc] = _verify(dr, iaca, allow_pq=True)
    assert doc.device_signed is True and doc.elements(NS) == {"family_name": "Doe"}
    assert doc.issuer_key["kty"] == "AKP" and doc.issuer_key["alg"] == alg
    assert doc.ds_subject["C"] == "UT"


def test_pq_issuer_signed_only_round_trip():
    dr, iaca = _build()
    document = cbor.decode(dr)["documents"][0]
    res = mdoc.verify_issuer_signed(document, trust_anchors=[iaca], now=NOW, allow_pq=True)
    assert res.issuer_key["alg"] == "ML-DSA-44" and res.device_signed is False
    with pytest.raises(mdoc.MdocUnsupportedAlgorithm, match="allow_pq"):
        mdoc.verify_issuer_signed(document, trust_anchors=[iaca], now=NOW)


def test_classical_issuer_with_pq_device_key():
    dr, iaca = _build(iaca_alg="ES256", ds_alg="ES256", device_alg="ML-DSA-65")
    [doc] = _verify(dr, iaca, allow_pq=True)
    assert doc.issuer_key["kty"] == "EC" and doc.device_signed
    with pytest.raises(mdoc.MdocMalformed, match="allow_pq"):
        _verify(dr, iaca)                         # AKP deviceKey needs the opt-in


def test_pq_issuer_with_classical_device_key():
    dr, iaca = _build(device_alg="ES256")
    [doc] = _verify(dr, iaca, allow_pq=True)
    assert doc.issuer_key["kty"] == "AKP"


def test_default_es256_profile_unchanged():
    dr, iaca = _build(iaca_alg="ES256", ds_alg="ES256", device_alg="ES256")
    assert _verify(dr, iaca) == _verify(dr, iaca, allow_pq=True)


def test_opt_out_rejects_mldsa_issuer_auth_before_any_crypto():
    dr, iaca = _build()
    with mock.patch.object(mdoc, "resolve_mdoc_signer") as chain_spy, \
            mock.patch.object(cose, "verify_signature") as sig_spy:
        with pytest.raises(mdoc.MdocUnsupportedAlgorithm, match="allow_pq"):
            _verify(dr, iaca)
    chain_spy.assert_not_called()
    sig_spy.assert_not_called()


def test_opt_out_rejects_mldsa_ds_cert_with_classical_cose_alg():
    # an ML-DSA DS cert behind an ES256 header: the DS key is refused without the opt-in
    dr, iaca = _build(issuer_cose_alg="ES256")
    with pytest.raises(mdoc.MdocTrustError):
        _verify(dr, iaca)


def test_issuer_header_alg_vs_ds_key_parameter_set_mismatch():
    # DS cert is ML-DSA-44, IssuerAuth header claims ML-DSA-65: refused (not just False)
    dr, iaca = _build(issuer_cose_alg="ML-DSA-65")
    with pytest.raises(mdoc.MdocSignatureInvalid, match="parameter-set mismatch"):
        _verify(dr, iaca, allow_pq=True)


def test_device_signature_alg_vs_device_key_mismatch():
    dr, iaca = _build(device_cose_alg="ML-DSA-87")
    with pytest.raises(mdoc.MdocDeviceAuthError, match="parameter-set mismatch"):
        _verify(dr, iaca, allow_pq=True)


def test_device_cose_key_alg_label_vs_pub_length_mismatch():
    dr, iaca = _build(device_label_alg="ML-DSA-65")       # label 3 says 65, pub is 44
    with pytest.raises(mdoc.MdocMalformed, match="bytes"):
        _verify(dr, iaca, allow_pq=True)


def test_device_cose_key_with_priv_refused():
    dr, iaca = _build(device_priv=True)
    with pytest.raises(mdoc.MdocMalformed, match="priv"):
        _verify(dr, iaca, allow_pq=True)


def test_wrong_device_key_fails_holder_binding():
    dr, iaca = _build(wrong_device_key=True)
    with pytest.raises(mdoc.MdocDeviceAuthError, match="does not verify"):
        _verify(dr, iaca, allow_pq=True)


def test_wrong_session_transcript_fails():
    dr, iaca = _build()
    other = dcapi_session_transcript("https://evil.example", "pq-nonce-0123456789")
    with pytest.raises(mdoc.MdocDeviceAuthError):
        mdoc.verify_device_response(dr, trust_anchors=[iaca], session_transcript=other,
                                    now=NOW, allow_pq=True)


def test_tampered_issuer_signature_fails():
    dr, iaca = _build()
    resp = cbor.decode(dr)
    ia = resp["documents"][0]["issuerSigned"]["issuerAuth"]
    sig = bytearray(ia[3])
    sig[0] ^= 1
    ia[3] = bytes(sig)
    with pytest.raises(mdoc.MdocSignatureInvalid, match="does not verify"):
        _verify(cbor.encode(resp), iaca, allow_pq=True)


def test_untrusted_iaca_rejected():
    dr, _ = _build()
    _, other = _build()
    with pytest.raises(mdoc.MdocTrustError):
        _verify(dr, other, allow_pq=True)


@pytest.mark.parametrize("flag", [1, 0, "true", "false", None])
def test_allow_pq_must_be_exactly_bool(flag):
    dr, iaca = _build(iaca_alg="ES256", ds_alg="ES256", device_alg="ES256")
    with pytest.raises(mdoc.MdocError, match="allow_pq"):
        _verify(dr, iaca, allow_pq=flag)
    document = cbor.decode(dr)["documents"][0]
    with pytest.raises(mdoc.MdocError, match="allow_pq"):
        mdoc.verify_issuer_signed(document, trust_anchors=[iaca], now=NOW, allow_pq=flag)


def test_ml_dsa_87_response_size_is_accepted():
    # no size cap in the mdoc / CBOR / COSE path rejects a legitimately large PQ response
    dr, iaca = _build(iaca_alg="ML-DSA-87", ds_alg="ML-DSA-87", device_alg="ML-DSA-87")
    assert len(dr) > 15000
    assert _verify(dr, iaca, allow_pq=True)[0].issuer_key["alg"] == "ML-DSA-87"


def test_opted_out_mldsa_issuer_auth_is_typed_unsupported_not_invalid():
    """No signature was checked, so the refusal is an *unsupported algorithm*; it stays a
    MdocSignatureInvalid / MdocError subclass so existing handlers still catch it."""
    dr, iaca = _build()
    with pytest.raises(mdoc.MdocUnsupportedAlgorithm) as info:
        _verify(dr, iaca)
    assert isinstance(info.value, mdoc.MdocSignatureInvalid)
    assert isinstance(info.value, mdoc.MdocError)


def test_classical_unknown_issuer_alg_is_typed_unsupported_too():
    # ES512 (-36) is outside the ES256/ES384/EdDSA allow-list: same type as the PQ refusal
    dr, iaca = _build(iaca_alg="ES256", ds_alg="ES256", issuer_cose_alg="ES512")
    with pytest.raises(mdoc.MdocUnsupportedAlgorithm, match="not allow-listed"):
        _verify(dr, iaca)
    with pytest.raises(mdoc.MdocUnsupportedAlgorithm, match="not allow-listed"):
        _verify(dr, iaca, allow_pq=True)


def test_mldsa_iaca_over_es256_ds_needs_opt_in(monkeypatch):
    # ES256 IssuerAuth and DS key, but the DS cert is signed by an ML-DSA IACA: the chain
    # is a PQ path, refused before path validation unless opted in (ADR-0010 D5)
    dr, iaca = _build(iaca_alg="ML-DSA-65", ds_alg="ES256", device_alg="ES256")
    [doc] = _verify(dr, iaca, allow_pq=True)
    assert doc.issuer_key["kty"] == "EC"
    from cryptography.x509 import verification

    class Boom:
        def __init__(self, *a, **k):
            raise AssertionError("path validation ran")
    monkeypatch.setattr(verification, "PolicyBuilder", Boom)
    with pytest.raises(mdoc.MdocTrustError, match="ML-DSA.*allow_pq"):
        _verify(dr, iaca)
