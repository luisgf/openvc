"""
tests/test_cose_alg_key_binding.py — COSE_Sign1 binds ``alg`` to the key's type and curve
before any crypto, and mdoc keeps key errors inside ``MdocError`` (#391).

The DeviceSignature protected header is chosen by the holder, so every mismatch must come
out as the typed refusal of the lane, never as a bare ``keys.InvalidKey``.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from openvc import cbor, cose, mdoc
from openvc.keys import (
    Ed25519SigningKey,
    KeyBackendError,
    P256SigningKey,
    P384SigningKey,
)
from openvc.openid4vp import dcapi_session_transcript, verify_vp_token

DOCTYPE = "org.iso.18013.5.1.mDL"
NS = "org.iso.18013.5.1"
ORIGIN = "https://verifier.example"
NONCE = "abcdefgh-nonce-0123456789"

_KEY_CLASSES = {-7: P256SigningKey, -35: P384SigningKey, -8: Ed25519SigningKey}
_ALG_NAMES = {-7: "ES256", -35: "ES384", -8: "EdDSA"}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _sign1(alg, signer, payload=b"payload", *, detached=False, unprotected=None,
           signature=None):
    """A COSE_Sign1 array whose header says *alg*, really signed by *signer*."""
    protected = cbor.encode({1: alg})
    tbs = cbor.encode(["Signature1", protected, b"", payload])
    signature = signer.sign(tbs) if signature is None else signature
    return [protected, unprotected or {}, None if detached else payload, signature]


def _parsed(alg, signer, **kwargs):
    return cose.parse_sign1(_sign1(alg, signer, **kwargs))


# --------------------------------------------------------------------------- #
# cose.verify_sign1
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("alg", sorted(_KEY_CLASSES))
def test_matching_alg_and_key_verify(alg):
    signer = _KEY_CLASSES[alg].generate("k")
    assert cose.verify_sign1(_parsed(alg, signer), public_jwk=signer.public_jwk()) is True


@pytest.mark.parametrize("alg, key_alg", [
    (alg, key) for alg in sorted(_KEY_CLASSES) for key in sorted(_KEY_CLASSES) if alg != key])
def test_mismatched_alg_and_key_are_malformed(alg, key_alg):
    signer = _KEY_CLASSES[key_alg].generate("k")
    jwk = signer.public_jwk()
    with pytest.raises(cose.CoseMalformed) as info:
        cose.verify_sign1(_parsed(alg, signer), public_jwk=jwk)
    assert type(info.value) is cose.CoseMalformed
    message = str(info.value)
    assert f"alg {_ALG_NAMES[alg]} needs" in message
    assert f"kty {jwk['kty']!r} crv {jwk['crv']!r}" in message


_ABSENT = object()


@pytest.mark.parametrize("member", ["kty", "crv"])
@pytest.mark.parametrize("value", [_ABSENT, None, 1, ["EC"], {"EC": 1}, "x" * 10_000],
                         ids=["absent", "none", "int", "list", "dict", "long"])
@pytest.mark.parametrize("alg", sorted(_KEY_CLASSES))
def test_hostile_kty_and_crv_are_malformed(alg, member, value):
    signer = _KEY_CLASSES[alg].generate("k")
    jwk = signer.public_jwk()
    if value is _ABSENT:
        del jwk[member]
    else:
        jwk[member] = value
    with pytest.raises(cose.CoseMalformed, match="needs a") as info:
        cose.verify_sign1(_parsed(alg, signer), public_jwk=jwk)
    assert len(str(info.value)) < 400


@pytest.mark.parametrize("jwk", [None, "jwk", b"jwk", 7, [("kty", "EC")]],
                         ids=["none", "str", "bytes", "int", "pairs"])
def test_a_key_that_is_not_a_dict_is_malformed(jwk):
    signer = P256SigningKey.generate("k")
    with pytest.raises(cose.CoseMalformed, match="must be a JWK object"):
        cose.verify_sign1(_parsed(-7, signer), public_jwk=jwk)


def test_the_binding_is_checked_before_any_crypto(monkeypatch):
    signer = P256SigningKey.generate("k")

    def unreachable(**_):
        raise AssertionError("verify_signature must not run")

    monkeypatch.setattr(cose, "verify_signature", unreachable)
    with pytest.raises(cose.CoseMalformed):
        cose.verify_sign1(_parsed(-35, signer), public_jwk=signer.public_jwk())


def _without(member):
    def mutate(jwk):
        del jwk[member]
    return mutate


def _off_curve(jwk):
    raw = bytearray(base64.urlsafe_b64decode(jwk["y"] + "=="))
    raw[-1] ^= 1
    jwk["y"] = _b64url(bytes(raw))


def _short_x(jwk):
    jwk["x"] = _b64url(bytes(31))


@pytest.mark.parametrize("alg, mutate", [
    (-7, _without("y")), (-7, _off_curve), (-35, _without("y")), (-35, _off_curve),
    (-8, _without("x")), (-8, _short_x),
], ids=["es256-no-y", "es256-off-curve", "es384-no-y", "es384-off-curve", "eddsa-no-x",
        "eddsa-short-x"])
def test_unusable_coordinates_are_a_cose_error(alg, mutate):
    signer = _KEY_CLASSES[alg].generate("k")
    jwk = signer.public_jwk()
    mutate(jwk)
    with pytest.raises(cose.CoseError, match="unusable") as info:
        cose.verify_sign1(_parsed(alg, signer), public_jwk=jwk)
    assert type(info.value) is cose.CoseError


@pytest.mark.parametrize("alg", [-7, -35])
def test_an_ecdsa_signature_of_the_wrong_length_is_a_cose_error(alg):
    signer = _KEY_CLASSES[alg].generate("k")
    with pytest.raises(cose.CoseError, match="signature must be") as info:
        cose.verify_sign1(_parsed(alg, signer, signature=b"\x01" * 10),
                          public_jwk=signer.public_jwk())
    assert type(info.value) is cose.CoseError


def test_an_akp_key_under_a_classical_alg_keeps_its_refusal():
    signer = P256SigningKey.generate("k")
    with pytest.raises(cose.CoseError, match="cannot be verified with an AKP key") as info:
        cose.verify_sign1(_parsed(-7, signer), public_jwk={"kty": "AKP"})
    assert type(info.value) is cose.CoseError


# --------------------------------------------------------------------------- #
# mdoc
# --------------------------------------------------------------------------- #

def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "UT"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _certificates():
    """(IACA certificate, DS certificate DER, DS private key), valid around the clock."""
    now = dt.datetime.now(dt.timezone.utc)
    past, future = now - dt.timedelta(days=30), now + dt.timedelta(days=30)
    iaca_key = ec.generate_private_key(ec.SECP256R1())
    ds_key = ec.generate_private_key(ec.SECP256R1())

    def builder(subject, key, ca):
        return (x509.CertificateBuilder()
                .subject_name(_name(subject)).issuer_name(_name("iaca"))
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(past).not_valid_after(future)
                .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))

    iaca = (builder("iaca", iaca_key, True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .sign(iaca_key, hashes.SHA256()))
    ds = (builder("ds", ds_key, False)
          .add_extension(x509.ExtendedKeyUsage(
              [x509.ObjectIdentifier("1.0.18013.5.1.2")]), critical=False)
          .sign(iaca_key, hashes.SHA256()))
    return iaca, ds.public_bytes(serialization.Encoding.DER), ds_key


def _cose_key(signer):
    jwk = signer.public_jwk()

    def raw(member):
        return base64.urlsafe_b64decode(jwk[member] + "=" * (-len(jwk[member]) % 4))

    if jwk["kty"] == "OKP":
        return {1: 1, -1: 6, -2: raw("x")}
    return {1: 2, -1: {"P-256": 1, "P-384": 2}[jwk["crv"]], -2: raw("x"), -3: raw("y")}


def _device_response(*, origin=ORIGIN, device_key=None, device_alg=-7, device_signer=None,
                     device_signature=None, device_cose_key=None, issuer_alg=-7,
                     issuer_signer=None):
    """A DeviceResponse with real crypto. The two ``alg`` headers and signers are free, so
    a header can disagree with the key it is checked against. Returns (bytes, IACA)."""
    iaca, ds_der, ds_key = _certificates()
    device_key = device_key or P256SigningKey.generate("device")
    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None, microsecond=0)

    def tdate(when):
        return cbor.CborTag(0, when.isoformat() + "Z")

    item = cbor.encode(cbor.CborTag(24, cbor.encode(
        {"digestID": 0, "random": b"\x01" * 16, "elementIdentifier": "family_name",
         "elementValue": "Doe"})))
    mso = {
        "version": "1.0", "digestAlgorithm": "SHA-256",
        "valueDigests": {NS: {0: hashlib.sha256(item).digest()}},
        "deviceKeyInfo": {"deviceKey": device_cose_key or _cose_key(device_key)},
        "docType": DOCTYPE,
        "validityInfo": {"signed": tdate(now), "validFrom": tdate(now),
                         "validUntil": tdate(now + dt.timedelta(days=1))},
    }
    issuer_auth = _sign1(
        issuer_alg, issuer_signer or P256SigningKey(ds_key, kid="ds"),
        cbor.encode(cbor.CborTag(24, cbor.encode(mso))), unprotected={33: ds_der})

    device_ns = cbor.encode(cbor.CborTag(24, cbor.encode({})))
    authentication = cbor.encode([
        "DeviceAuthentication", cbor.CborRaw(dcapi_session_transcript(origin, NONCE)),
        DOCTYPE, cbor.CborRaw(device_ns)])
    signature = _sign1(
        device_alg, device_signer or device_key,
        cbor.encode(cbor.CborTag(24, authentication)), detached=True,
        signature=device_signature)
    document = {
        "docType": DOCTYPE,
        "issuerSigned": {"nameSpaces": {NS: [cbor.decode(item)]}, "issuerAuth": issuer_auth},
        "deviceSigned": {"nameSpaces": cbor.decode(device_ns),
                         "deviceAuth": {"deviceSignature": signature}},
    }
    return cbor.encode({"version": "1.0", "documents": [document], "status": 0}), iaca


def _verify(response, iaca):
    return mdoc.verify_device_response(
        response, trust_anchors=[iaca],
        session_transcript=dcapi_session_transcript(ORIGIN, NONCE))


@pytest.mark.parametrize("alg", sorted(_KEY_CLASSES))
def test_mdoc_device_key_of_each_type_verifies(alg):
    device = _KEY_CLASSES[alg].generate("device")
    [document] = _verify(*_device_response(device_key=device, device_alg=alg))
    assert document.device_signed is True


@pytest.mark.parametrize("key_alg, alg", [(-7, -35), (-8, -7), (-7, -8)],
                         ids=["p256-as-es384", "ed25519-as-es256", "p256-as-eddsa"])
def test_mdoc_device_alg_mismatch_is_a_device_auth_error(key_alg, alg):
    response, iaca = _device_response(
        device_key=_KEY_CLASSES[key_alg].generate("device"), device_alg=alg,
        device_signer=_KEY_CLASSES[alg].generate("other"))
    with pytest.raises(mdoc.MdocDeviceAuthError, match=f"alg {_ALG_NAMES[alg]} needs") as info:
        _verify(response, iaca)
    assert type(info.value) is mdoc.MdocDeviceAuthError


def test_mdoc_device_key_off_the_curve_is_a_device_auth_error():
    cose_key = _cose_key(P256SigningKey.generate("device"))
    cose_key[-3] = cose_key[-3][:-1] + bytes([cose_key[-3][-1] ^ 1])
    response, iaca = _device_response(device_cose_key=cose_key)
    with pytest.raises(mdoc.MdocDeviceAuthError, match="unusable"):
        _verify(response, iaca)


def test_mdoc_device_signature_of_the_wrong_length_is_a_device_auth_error():
    response, iaca = _device_response(device_signature=b"\x01" * 10)
    with pytest.raises(mdoc.MdocDeviceAuthError, match="signature must be"):
        _verify(response, iaca)


def test_mdoc_issuer_alg_mismatch_is_a_signature_error():
    response, iaca = _device_response(
        issuer_alg=-35, issuer_signer=P384SigningKey.generate("other"))
    with pytest.raises(mdoc.MdocSignatureInvalid, match="alg ES384 needs") as info:
        _verify(response, iaca)
    assert type(info.value) is mdoc.MdocSignatureInvalid


@pytest.mark.parametrize("lane, expected", [
    ("issuer", mdoc.MdocSignatureInvalid), ("device", mdoc.MdocDeviceAuthError)])
def test_mdoc_keeps_a_key_backend_error_in_its_own_family(monkeypatch, lane, expected):
    # no KeyBackendError reaches mdoc from verify_sign1 today, so one is injected
    real = cose.verify_sign1

    def failing(sign1, **kwargs):
        # only the DeviceSignature has a detached payload
        if (kwargs.get("detached_payload") is None) == (lane == "issuer"):
            raise KeyBackendError("backend unavailable")
        return real(sign1, **kwargs)

    response, iaca = _device_response()
    monkeypatch.setattr(cose, "verify_sign1", failing)
    with pytest.raises(expected, match="backend unavailable") as info:
        _verify(response, iaca)
    assert type(info.value) is expected


def test_vp_token_tries_every_origin_after_an_alg_mismatch(monkeypatch):
    response, iaca = _device_response(
        device_alg=-35, device_signer=P384SigningKey.generate("other"))
    real, calls = mdoc.verify_device_response, []

    def counting(*args, **kwargs):
        calls.append(kwargs["session_transcript"])
        return real(*args, **kwargs)

    monkeypatch.setattr(mdoc, "verify_device_response", counting)
    with pytest.raises(mdoc.MdocDeviceAuthError, match="alg ES384 needs"):
        verify_vp_token(
            {"mdl": [_b64url(response)]},
            dcql_query={"credentials": [{"id": "mdl", "format": "mso_mdoc"}]},
            nonce=NONCE, expected_origins=["https://other.example", ORIGIN],
            trust_anchors=[iaca])
    assert len(calls) == 2
