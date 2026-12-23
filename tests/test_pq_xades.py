"""
tests/test_pq_xades.py — EXPERIMENTAL ML-DSA opt-in of the reference XAdES verifier
(ADR-0010 D8): ``verify_xades_enveloped(..., allow_pq=True)``.

Round-trips sign an ETSI-shaped TL with ``signxml`` >= 5.4 (pure ML-DSA under the draft
``http://www.w3.org/2026/08/xmldsig-more#ml-dsa-*`` URIs) under a self-signed ML-DSA cert
and verify it back; negatives prove the default profile still rejects ML-DSA, the flag is
a strict ``bool``, tampering / wrong signer / a non-empty context fail, and the
anti-wrapping reference check is unchanged. Skipped when ML-DSA is unavailable.
Self-contained (tests/ is not a package — the TL builders mirror test_trustlist_xades.py).
"""
from __future__ import annotations

import base64
import datetime
import functools

import pytest

pytest.importorskip("signxml")

from openvc.keys import mldsa_available                       # noqa: E402

if not mldsa_available():                                      # pragma: no cover
    pytest.skip("ML-DSA unavailable (cryptography/OpenSSL)", allow_module_level=True)

from lxml import etree                                         # noqa: E402
from cryptography import x509                                  # noqa: E402
from cryptography.hazmat.primitives import hashes              # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, mldsa  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding  # noqa: E402
from cryptography.x509.oid import NameOID                      # noqa: E402
from signxml import SignatureMethod, XMLSigner                 # noqa: E402
from signxml.xades import XAdESSigner                          # noqa: E402

from openvc.trustlist import (                                 # noqa: E402
    TrustListSignatureError,
    consume_trust_list,
    verify_xades_enveloped,
)

pytestmark = pytest.mark.skipif(
    not hasattr(SignatureMethod, "ML_DSA_65"), reason="signxml < 5.4 (no ML-DSA)")

TSL = "http://uri.etsi.org/02231/v2#"
XML_LANG = "{http://www.w3.org/XML/1998/namespace}lang"

_PARAMS = {
    "44": (mldsa.MLDSA44PrivateKey, SignatureMethod.ML_DSA_44),
    "65": (mldsa.MLDSA65PrivateKey, SignatureMethod.ML_DSA_65),
    "87": (mldsa.MLDSA87PrivateKey, SignatureMethod.ML_DSA_87),
}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def _self_signed(key, cn, hash_alg):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    return (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
        .not_valid_after(datetime.datetime(2099, 1, 1, tzinfo=datetime.timezone.utc))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hash_alg))


def _mldsa_cert(level, cn="PQ TL Signer"):
    key = _PARAMS[level][0].generate()
    return key, _self_signed(key, cn, None)      # ML-DSA certs are signed with algorithm=None


def _ec_cert(cn):
    key = ec.generate_private_key(ec.SECP256R1())
    return key, _self_signed(key, cn, hashes.SHA256())


def _el(parent, tag, text=None):
    e = etree.SubElement(parent, f"{{{TSL}}}{tag}")
    if text is not None:
        e.text = text
    return e


def _national_tl():
    _, ca = _ec_cert("CA QC")
    root = etree.Element(f"{{{TSL}}}TrustServiceStatusList")
    si = _el(root, "SchemeInformation")
    _el(si, "TSLType", "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric")
    _el(si, "SchemeTerritory", "DE")
    _el(si, "ListIssueDateTime", "2098-10-01T00:00:00Z")
    _el(_el(si, "NextUpdate"), "dateTime", "2099-01-01T00:00:00Z")
    tsp = _el(_el(root, "TrustServiceProviderList"), "TrustServiceProvider")
    name = _el(_el(_el(tsp, "TSPInformation"), "TSPName"), "Name", "Example TSP DE")
    name.set(XML_LANG, "en")
    info = _el(_el(_el(tsp, "TSPServices"), "TSPService"), "ServiceInformation")
    _el(info, "ServiceTypeIdentifier", "http://uri.etsi.org/TrstSvc/Svctype/CA/QC")
    _el(_el(_el(info, "ServiceDigitalIdentity"), "DigitalId"), "X509Certificate",
        base64.b64encode(ca.public_bytes(Encoding.DER)).decode())
    _el(info, "ServiceStatus", "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted")
    return root


def _sign(level, key, cert, *, xades=False, **kw):
    signer_cls = XAdESSigner if xades else XMLSigner
    pem = cert.public_bytes(Encoding.PEM).decode()
    signer = signer_cls(signature_algorithm=_PARAMS[level][1], digest_algorithm="sha256", **kw)
    return etree.tostring(signer.sign(_national_tl(), key=key, cert=[pem]))


# --------------------------------------------------------------------------- #
# Round-trips (opt-in) and the default-off profile
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("level", ["44", "65", "87"])
def test_mldsa_enveloped_roundtrip_with_opt_in(level):
    key, cert = _mldsa_cert(level)
    signed = _sign(level, key, cert)
    assert f"xmldsig-more#ml-dsa-{level}".encode() in signed
    assert verify_xades_enveloped(signed, [cert], allow_pq=True) is None


@pytest.mark.parametrize("level", ["44", "65", "87"])
def test_mldsa_xades_signed_properties_roundtrip_with_opt_in(level):
    key, cert = _mldsa_cert(level)
    signed = _sign(level, key, cert, xades=True)
    assert b"SignedProperties>" in signed
    assert verify_xades_enveloped(signed, [cert], allow_pq=True) is None


@pytest.mark.parametrize("level", ["44", "65", "87"])
def test_mldsa_rejected_by_default_profile(level):
    key, cert = _mldsa_cert(level)
    signed = _sign(level, key, cert)
    with pytest.raises(TrustListSignatureError, match="forbidden by configuration"):
        verify_xades_enveloped(signed, [cert])
    with pytest.raises(TrustListSignatureError, match="forbidden by configuration"):
        verify_xades_enveloped(signed, [cert], allow_pq=False)


def test_default_profile_rejects_mldsa_before_crypto(monkeypatch):
    # The algorithm allow-list is checked before any signature math: with the opt-out the
    # ML-DSA public key's verify() must never be reached.
    key, cert = _mldsa_cert("65")
    signed = _sign("65", key, cert)
    called = []
    import signxml.verifier as sv
    orig = sv.XMLVerifier._verify_signature_with_pubkey

    def spy(self, *a, **k):
        called.append(1)
        return orig(self, *a, **k)
    monkeypatch.setattr(sv.XMLVerifier, "_verify_signature_with_pubkey", spy)
    with pytest.raises(TrustListSignatureError, match="forbidden by configuration"):
        verify_xades_enveloped(signed, [cert])
    assert called == []


@pytest.mark.parametrize("bad", [1, 0, "true", None, 1.0, [True]])
def test_allow_pq_must_be_a_real_bool(bad):
    key, cert = _mldsa_cert("65")
    signed = _sign("65", key, cert)
    with pytest.raises(TrustListSignatureError, match="allow_pq must be a bool"):
        verify_xades_enveloped(signed, [cert], allow_pq=bad)


def test_classical_signature_still_verifies_with_opt_in():
    key, cert = _ec_cert("EC TL Signer")
    pem = cert.public_bytes(Encoding.PEM).decode()
    signed = etree.tostring(
        XMLSigner(signature_algorithm="ecdsa-sha256", digest_algorithm="sha256").sign(
            _national_tl(), key=key, cert=[pem]))
    assert verify_xades_enveloped(signed, [cert], allow_pq=True) is None
    assert verify_xades_enveloped(signed, [cert], allow_pq=False) is None


# --------------------------------------------------------------------------- #
# Fail-closed negatives with the opt-in
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("level", ["44", "65", "87"])
def test_mldsa_tampered_body_rejected(level):
    key, cert = _mldsa_cert(level)
    signed = _sign(level, key, cert, xades=True)
    tampered = signed.replace(b"Example TSP DE", b"Evil TSP DE")
    assert tampered != signed
    with pytest.raises(TrustListSignatureError):
        verify_xades_enveloped(tampered, [cert], allow_pq=True)


def test_mldsa_tampered_signature_value_rejected():
    key, cert = _mldsa_cert("65")
    signed = _sign("65", key, cert)
    root = etree.fromstring(signed)
    sv = root.find(".//{http://www.w3.org/2000/09/xmldsig#}SignatureValue")
    raw = bytearray(base64.b64decode(sv.text))
    raw[10] ^= 0x01
    sv.text = base64.b64encode(bytes(raw)).decode()
    with pytest.raises(TrustListSignatureError):
        verify_xades_enveloped(etree.tostring(root), [cert], allow_pq=True)


def test_mldsa_wrong_signer_cert_rejected():
    key, cert = _mldsa_cert("65")
    _, other = _mldsa_cert("65", cn="Someone Else")
    signed = _sign("65", key, cert)
    with pytest.raises(TrustListSignatureError):
        verify_xades_enveloped(signed, [other], allow_pq=True)


def test_mldsa_parameter_set_mismatch_rejected():
    # Cert holds an ML-DSA-44 key but the SignatureMethod claims ML-DSA-65.
    _, cert44 = _mldsa_cert("44")
    key65, cert65 = _mldsa_cert("65")
    signed = _sign("65", key65, cert44)                 # signed with a 65 key, cert is 44
    # openvc's own wording: signxml's text for this case changed between 5.4 and 5.6
    with pytest.raises(TrustListSignatureError, match="did not verify against any of the 1 "):
        verify_xades_enveloped(signed, [cert44], allow_pq=True)
    # the certificate is the only thing wrong: the same key with its own one verifies
    verify_xades_enveloped(_sign("65", key65, cert65), [cert65], allow_pq=True)


def test_mldsa_finds_signer_among_several_certs():
    key, cert = _mldsa_cert("87")
    _, other = _mldsa_cert("87", cn="Other")
    _, ec_other = _ec_cert("EC Other")
    signed = _sign("87", key, cert)
    assert verify_xades_enveloped(signed, [ec_other, other, cert], allow_pq=True) is None


def test_mldsa_non_empty_context_rejected():
    # Pure ML-DSA with an EMPTY context is the pinned profile; a signed non-empty
    # SignatureContext (a valid signxml 5.4 shape) is refused.
    key, cert = _mldsa_cert("65")
    signed = _sign("65", key, cert, signature_context=b"openvc-test")
    assert b"SignatureContext" in signed
    with pytest.raises(TrustListSignatureError, match="SignatureContext"):
        verify_xades_enveloped(signed, [cert], allow_pq=True)


def test_mldsa_oversize_rejected():
    key, cert = _mldsa_cert("44")
    signed = _sign("44", key, cert)
    with pytest.raises(TrustListSignatureError, match="cap"):
        verify_xades_enveloped(signed, [cert], max_bytes=len(signed) - 1, allow_pq=True)


def test_mldsa_by_id_signature_wrapping_rejected():
    # The XSW guard is unchanged with the opt-in: a by-Id signed root relocated under an
    # attacker root of the same tag verifies cryptographically but fails coverage.
    from signxml import methods
    key, cert = _mldsa_cert("65")
    root = _national_tl()
    root.set("Id", "tl")
    pem = cert.public_bytes(Encoding.PEM).decode()
    signed_root = XMLSigner(method=methods.enveloped, signature_algorithm=SignatureMethod.ML_DSA_65,
                            digest_algorithm="sha256").sign(
        root, key=key, cert=[pem], reference_uri="#tl")
    legit = etree.tostring(signed_root)
    # Not wrapped: a pure by-Id signature lacks the URI="" anchor -> rejected, as classically.
    with pytest.raises(TrustListSignatureError, match="(?i)wrapping|enveloped"):
        verify_xades_enveloped(legit, [cert], allow_pq=True)
    # Wrapped: the signed root moved under an attacker root of the same tag.
    outer = _national_tl()
    outer.find(f"{{{TSL}}}TrustServiceProviderList/{{{TSL}}}TrustServiceProvider"
               f"/{{{TSL}}}TSPInformation/{{{TSL}}}TSPName/{{{TSL}}}Name").text = "ROGUE TSP"
    _el(outer, "DistributionPoints").append(etree.fromstring(legit))
    with pytest.raises(TrustListSignatureError):
        verify_xades_enveloped(etree.tostring(outer), [cert], allow_pq=True)


# --------------------------------------------------------------------------- #
# Opting in through the injected-callback entry points
# --------------------------------------------------------------------------- #

def test_consume_trust_list_with_partial_opt_in():
    key, cert = _mldsa_cert("65")
    signed = _sign("65", key, cert, xades=True)
    tl = consume_trust_list(
        signed, verify_signature=functools.partial(verify_xades_enveloped, allow_pq=True),
        expected_signer_certs=[cert])
    assert tl.territory == "DE" and len(tl.providers) == 1
    with pytest.raises(TrustListSignatureError):
        consume_trust_list(signed, verify_signature=verify_xades_enveloped,
                           expected_signer_certs=[cert])
