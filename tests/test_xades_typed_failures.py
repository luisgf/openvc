"""
tests/test_xades_typed_failures.py — ``verify_xades_enveloped`` reports every failure of
the XML-DSig backend as :class:`TrustListSignatureError` (#410).

Each negative is a really signed list, then broken. Self-contained (tests/ is not a
package — no cross-import).
"""
from __future__ import annotations

import datetime

import pytest

pytest.importorskip("signxml")

from lxml import etree                                         # noqa: E402  (after importorskip)
from cryptography import x509                                  # noqa: E402
from cryptography.hazmat.primitives import hashes              # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec       # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding  # noqa: E402
from cryptography.x509.oid import NameOID                      # noqa: E402
from signxml import XMLSigner, XMLVerifier                     # noqa: E402

from openvc.trustlist import TrustListSignatureError, verify_xades_enveloped  # noqa: E402

TSL = "http://uri.etsi.org/02231/v2#"
DS = "http://www.w3.org/2000/09/xmldsig#"


def _cert(cn):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256()))
    return key, cert


def _signed():
    key, cert = _cert("TL Signer")
    root = etree.Element(f"{{{TSL}}}TrustServiceStatusList")
    etree.SubElement(root, f"{{{TSL}}}SchemeInformation").text = "DE"
    signed = XMLSigner(signature_algorithm="ecdsa-sha256", digest_algorithm="sha256").sign(
        root, key=key, cert=[cert.public_bytes(Encoding.PEM).decode()])
    return etree.tostring(signed), cert


def _broken(signed, name, op, value=None):
    root = etree.fromstring(signed)
    (el,) = root.iter(f"{{{DS}}}{name}")
    if op == "text":
        el.text = value
    elif op == "algorithm":
        el.set("Algorithm", value)
    elif op == "clear":
        el.text = None
        for child in list(el):
            el.remove(child)
    else:
        el.getparent().remove(el)
    out = etree.tostring(root)
    assert out != signed
    return out


# Each of these left signxml's verify() as a TypeError, ValueError or lxml DocumentInvalid.
LEAKED = [
    pytest.param("SignatureValue", "text", None, id="empty-signature-value"),
    pytest.param("SignatureValue", "text", "é", id="non-ascii-signature-value"),
    pytest.param("SignatureValue", "text", "abc", id="bad-padding-signature-value"),
    pytest.param("SignatureValue", "remove", None, id="missing-signature-value"),
    pytest.param("DigestValue", "remove", None, id="missing-digest-value"),
    pytest.param("SignedInfo", "clear", None, id="empty-signed-info"),
    pytest.param("Reference", "remove", None, id="missing-reference"),
    pytest.param("Transforms", "clear", None, id="empty-transforms"),
]
# These were already typed, and stay so.
TYPED = [
    pytest.param("SignatureValue", "text", "!!!", id="non-base64-signature-value"),
    pytest.param("DigestValue", "text", None, id="empty-digest-value"),
    pytest.param("SignatureMethod", "algorithm", "urn:nope", id="unknown-algorithm"),
]


@pytest.mark.parametrize("decoy_first", [False, True], ids=["one-cert", "two-certs"])
@pytest.mark.parametrize("name, op, value", LEAKED + TYPED)
def test_broken_signature_is_a_typed_error(name, op, value, decoy_first):
    signed, cert = _signed()
    certs = [_cert("Decoy")[1], cert] if decoy_first else [cert]
    with pytest.raises(TrustListSignatureError) as caught:
        verify_xades_enveloped(_broken(signed, name, op, value), certs)
    assert type(caught.value) is TrustListSignatureError
    assert f"did not verify against any of the {len(certs)} expected" in str(caught.value)


@pytest.mark.parametrize("decoy_first", [False, True], ids=["one-cert", "two-certs"])
def test_unbroken_list_verifies(decoy_first):
    signed, cert = _signed()
    certs = [_cert("Decoy")[1], cert] if decoy_first else [cert]
    assert verify_xades_enveloped(signed, certs) is None


def test_untyped_backend_failure_still_tries_the_next_cert(monkeypatch):
    signed, cert = _signed()
    real_verify = XMLVerifier.verify
    calls = []

    def fail_first(self, *args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise TypeError("backend blew up")
        return real_verify(self, *args, **kwargs)

    monkeypatch.setattr(XMLVerifier, "verify", fail_first)
    assert verify_xades_enveloped(signed, [_cert("Decoy")[1], cert]) is None
    assert len(calls) == 2
