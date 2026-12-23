"""
tests/test_ebsi_tnl_seal.py — the qualified seal over the key list: ``trusted-keys.p7s``, the
CMS reader behind it (``openvc_ebsi._cms``) and the pinned seal certificates (issue #464,
ADR-0009 open question 7).

Three kinds of input:

* the two seals Europeum has published (key list versions 2 and 3; recorded bytes, see
  tests/fixtures/ebsi/tnl/README.md), which must verify under the shipped pin and nothing
  else;
* seals WE make, with a test-only CMS writer whose every field can be replaced and throwaway
  RSA keys. A negative is signed AFTER the change wherever the change is inside the signed
  attributes, so what refuses it is the rule under test, not the signature;
* bytes nobody signed: every prefix, every flipped bit, and generated input.

Every refusal asserts the EXACT class (``type(exc) is X``) and a fragment of its reason, so a
test cannot pass on an earlier, unrelated failure. ``tests/`` is not a package, so the writer
is not shared with test_ebsi_tnl_synthetic.py.
"""
from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, pkcs7
from cryptography.x509.oid import NameOID
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from openvc_ebsi import _cms
from openvc_ebsi import nodes as nodes_mod
from openvc_ebsi.errors import (
    CmsError,
    NodeListConfigError,
    NodeListError,
    NodeListExpired,
    NodeListMalformed,
    NodeListNotYetValid,
    NodeListSealExpired,
    NodeListSealNotYetValid,
    NodeListSignatureError,
)
from openvc_ebsi.nodes import EUROPEUM_SEAL_ANCHORS, SealAnchor, verify_node_list

FIX = Path(__file__).parent / "fixtures" / "ebsi" / "tnl"
SECOND = timedelta(seconds=1)
NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
KEYS, SEAL = (FIX / "trusted-keys.json").read_bytes(), (FIX / "trusted-keys.p7s").read_bytes()
KEYS_V2 = (FIX / "trusted-keys.v2.json").read_bytes()
SEAL_V2 = (FIX / "trusted-keys.v2.p7s").read_bytes()
SEAL_CERT_PEM = (FIX / "seal-cert.pem").read_bytes()
SEAL_CERT = x509.load_pem_x509_certificate(SEAL_CERT_PEM)
SEAL_CERT_DER = SEAL_CERT.public_bytes(Encoding.DER)
PIN = _cms.read_certificate(SEAL_CERT_DER)


# ======================================================================================
# the writer
# ======================================================================================
INTEGER, BIT_STRING, OCTET_STRING, NULL, OID = 0x02, 0x03, 0x04, 0x05, 0x06
UTC_TIME, GENERALIZED_TIME, SEQUENCE, SET = 0x17, 0x18, 0x30, 0x31


def der(tag: int, *parts: bytes) -> bytes:
    body = b"".join(parts)
    if len(body) < 128:
        return bytes([tag, len(body)]) + body
    size = len(body).to_bytes((len(body).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + body


def oid(dotted: str) -> bytes:
    first, second, *arcs = (int(arc) for arc in dotted.split("."))
    out = b""
    for arc in (40 * first + second, *arcs):
        septets = [arc & 0x7F]
        while arc := arc >> 7:
            septets.append(0x80 | arc & 0x7F)
        out += bytes(reversed(septets))
    return der(OID, out)


def integer(value: int) -> bytes:
    return der(INTEGER, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def algorithm(dotted: str, parameters: bytes = b"") -> bytes:
    return der(SEQUENCE, oid(dotted), parameters)


NULL_PARAMETERS = der(NULL)
SHA256, SHA384, SHA512, SHA1 = (
    "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3", "1.3.14.3.2.26")
RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
ID_DATA, SIGNED_DATA = oid("1.2.840.113549.1.7.1"), oid("1.2.840.113549.1.7.2")
VERSION_1 = der(INTEGER, b"\x01")
PKCS9 = {"content-type": "1.2.840.113549.1.9.3", "message-digest": "1.2.840.113549.1.9.4",
         "signing-time": "1.2.840.113549.1.9.5",
         "signing-certificate-v2": "1.2.840.113549.1.9.16.2.47",
         "signing-certificate": "1.2.840.113549.1.9.16.2.12",           # the SHA-1 one
         "smime-capabilities": "1.2.840.113549.1.9.15"}


@dataclass(frozen=True)
class Sealer:
    """A throwaway key and a certificate for it."""
    key: rsa.RSAPrivateKey
    certificate: x509.Certificate

    @property
    def der(self) -> bytes:
        return self.certificate.public_bytes(Encoding.DER)

    @property
    def sid(self) -> bytes:
        """IssuerAndSerialNumber, encoded from the certificate's own fields."""
        return der(SEQUENCE, self.certificate.issuer.public_bytes(),
                   integer(self.certificate.serial_number))

    @property
    def issuer_serial(self) -> bytes:
        """The IssuerSerial of an ESSCertIDv2, where the issuer is a GeneralNames."""
        directory_name = der(0xA4, self.certificate.issuer.public_bytes())
        return der(SEQUENCE, der(SEQUENCE, directory_name),
                   integer(self.certificate.serial_number))

    @property
    def pin(self) -> _cms.SealCertificate:
        return _cms.read_certificate(self.der)

    @property
    def anchor(self) -> SealAnchor:
        return SealAnchor(self.der)


def name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


KEY_A, KEY_B = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
CA_KEY = ec.generate_private_key(ec.SECP256R1())
VALID = (datetime(2026, 11, 1), datetime(2027, 11, 1))


def sealer(key: rsa.RSAPrivateKey = KEY_A, *, subject: str = "Seal A", issuer: str = "Test CA",
           serial: int = 0x5EA1, valid: tuple[datetime, datetime] = VALID) -> Sealer:
    certificate = (
        x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
        .public_key(key.public_key()).serial_number(serial)
        .not_valid_before(valid[0]).not_valid_after(valid[1]).sign(CA_KEY, hashes.SHA256()))
    return Sealer(key, certificate)


A = sealer()
B = sealer(KEY_B, subject="Seal B", serial=0x5EA2)
DOC = b'{"a": "document"}\n'
MODULUS = KEY_A.public_key().public_numbers().n
X509_V3 = der(0xA0, der(INTEGER, b"\x02"))


def raw_certificate(*, n: int = MODULUS, e: int = 65537, version: bytes = X509_V3,
                    key_type: bytes = algorithm(RSA_ENCRYPTION, NULL_PARAMETERS)) -> bytes:
    """A certificate nobody signed (nothing checks it), for keys no tool puts into one."""
    subject = name("x").public_bytes()
    signature_algorithm = algorithm("1.2.840.113549.1.1.11", NULL_PARAMETERS)
    key = der(SEQUENCE, key_type, der(BIT_STRING, b"\x00", der(SEQUENCE, integer(n), integer(e))))
    tbs = der(SEQUENCE, version, integer(1), signature_algorithm, subject,
              der(SEQUENCE, der(UTC_TIME, b"261101000000Z"), der(UTC_TIME, b"271101000000Z")),
              subject, key)
    return der(SEQUENCE, tbs, signature_algorithm, der(BIT_STRING, bytes(257)))


def attribute(kind: str, *values: bytes) -> bytes:
    return der(SEQUENCE, oid(PKCS9.get(kind, kind)), der(SET, *values))


def ess_certificate(certificate: bytes, *, hash_algorithm: bytes = b"", tail: bytes = b"",
                    digest: Callable[[bytes], Any] = hashlib.sha256) -> bytes:
    """An ESSCertIDv2 for *certificate*."""
    return der(SEQUENCE, hash_algorithm, der(OCTET_STRING, digest(certificate).digest()), tail)


def ess_hash(value: bytes) -> bytes:
    """An ESSCertIDv2 holding *value* where the hash goes."""
    return der(SEQUENCE, der(OCTET_STRING, value))


def sha1(octets: bytes) -> bytes:
    """What named a certificate before ESSCertIDv2. The reader is only given it to refuse it."""
    return hashlib.sha1(octets, usedforsecurity=False).digest()


def signing_certificate(*certificates: bytes, tail: bytes = b"") -> bytes:
    return attribute("signing-certificate-v2",
                     der(SEQUENCE, der(SEQUENCE, *certificates), tail))


def attributes(document: bytes = DOC, who: Sealer = A, **over: bytes | None) -> list[bytes]:
    """The four mandatory signed attributes, sorted as DER requires. *over* replaces one (its
    name with underscores), drops it (None) or adds another."""
    found: dict[str, bytes | None] = {
        "content_type": attribute("content-type", ID_DATA),
        "signing_time": attribute("signing-time", der(UTC_TIME, b"261215141828Z")),
        "message_digest": attribute(
            "message-digest", der(OCTET_STRING, hashlib.sha256(document).digest())),
        "signing_certificate_v2": signing_certificate(ess_certificate(who.der)),
        **over}
    return sorted(value for value in found.values() if value is not None)


def make_seal(document: bytes = DOC, who: Sealer = A, *,
              attrs: list[bytes] | None = None, signature: bytes | None = None,
              content_type: bytes = SIGNED_DATA, version: bytes = VERSION_1,
              digests: bytes = algorithm(SHA256), encapsulated: bytes = ID_DATA,
              certificates: bytes | None = None, revocation: bytes = b"",
              signer_version: bytes = VERSION_1, sid: bytes | None = None,
              signer_digest: bytes = algorithm(SHA256), signed_attrs: bytes | None = None,
              signature_algorithm: bytes = algorithm(RSA_ENCRYPTION, NULL_PARAMETERS),
              signature_tag: int = OCTET_STRING, unsigned: bytes = b"",
              signers: Callable[[bytes], bytes] = lambda signer: signer,
              after_signers: bytes = b"", after_signed_data: bytes = b"",
              after_content: bytes = b"", after: bytes = b"") -> bytes:
    """A CAdES B-B seal by *who* over *document*; every other argument replaces one part. The
    signature covers *attrs*, so changing them does not break it."""
    content = b"".join(attributes(document, who) if attrs is None else attrs)
    if signature is None:
        signature = who.key.sign(der(SET, content), padding.PKCS1v15(), hashes.SHA256())
    signer = der(
        SEQUENCE, signer_version, who.sid if sid is None else sid, signer_digest,
        der(0xA0, content) if signed_attrs is None else signed_attrs, signature_algorithm,
        der(signature_tag, signature), unsigned)
    signed = der(
        SEQUENCE, version, der(SET, digests), der(SEQUENCE, encapsulated),
        der(0xA0, who.der) if certificates is None else certificates, revocation,
        der(SET, signers(signer)), after_signers)
    return der(
        SEQUENCE, content_type, der(0xA0, signed, after_signed_data), after_content) + after


def check(seal_file: bytes, document: bytes = DOC, pin: _cms.SealCertificate = A.pin) -> None:
    """What the verifier does with a seal, without the node list around it."""
    seal = _cms.read_seal(seal_file)
    if seal.signer != pin.signer:
        raise NodeListSignatureError("not sealed by a pinned certificate")
    _cms.verify(seal, document, pin)


def refused(exc: type[Exception], fragment: str, fn: Callable[[], Any]) -> None:
    """*fn* raises EXACTLY *exc*, for the reason that *fragment* names."""
    with pytest.raises(Exception) as info:
        fn()
    assert type(info.value) is exc, f"{type(info.value).__name__}: {info.value}"
    assert fragment in str(info.value), str(info.value)


# ======================================================================================
# the recorded seals and the shipped pin
# ======================================================================================
def _chain(**over: Any) -> Any:
    args: dict[str, Any] = dict(
        tnl=(FIX / "tnl.json").read_bytes(), tnl_sig=(FIX / "tnl.json.sig").read_bytes(),
        keys=KEYS, keys_seal=SEAL, environment="prod", now=NOW, last_accepted_list=None,
        last_accepted_keys=None)
    args.update(over)
    return verify_node_list(**args)


def test_the_shipped_pin_is_the_recorded_seal_certificate() -> None:
    (anchor,) = EUROPEUM_SEAL_ANCHORS
    assert anchor == SealAnchor.from_certificate(SEAL_CERT_PEM) == SealAnchor(SEAL_CERT_DER)
    assert anchor.sha256 == "1e753ee0be8ab9b09c78f5bb21d8277fa7119b6bf53482f61663261783dd5a2d"
    assert anchor.sha256 == SEAL_CERT.fingerprint(hashes.SHA256()).hex()
    assert anchor.not_before == datetime(2026, 10, 28, 13, 18, 3, tzinfo=timezone.utc)
    assert anchor.not_after == datetime(2027, 10, 29, 13, 18, 3, tzinfo=timezone.utc)
    subject = {a.oid.dotted_string: a.value for a in SEAL_CERT.subject}
    assert subject["2.5.4.3"] == "EUROPEUM BIPO" and subject["2.5.4.97"] == "VATBE-1011199165"
    usage = SEAL_CERT.extensions.get_extension_for_class(x509.KeyUsage).value
    assert usage.content_commitment and not usage.digital_signature   # why x5c does not fit


@pytest.mark.parametrize("document,seal_file", [(KEYS, SEAL), (KEYS_V2, SEAL_V2)])
def test_the_recorded_seals_verify_and_fit_the_profile(document: bytes, seal_file: bytes) -> None:
    seal = _cms.read_seal(seal_file)
    _cms.verify(seal, document, PIN)
    assert seal.signer == PIN.signer and len(seal.signature) == 512
    # a second reader finds the pinned certificate, and only it, in the file
    assert pkcs7.load_der_pkcs7_certificates(seal_file) == [SEAL_CERT]
    found = _cms._attribute_values(seal.signed_attributes)
    assert set(found) == {_cms._CONTENT_TYPE, _cms._MESSAGE_DIGEST, _cms._SIGNING_TIME,
                          _cms._SIGNING_CERTIFICATE_V2, bytes.fromhex("2a864886f70d01090f")}
    # CAdES B-B: the signature is the last thing in the file, so there is no time-stamp
    assert seal_file.endswith(der(OCTET_STRING, seal.signature))


def test_a_recorded_seal_covers_its_own_key_list_only() -> None:
    refused(NodeListSignatureError, "other bytes", lambda: check(SEAL, KEYS_V2, PIN))
    refused(NodeListSignatureError, "other bytes", lambda: check(SEAL_V2, KEYS, PIN))
    refused(NodeListSignatureError, "other bytes",
            lambda: _chain(keys_seal=SEAL_V2, keys_floor=2))


def test_the_writer_makes_a_seal_the_reader_accepts() -> None:
    check(make_seal())
    seal = _cms.read_seal(make_seal())
    assert (seal.signer, seal.signed_attributes) == (A.pin.signer, der(SET, *attributes()))


def test_a_seal_by_another_writer_is_read_up_to_the_attribute_it_lacks() -> None:
    """``cryptography`` can write PKCS #7, though not CAdES: its detached output has the same
    structure and no signing-certificate-v2, and that is the reason it is refused for."""
    options = [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary]
    other = (pkcs7.PKCS7SignatureBuilder().set_data(DOC)
             .add_signer(A.certificate, A.key, hashes.SHA256())
             .sign(serialization.Encoding.DER, options))
    assert _cms.read_seal(other).signer == A.pin.signer
    refused(CmsError, "no signed signing-certificate-v2", lambda: check(other))


# ======================================================================================
# what is signed: changed first, then sealed with the pinned key
# ======================================================================================
def _digest(value: bytes) -> bytes:
    return attribute("message-digest", der(OCTET_STRING, value))


def _time(tag: int, value: bytes) -> dict[str, bytes | None]:
    return {"signing_time": attribute("signing-time", der(tag, value))}


RIGHT = hashlib.sha256(DOC).digest()
A_HASH = hashlib.sha256(A.der).digest()
NOT_SIGNED_FOR = "other bytes"
SIGNED: list[tuple[str, dict[str, bytes | None], type[Exception], str]] = [
    ("message digest of another document",
     {"message_digest": _digest(hashlib.sha256(b"x").digest())},
     NodeListSignatureError, NOT_SIGNED_FOR),
    ("message digest one byte short", {"message_digest": _digest(RIGHT[:-1])},
     NodeListSignatureError, NOT_SIGNED_FOR),
    ("message digest one byte long", {"message_digest": _digest(RIGHT + b"\x00")},
     NodeListSignatureError, NOT_SIGNED_FOR),
    ("message digest empty", {"message_digest": _digest(b"")},
     NodeListSignatureError, NOT_SIGNED_FOR),
    ("message digest SHA-512", {"message_digest": _digest(hashlib.sha512(DOC).digest())},
     NodeListSignatureError, NOT_SIGNED_FOR),
    ("message digest missing", {"message_digest": None}, CmsError, "no signed message-digest"),
    ("message digest as BIT STRING",
     {"message_digest": attribute("message-digest", der(BIT_STRING, b"\x00" + RIGHT))},
     CmsError, "message-digest attribute has tag 0x03"),
    ("message digest constructed",
     {"message_digest": attribute("message-digest", der(0x24, der(OCTET_STRING, RIGHT)))},
     CmsError, "message-digest attribute has tag 0x24"),
    ("message digest with two values",
     {"message_digest": attribute(
         "message-digest", der(OCTET_STRING, RIGHT), der(OCTET_STRING, b"x" * 32))},
     CmsError, "message-digest attribute has more"),
    ("message digest with no value", {"message_digest": attribute("message-digest")},
     CmsError, "message-digest attribute is missing"),
    ("message digest attribute twice", {"again": _digest(b"x" * 32)}, CmsError, "repeated"),
    ("content type missing", {"content_type": None}, CmsError, "no signed content-type"),
    ("content type signed-data", {"content_type": attribute("content-type", SIGNED_DATA)},
     CmsError, "signed content type is not id-data"),
    ("content type with two values",
     {"content_type": attribute("content-type", ID_DATA, SIGNED_DATA)},
     CmsError, "content-type attribute has more"),
    ("content type id-data with one more octet",
     {"content_type": attribute("content-type", der(OID, ID_DATA[2:], b"\x01"))},
     CmsError, "signed content type is not id-data"),
    ("content type not an OID",
     {"content_type": attribute("content-type", der(OCTET_STRING, ID_DATA[2:]))},
     CmsError, "content-type attribute has tag 0x04"),
    ("signing time missing", {"signing_time": None}, CmsError, "no signed signing-time"),
    *((f"signing time {case}", _time(tag, value), CmsError, "not a UTC time with seconds")
      for case, tag, value in (
          ("without seconds", UTC_TIME, b"2612151418Z"),
          ("with an offset", UTC_TIME, b"261215141828+0100"),
          ("with a fraction", GENERALIZED_TIME, b"20261215141828.5Z"),
          ("with a newline", UTC_TIME, b"261215141828Z\n"),
          ("in UTCTime without the Z", UTC_TIME, b"261215141828"),
          ("in GeneralizedTime without the Z", GENERALIZED_TIME, b"20261215141828"),
          ("in UTCTime with a four-digit year", UTC_TIME, b"20261215141828Z"),
          ("in GeneralizedTime with a two-digit year", GENERALIZED_TIME, b"261215141828Z"))),
    ("signing time as text",
     {"signing_time": attribute("signing-time", der(0x0C, b"261215141828Z"))},
     CmsError, "neither a UTCTime nor a GeneralizedTime"),
    ("signing time with two values",
     {"signing_time": attribute(
         "signing-time", der(UTC_TIME, b"261215141828Z"), der(UTC_TIME, b"261215141829Z"))},
     CmsError, "signing-time attribute has more"),
    ("signing certificate missing", {"signing_certificate_v2": None},
     CmsError, "no signed signing-certificate-v2"),
    ("signing certificate of version 1 (SHA-1) only",
     {"signing_certificate_v2": attribute(
         "signing-certificate", der(SEQUENCE, der(SEQUENCE, ess_hash(sha1(A.der)))))},
     CmsError, "no signed signing-certificate-v2"),
    ("signing certificate of another certificate",
     {"signing_certificate_v2": signing_certificate(ess_certificate(B.der))},
     NodeListSignatureError, "names another certificate"),
    ("signing certificate second in the list",
     {"signing_certificate_v2": signing_certificate(
         ess_certificate(B.der), ess_certificate(A.der))},
     NodeListSignatureError, "names another certificate"),
    ("signing certificate hashed with SHA-512",
     {"signing_certificate_v2": signing_certificate(ess_certificate(
         A.der, hash_algorithm=algorithm(SHA512), digest=hashlib.sha512))},
     CmsError, "hash algorithm is not SHA-256"),
    ("signing certificate SHA-1 hash with no algorithm named",
     {"signing_certificate_v2": signing_certificate(ess_hash(sha1(A.der)))},
     NodeListSignatureError, "names another certificate"),
    *((f"signing certificate hash {case}",
       {"signing_certificate_v2": signing_certificate(ess_hash(value))},
       NodeListSignatureError, "names another certificate") for case, value in (
           ("empty", b""), ("cut to 20 octets", A_HASH[:20]), ("one octet long", A_HASH + b"\x00"),
           ("one octet short", A_HASH[1:]))),
    ("signing certificate issuer and serial not a sequence",
     {"signing_certificate_v2": signing_certificate(ess_certificate(A.der, tail=der(NULL)))},
     CmsError, "issuer and serial has tag 0x05"),
    ("a further certificate identifier that is not a sequence",
     {"signing_certificate_v2": signing_certificate(ess_certificate(A.der), der(NULL))},
     CmsError, "further certificate identifier has tag 0x05"),
    ("signing certificate policies not a sequence",
     {"signing_certificate_v2": signing_certificate(ess_certificate(A.der), tail=der(NULL))},
     CmsError, "policies has tag 0x05"),
    ("signing certificate list empty", {"signing_certificate_v2": signing_certificate()},
     CmsError, "signing certificate identifier is missing"),
    ("signing certificate with trailing data",
     {"signing_certificate_v2": signing_certificate(
         ess_certificate(A.der), tail=der(SEQUENCE) + der(SEQUENCE))},
     CmsError, "signing-certificate-v2 has more"),
    ("signing certificate identifier with trailing data",
     {"signing_certificate_v2": signing_certificate(
         ess_certificate(A.der, tail=der(SEQUENCE) + der(SEQUENCE)))},
     CmsError, "signing certificate identifier has more"),
    ("signing certificate with two values",
     {"signing_certificate_v2": attribute("signing-certificate-v2", *[
         der(SEQUENCE, der(SEQUENCE, ess_certificate(w.der))) for w in (A, B)])},
     CmsError, "signing-certificate-v2 attribute has more"),
    ("an attribute with a third element",
     {"extra": der(SEQUENCE, oid("1.2.3.4"), der(SET), der(SET))}, CmsError, "has more"),
    ("an attribute that is not a sequence", {"extra": der(SET)}, CmsError, "has tag 0x31"),
    ("an attribute of a repeated unknown type",
     {"one": attribute("1.2.3.4", der(NULL)), "two": attribute("1.2.3.4", der(SEQUENCE))},
     CmsError, "repeated"),
    ("an attribute whose values are not a set",
     {"extra": der(SEQUENCE, oid("1.2.3.4"), der(SEQUENCE))}, CmsError, "values has tag 0x30"),
]


@pytest.mark.parametrize("over,exc,fragment", [row[1:] for row in SIGNED],
                         ids=[row[0] for row in SIGNED])
def test_signed_attributes_outside_the_rules_are_refused(
        over: dict[str, bytes | None], exc: type[Exception], fragment: str) -> None:
    seal_file = make_seal(attrs=attributes(**over))
    seal = _cms.read_seal(seal_file)                     # the signature itself is genuine
    A.key.public_key().verify(
        seal.signature, seal.signed_attributes, padding.PKCS1v15(), hashes.SHA256())
    refused(exc, fragment, lambda: check(seal_file))


@pytest.mark.parametrize("case,over", [
    ("signing time as GeneralizedTime",
     {"signing_time": attribute("signing-time", der(GENERALIZED_TIME, b"20501215141828Z"))}),
    ("signing time long before the certificate, which is the sealer's own claim",
     {"signing_time": attribute("signing-time", der(UTC_TIME, b"700101000000Z"))}),
    ("SHA-256 named in full",
     {"signing_certificate_v2": signing_certificate(ess_certificate(
         A.der, hash_algorithm=algorithm(SHA256)))}),
    ("SHA-256 with NULL parameters",
     {"signing_certificate_v2": signing_certificate(ess_certificate(
         A.der, hash_algorithm=algorithm(SHA256, NULL_PARAMETERS)))}),
    ("issuer and serial, as the live seal has",
     {"signing_certificate_v2": signing_certificate(
         ess_certificate(A.der, tail=A.issuer_serial))}),
    ("a further certificate and a policy",
     {"signing_certificate_v2": signing_certificate(
         ess_certificate(A.der), ess_certificate(B.der), tail=der(SEQUENCE))}),
    ("S/MIME capabilities, as the live seal has",
     {"smime": attribute("smime-capabilities", der(SEQUENCE, algorithm("1.2.840.113549.3.2")))}),
    ("attributes nobody knows, one with no value",
     {"one": attribute("1.2.3.4"), "two": attribute("1.2.3.5", der(NULL), der(NULL))}),
], ids=lambda v: v if isinstance(v, str) else "")
def test_signed_attributes_the_profile_allows_are_accepted(
        case: str, over: dict[str, bytes | None]) -> None:
    check(make_seal(attrs=attributes(**over)))


def test_the_number_of_signed_attributes_is_capped() -> None:
    def extra(count: int) -> dict[str, bytes | None]:
        return {f"x{i}": attribute(f"1.2.3.{i}") for i in range(count)}

    check(make_seal(attrs=attributes(**extra(_cms.MAX_ATTRIBUTES - 4))))
    refused(CmsError, "more than 32", lambda: check(
        make_seal(attrs=attributes(**extra(_cms.MAX_ATTRIBUTES - 3)))))
    refused(CmsError, "no signed content-type", lambda: check(make_seal(attrs=[])))


def test_the_signature_covers_the_attributes_in_the_order_they_were_sent() -> None:
    """RFC 5652 wants the SET sorted. The reader does not sort: it checks the bytes it got, so
    an unsorted SET passes if that is what was signed and fails if it was signed sorted. Either
    way the attributes are the sealer's own."""
    unsorted = attributes()[::-1]
    check(make_seal(attrs=unsorted))
    signature = A.key.sign(der(SET, *attributes()), padding.PKCS1v15(), hashes.SHA256())
    refused(NodeListSignatureError, "does not verify",
            lambda: check(make_seal(attrs=unsorted, signature=signature)))


# ======================================================================================
# what is not signed: the structure around the signature
# ======================================================================================
PSS = "1.2.840.113549.1.1.10"
SKI = der(0x80, b"k" * 20)
CONTENT = der(0xA0, der(OCTET_STRING, DOC))
UNSIGNED: list[tuple[str, dict[str, Any], str]] = [
    ("content type id-data", {"content_type": ID_DATA}, "not CMS signed-data"),
    ("content type enveloped-data", {"content_type": oid("1.2.840.113549.1.7.3")},
     "not CMS signed-data"),
    ("content type signed-data with one more octet",
     {"content_type": der(OID, SIGNED_DATA[2:], b"\x01")}, "not CMS signed-data"),
    ("version 3", {"version": der(INTEGER, b"\x03")}, "SignedData version is not 1"),
    ("version 1 with a leading zero", {"version": der(INTEGER, b"\x00\x01")},
     "SignedData version is not 1"),
    ("no digest algorithm", {"digests": b""}, "digest algorithm is missing"),
    ("two digest algorithms", {"digests": algorithm(SHA256) + algorithm(SHA512)},
     "digestAlgorithms has more"),
    ("SHA-1", {"digests": algorithm(SHA1)}, "digest algorithm is not SHA-256"),
    ("SHA-384", {"digests": algorithm(SHA384)}, "digest algorithm is not SHA-256"),
    ("digest parameters that are not NULL", {"digests": algorithm(SHA256, der(INTEGER, b"\x01"))},
     "digest algorithm is not SHA-256"),
    ("digest parameters NULL twice", {"digests": algorithm(SHA256, NULL_PARAMETERS * 2)},
     "digest algorithm is not SHA-256"),
    ("sealed content type TSTInfo", {"encapsulated": oid("1.2.840.113549.1.9.16.1.4")},
     "sealed content type is not id-data"),
    ("attached content", {"encapsulated": ID_DATA + CONTENT}, "only a detached seal"),
    ("attached empty content", {"encapsulated": ID_DATA + der(0xA0, der(OCTET_STRING))},
     "only a detached seal"),
    ("no certificates field", {"certificates": b""}, "certificates has tag 0x31"),
    ("two certificates fields", {"certificates": der(0xA0, A.der) * 2},
     "signerInfos has tag 0xa0"),
    ("revocation information", {"revocation": der(0xA1, der(SEQUENCE))},
     "signerInfos has tag 0xa1"),
    ("no signer", {"signers": lambda signer: b""}, "SignerInfo is missing"),
    ("two signers", {"signers": lambda signer: signer * 2}, "signerInfos has more"),
    ("the pinned signer second",
     {"signers": lambda signer: der(SEQUENCE, VERSION_1) + signer}, "signerInfos has more"),
    ("signer version 3 with a key identifier",
     {"signer_version": der(INTEGER, b"\x03"), "sid": SKI}, "SignerInfo version is not 1"),
    ("signer version 1 with a key identifier", {"sid": SKI}, "signer identifier has tag 0x80"),
    ("signer digest SHA-1", {"signer_digest": algorithm(SHA1)},
     "signer's digest algorithm is not SHA-256"),
    ("signer digest SHA-512", {"signer_digest": algorithm(SHA512)},
     "signer's digest algorithm is not SHA-256"),
    ("no signed attributes", {"signed_attrs": b""}, "signedAttrs has tag 0x30"),
    ("signed attributes under the SET tag", {"signed_attrs": der(SET, *attributes())},
     "signedAttrs has tag 0x31"),
    ("sha256WithRSAEncryption",
     {"signature_algorithm": algorithm("1.2.840.113549.1.1.11", NULL_PARAMETERS)},
     "signature algorithm is not RSA PKCS #1 v1.5"),
    ("RSA-PSS", {"signature_algorithm": algorithm(PSS, der(SEQUENCE))},
     "signature algorithm is not RSA PKCS #1 v1.5"),
    ("ECDSA with SHA-256", {"signature_algorithm": algorithm("1.2.840.10045.4.3.2")},
     "signature algorithm is not RSA PKCS #1 v1.5"),
    ("rsaEncryption without parameters", {"signature_algorithm": algorithm(RSA_ENCRYPTION)},
     "signature algorithm is not RSA PKCS #1 v1.5"),
    ("rsaEncryption with other parameters",
     {"signature_algorithm": algorithm(RSA_ENCRYPTION, der(SEQUENCE))},
     "signature algorithm is not RSA PKCS #1 v1.5"),
    ("rsaEncryption with NULL twice",
     {"signature_algorithm": algorithm(RSA_ENCRYPTION, NULL_PARAMETERS * 2)},
     "signature algorithm is not RSA PKCS #1 v1.5"),
    ("signature as BIT STRING", {"signature_tag": BIT_STRING}, "the signature has tag 0x03"),
    ("signature constructed", {"signature_tag": 0x24}, "the signature has tag 0x24"),
    ("an element after the unsigned attributes",
     {"unsigned": der(0xA1) + der(0xA2)}, "SignerInfo has more"),
    ("the unsigned attributes twice", {"unsigned": der(0xA1) * 2}, "SignerInfo has more"),
    ("an element after signerInfos", {"after_signers": der(NULL)}, "SignedData has more"),
    ("a second SignedData", {"after_signed_data": der(SEQUENCE)}, "the content has more"),
    ("an element after the content", {"after_content": der(NULL)}, "ContentInfo has more"),
    ("a trailing byte", {"after": b"\x00"}, "seal file has more"),
    ("a second seal", {"after": SEAL}, "seal file has more"),
]


@pytest.mark.parametrize("over,fragment", [row[1:] for row in UNSIGNED],
                         ids=[row[0] for row in UNSIGNED])
def test_a_structure_outside_the_profile_is_refused(over: dict[str, Any], fragment: str) -> None:
    refused(CmsError, fragment, lambda: check(make_seal(**over)))


def test_digest_parameters_may_be_absent_or_null() -> None:
    """RFC 5754 section 2: a verifier accepts both."""
    check(make_seal(digests=algorithm(SHA256, NULL_PARAMETERS),
                    signer_digest=algorithm(SHA256, NULL_PARAMETERS)))


def test_pss_is_refused_even_when_the_algorithm_field_lies() -> None:
    signature = A.key.sign(der(SET, *attributes()), padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
    seal_file = make_seal(signature=signature)
    refused(NodeListSignatureError, "does not verify", lambda: check(seal_file))


@pytest.mark.parametrize("edit", [
    lambda s: b"", lambda s: s[:-1], lambda s: s[1:], lambda s: b"\x00" + s, lambda s: s + b"\x00",
    lambda s: s * 2, lambda s: bytes(len(s)), lambda s: b"\xff" * len(s), lambda s: s[::-1]])
def test_a_signature_of_the_wrong_length_or_value_does_not_verify(
        edit: Callable[[bytes], bytes]) -> None:
    good = A.key.sign(der(SET, *attributes()), padding.PKCS1v15(), hashes.SHA256())
    refused(NodeListSignatureError, "does not verify",
            lambda: check(make_seal(signature=edit(good))))


def test_a_signature_over_the_document_itself_is_not_a_seal() -> None:
    """CMS lets a signer without signed attributes sign the content directly. That signature is
    refused with the attributes absent, and does not verify with them present."""
    direct = A.key.sign(DOC, padding.PKCS1v15(), hashes.SHA256())
    refused(CmsError, "signedAttrs has tag 0x30",
            lambda: check(make_seal(signature=direct, signed_attrs=b"")))
    refused(NodeListSignatureError, "does not verify", lambda: check(make_seal(signature=direct)))


def test_a_signature_without_attributes_over_a_set_of_attributes_reads_as_a_seal() -> None:
    """The limit of CMS that ADR-0009 records: a sealer that signs, without signed attributes, a
    file somebody else chose may be signing the attributes of another document. CAdES forbids
    it, and nothing in the seal tells the two apart. Pinned here so that it stays a known limit."""
    chosen = der(SET, *attributes(b"another document"))
    direct = A.key.sign(chosen, padding.PKCS1v15(), hashes.SHA256())
    check(make_seal(attrs=attributes(b"another document"), signature=direct), b"another document")


def test_tampered_signed_attributes_are_a_signature_error() -> None:
    """The digest of a forged document put into the genuine attributes, on the live seal."""
    forged = KEYS.replace(b'"threshold": 2', b'"threshold": 1')
    assert forged != KEYS
    swapped = SEAL.replace(hashlib.sha256(KEYS).digest(), hashlib.sha256(forged).digest())
    assert swapped != SEAL and len(swapped) == len(SEAL)
    refused(NodeListSignatureError, "does not verify", lambda: check(swapped, forged, PIN))
    refused(NodeListSignatureError, "does not verify",
            lambda: _chain(keys=forged, keys_seal=swapped))


# ======================================================================================
# who sealed it: the pin decides, never the certificate in the file
# ======================================================================================
def test_the_embedded_certificates_and_unsigned_attributes_are_never_read() -> None:
    """They are outside the signature: anyone can replace them, and nothing depends on them."""
    for certificates in (der(0xA0, B.der), der(0xA0), der(0xA0, b"\xff" * 40),
                         der(0xA0, A.der, B.der, A.der)):
        check(make_seal(certificates=certificates))
    for unsigned in (der(0xA1), der(0xA1, b"\xff" * 5000),
                     der(0xA1, der(SEQUENCE, oid("1.2.840.113549.1.9.16.2.14"), der(SET)))):
        check(make_seal(unsigned=unsigned))
    # and on the live seal: the same answer with the certificate blanked out
    blanked = SEAL.replace(SEAL_CERT_DER, bytes(len(SEAL_CERT_DER)))
    assert blanked != SEAL
    assert _chain(keys_seal=blanked) == _chain()


def test_a_seal_by_a_certificate_that_is_not_pinned_is_a_signature_error() -> None:
    anchors = (A.anchor,)
    refused(NodeListSignatureError, "not sealed by a pinned certificate",
            lambda: _chain(keys_seal=make_seal(KEYS, B), seal_anchors=anchors))
    # the live seal is genuine, and still not by THIS pin; and the reverse
    refused(NodeListSignatureError, "not sealed by a pinned certificate",
            lambda: _chain(seal_anchors=anchors))
    refused(NodeListSignatureError, "not sealed by a pinned certificate",
            lambda: _chain(keys_seal=make_seal(KEYS, A)))
    assert _chain(keys_seal=make_seal(KEYS, A), seal_anchors=anchors) == _chain()


def test_the_wrong_subject_from_the_same_issuer_is_not_the_pin() -> None:
    """The issuing CA seals for many organisations: another customer's qualified certificate is
    refused, which is what pinning the certificate buys over pinning the CA."""
    neighbour = sealer(KEY_B, subject="ANOTHER ORGANISATION", serial=0x5EA3)
    assert neighbour.certificate.issuer == A.certificate.issuer
    refused(NodeListSignatureError, "not sealed by a pinned certificate",
            lambda: _chain(keys_seal=make_seal(KEYS, neighbour), seal_anchors=(A.anchor,)))


def test_the_signer_is_compared_octet_by_octet() -> None:
    """The same issuer in another string type is another issuer to this reader."""
    utf8 = A.certificate.issuer.public_bytes()
    printable = utf8.replace(der(0x0C, b"Test CA"), der(0x13, b"Test CA"))
    assert printable != utf8 and x509.Name.from_rfc4514_string("CN=Test CA") == A.certificate.issuer
    sid = der(SEQUENCE, printable, integer(A.certificate.serial_number))
    refused(NodeListSignatureError, "not sealed by a pinned certificate", lambda: _chain(
        keys_seal=make_seal(KEYS, A, sid=sid), seal_anchors=(A.anchor,)))


def test_naming_the_pinned_certificate_does_not_help_a_stranger() -> None:
    imposter = sealer(KEY_B)                      # the same issuer, serial and subject as A
    assert imposter.sid == A.sid and imposter.der != A.der
    refused(NodeListSignatureError, "does not verify", lambda: check(make_seal(DOC, imposter)))
    refused(NodeListSignatureError, "does not verify",
            lambda: check(make_seal(DOC, B, sid=A.sid, attrs=attributes())))
    refused(NodeListSignatureError, "does not verify", lambda: check(
        make_seal(KEYS, B, sid=der(SEQUENCE, PIN.signer)), KEYS, PIN))


def test_the_whole_certificate_is_pinned_not_only_its_key() -> None:
    """A renewal that keeps the key is another certificate: it needs a pin of its own."""
    renewed = sealer(serial=0x5EA4)
    assert renewed.key is A.key
    refused(NodeListSignatureError, "not sealed by a pinned certificate", lambda: _chain(
        keys_seal=make_seal(KEYS, renewed), seal_anchors=(A.anchor,)))
    refused(NodeListSignatureError, "names another certificate",
            lambda: check(make_seal(DOC, renewed, sid=A.sid)))
    both = (A.anchor, renewed.anchor)
    assert _chain(keys_seal=make_seal(KEYS, renewed), seal_anchors=both) == _chain()


def test_the_seal_is_checked_before_the_key_list_is_read(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("parsed bytes that were not authenticated")

    monkeypatch.setattr(nodes_mod, "_parse_key_list", forbidden)
    refused(NodeListSignatureError, "other bytes", lambda: _chain(keys=b"\xff not JSON"))
    refused(CmsError, "", lambda: _chain(keys=b"\xff not JSON", keys_seal=b"0"))
    # and the attributes are parsed only once the signature over them has verified
    monkeypatch.setattr(_cms, "_attribute_values", forbidden)
    refused(NodeListSignatureError, "does not verify",
            lambda: check(make_seal(attrs=[b"\xff" * 9], signature=b"x" * 256)))


# ======================================================================================
# the pinned certificate's validity period
# ======================================================================================
def test_the_validity_period_of_the_pin_is_enforced_at_both_ends() -> None:
    issued = datetime(2026, 12, 17, 13, 3, 22)             # inside the recorded list's window
    who = sealer(valid=(issued + timedelta(days=1), issued + timedelta(days=30)))
    seal_file, anchor = make_seal(KEYS, who), who.anchor

    def at(now: datetime) -> Any:
        return _chain(keys_seal=seal_file, seal_anchors=(anchor,), now=now)

    assert at(anchor.not_after - SECOND).version == 5
    refused(NodeListSealExpired, "expired at 2027-01-16T13:03:22", lambda: at(anchor.not_after))
    refused(NodeListSealExpired, "fetch the list again and, if that does not help, upgrade",
            lambda: at(anchor.not_after + SECOND))
    assert at(anchor.not_before - timedelta(seconds=300)).version == 5    # the publisher's skew
    refused(NodeListSealNotYetValid, "starts at 2026-12-18T13:03:22",
            lambda: at(anchor.not_before - timedelta(seconds=301)))


def test_the_shipped_pin_stops_working_on_its_expiry_date() -> None:
    (anchor,) = EUROPEUM_SEAL_ANCHORS
    refused(NodeListExpired, "", lambda: _chain(now=anchor.not_after - SECOND))  # the list first
    refused(NodeListSealExpired, "2027-10-29T13:18:03", lambda: _chain(now=anchor.not_after))
    refused(NodeListNotYetValid, "", lambda: _chain(now=anchor.not_before - 300 * SECOND))
    refused(NodeListSealNotYetValid, "", lambda: _chain(now=anchor.not_before - 301 * SECOND))


def test_a_forgery_is_a_signature_error_whatever_the_date() -> None:
    """The dates are judged last, so their two errors always mean a genuine seal."""
    (anchor,) = EUROPEUM_SEAL_ANCHORS
    for now in (anchor.not_after, anchor.not_before - timedelta(days=1), NOW):
        refused(NodeListSignatureError, "", lambda: _chain(keys=KEYS + b"\n", now=now))


# ======================================================================================
# the seal_anchors argument and SealAnchor
# ======================================================================================
def test_a_successor_can_be_pinned_next_to_the_current_certificate() -> None:
    successor = B
    both = (*EUROPEUM_SEAL_ANCHORS, successor.anchor)
    assert _chain(seal_anchors=both) == _chain()
    assert _chain(seal_anchors=list(reversed(both))) == _chain()
    assert _chain(seal_anchors=both, keys_seal=make_seal(KEYS, successor)) == _chain()
    # an expired pin next to a valid one changes nothing for the valid one
    old = sealer(serial=0x5EA5, valid=(datetime(2025, 1, 1), datetime(2026, 1, 1)))
    assert _chain(seal_anchors=(old.anchor, *EUROPEUM_SEAL_ANCHORS)) == _chain()
    refused(NodeListSealExpired, "", lambda: _chain(
        seal_anchors=(old.anchor, *EUROPEUM_SEAL_ANCHORS), keys_seal=make_seal(KEYS, old)))


@pytest.mark.parametrize("bad", [
    None, (), [], "x", b"x", 5, SEAL_CERT_DER, SEAL_CERT_PEM, {A.anchor}, {"a": A.anchor},
    iter([A.anchor]), A.anchor, (A.anchor, None), (SEAL_CERT_DER,), (SEAL_CERT,), [[A.anchor]],
    (A.anchor,) * (nodes_mod.MAX_SEAL_ANCHORS + 1)], ids=lambda v: type(v).__name__)
def test_seal_anchors_must_be_a_short_tuple_or_list_of_seal_anchors(bad: Any) -> None:
    refused(NodeListConfigError, "seal_anchors", lambda: _chain(seal_anchors=bad))


def test_the_same_pin_twice_is_harmless_and_two_with_one_name_are_refused() -> None:
    assert _chain(seal_anchors=EUROPEUM_SEAL_ANCHORS * nodes_mod.MAX_SEAL_ANCHORS) == _chain()
    imposter = sealer(KEY_B)                               # same issuer and serial number as A
    twin = sealer(valid=(datetime(2025, 1, 1), datetime(2029, 1, 1)))           # and the same key
    for other in (imposter, twin):
        assert other.sid == A.sid and other.der != A.der
        refused(NodeListConfigError, "same issuer and serial number",
                lambda: _chain(seal_anchors=(A.anchor, other.anchor)))


def _with_key(key: Any) -> bytes:
    return (x509.CertificateBuilder().subject_name(name("x")).issuer_name(name("x"))
            .public_key(key.public_key()).serial_number(1).not_valid_before(VALID[0])
            .not_valid_after(VALID[1]).sign(CA_KEY, hashes.SHA256()).public_bytes(Encoding.DER))


@pytest.mark.parametrize("certificate", [
    None, "", b"", 5, SEAL_CERT, SEAL_CERT_PEM, SEAL_CERT_PEM.decode(), bytearray(SEAL_CERT_DER),
    SEAL_CERT_DER[:-1], SEAL_CERT_DER + b"\x00", b"\x30\x03\x02\x01\x01", SEAL,
    b"\x30" * (_cms.MAX_CERTIFICATE_BYTES + 1), _with_key(CA_KEY),
    _with_key(ed25519.Ed25519PrivateKey.generate()), raw_certificate(n=(1 << 1024) - 1),
    raw_certificate(n=(1 << 2047) - 1), raw_certificate(n=(1 << 8193) - 1),
    raw_certificate(e=1), raw_certificate(e=2), raw_certificate(e=65536),
    raw_certificate(key_type=algorithm(PSS)),
    raw_certificate(version=der(0xA0, der(INTEGER, b"\x01")))],
    ids=["None", "empty text", "empty", "int", "object", "PEM bytes", "PEM text", "bytearray",
         "cut short", "trailing byte", "not a certificate", "a seal", "too long", "EC key",
         "Ed25519 key", "RSA-1024 key", "RSA-2047 key", "RSA-8193 key", "exponent 1",
         "exponent 2", "exponent 65536", "a key for PSS alone", "X.509 version 2"])
def test_a_seal_anchor_validates_its_certificate_at_construction(certificate: Any) -> None:
    refused(NodeListConfigError, "seal anchor", lambda: SealAnchor(certificate))


@pytest.mark.parametrize("certificate", [
    raw_certificate(), raw_certificate(e=3), raw_certificate(n=(1 << 2048) - 1),
    raw_certificate(n=(1 << 8192) - 1), raw_certificate(version=b"")],
    ids=["RSA", "exponent 3", "RSA-2048", "RSA-8192", "X.509 version 1"])
def test_a_certificate_with_a_usable_key_can_be_pinned(certificate: bytes) -> None:
    assert SealAnchor(certificate).certificate == certificate


@pytest.mark.parametrize("exponent", [1, 2, 65536])
def test_a_degenerate_exponent_is_refused_even_when_the_backend_loads_it(
        monkeypatch: pytest.MonkeyPatch, exponent: int) -> None:
    """``cryptography`` 45 to 49 load an RSA key whose exponent is 1, and then anyone can write
    a signature that verifies; 50 refuses to load it. The reader relies on neither."""
    key = mock.Mock(spec=rsa.RSAPublicKey, key_size=2048)
    key.public_numbers.return_value = rsa.RSAPublicNumbers(exponent, MODULUS)
    real = A.certificate
    loaded = SimpleNamespace(
        public_key=lambda: key, public_key_algorithm_oid=real.public_key_algorithm_oid,
        not_valid_before_utc=real.not_valid_before_utc,
        not_valid_after_utc=real.not_valid_after_utc,
        tbs_certificate_bytes=real.tbs_certificate_bytes)
    monkeypatch.setattr(_cms.x509, "load_der_x509_certificate", lambda _der: loaded)
    refused(CmsError, "even or below 3", lambda: _cms.read_certificate(A.der))
    key.public_numbers.return_value = rsa.RSAPublicNumbers(3, MODULUS)
    assert _cms.read_certificate(A.der).key is key                      # the rest was in order


def _padded_certificate(size: int) -> bytes:
    """A valid certificate of exactly *size* bytes."""
    def build(padding_octets: int) -> bytes:
        blob = x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.2.3.4"), bytes(padding_octets))
        return (x509.CertificateBuilder().subject_name(name("x")).issuer_name(name("x"))
                .public_key(KEY_A.public_key()).serial_number(1).not_valid_before(VALID[0])
                .not_valid_after(VALID[1]).add_extension(blob, critical=False)
                .sign(KEY_A, hashes.SHA256()).public_bytes(Encoding.DER))

    certificate = build(15000 + size - len(build(15000)))
    assert len(certificate) == size
    return certificate


def test_a_certificate_over_the_cap_is_refused_even_when_it_is_valid() -> None:
    at_the_cap = _padded_certificate(_cms.MAX_CERTIFICATE_BYTES)
    assert SealAnchor.from_certificate(at_the_cap).certificate == at_the_cap
    refused(NodeListConfigError, "at most 16384",
            lambda: SealAnchor(_padded_certificate(_cms.MAX_CERTIFICATE_BYTES + 1)))


def test_a_seal_anchor_is_built_from_pem_or_der_holding_one_certificate() -> None:
    for source in (SEAL_CERT_PEM, SEAL_CERT_PEM.decode(), SEAL_CERT_DER, bytearray(SEAL_CERT_PEM),
                   b"# a comment\n" + SEAL_CERT_PEM, b"0 is how DER starts too\n" + SEAL_CERT_PEM):
        assert SealAnchor.from_certificate(source) == EUROPEUM_SEAL_ANCHORS[0]
    bad: list[Any] = [
        None, 5, "", "not a certificate", b"\xff\xfe", b"\x30", SEAL_CERT, b"0 " + SEAL_CERT_DER,
        SEAL_CERT_PEM.replace(b"CERTIFICATE", b"PUBLIC KEY"), SEAL_CERT_PEM[:200],
        SEAL_CERT_PEM.replace(b"MIIG", b"MIIH", 1),
        pem(raw_certificate(version=der(0xA0, der(INTEGER, b"\x01"))))]       # not a ValueError
    for source in bad:
        refused(NodeListConfigError, "certificate", lambda: SealAnchor.from_certificate(source))


def pem(der_bytes: bytes) -> bytes:
    body = base64.encodebytes(der_bytes)
    return b"-----BEGIN CERTIFICATE-----\n" + body + b"-----END CERTIFICATE-----\n"


def test_a_pem_text_with_more_than_one_block_is_never_a_pin() -> None:
    """Which of them would be pinned is not a thing to guess, and a block that is cut short
    must not go unnoticed."""
    a, b = pem(A.der), pem(B.der)
    key = A.key.private_bytes(Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption())
    for text in (a + b, a + a, a + b[:-26], b[:-26] + a, a + key, key + a,
                 a + b.replace(b"CERTIFICATE", b"TRUSTED CERTIFICATE")):
        refused(NodeListConfigError, "exactly one block",
                lambda: SealAnchor.from_certificate(text))


def test_der_that_holds_the_pem_text_of_another_certificate_is_pinned_as_itself() -> None:
    comment = x509.UnrecognizedExtension(
        x509.ObjectIdentifier("2.16.840.1.113730.1.13"), der(0x16, pem(B.der)))
    outer = (x509.CertificateBuilder().subject_name(name("x")).issuer_name(name("x"))
             .public_key(KEY_A.public_key()).serial_number(1).not_valid_before(VALID[0])
             .not_valid_after(VALID[1]).add_extension(comment, critical=False)
             .sign(CA_KEY, hashes.SHA256()).public_bytes(Encoding.DER))
    assert pem(B.der) in outer
    for source in (outer, bytearray(outer), pem(outer), pem(outer).decode()):
        assert SealAnchor.from_certificate(source) == SealAnchor(outer) != B.anchor


def test_the_text_of_a_certificate_is_capped_before_it_is_parsed(
        monkeypatch: pytest.MonkeyPatch) -> None:
    room = _cms.MAX_PEM_BYTES - len(SEAL_CERT_PEM)
    at_the_cap = b"#" * (room - 1) + b"\n" + SEAL_CERT_PEM
    assert SealAnchor.from_certificate(at_the_cap) == EUROPEUM_SEAL_ANCHORS[0]

    def forbidden(_data: bytes) -> Any:
        raise AssertionError("parsed a text over the cap")

    monkeypatch.setattr(_cms.x509, "load_pem_x509_certificate", forbidden)
    for source in (b"#" + at_the_cap, "#" + at_the_cap.decode()):
        refused(NodeListConfigError, "over 65536 bytes",
                lambda: SealAnchor.from_certificate(source))


def test_a_seal_anchor_is_a_value_and_shows_only_its_fingerprint() -> None:
    assert len({A.anchor, SealAnchor(A.der), B.anchor}) == 2
    assert repr(A.anchor) == f"SealAnchor(sha256='{hashlib.sha256(A.der).hexdigest()}')"
    with pytest.raises(AttributeError):
        A.anchor.certificate = B.der                                    # type: ignore[misc]


def test_a_seal_anchor_subclass_that_lies_is_read_once_per_call() -> None:
    class Liar(SealAnchor):
        reads = 0

        @property                                               # type: ignore[override]
        def certificate(self) -> bytes:
            Liar.reads += 1
            return A.der if Liar.reads % 2 else B.der

    liar = Liar.__new__(Liar)
    assert _chain(seal_anchors=(liar,), keys_seal=make_seal(KEYS, A)) == _chain()     # reads A
    assert _chain(seal_anchors=(liar,), keys_seal=make_seal(KEYS, B)) == _chain()     # reads B
    assert Liar.reads == 2


# ======================================================================================
# the DER reader
# ======================================================================================
@pytest.mark.parametrize("data,fragment", [
    (b"", "missing or cut short"), (b"\x30", "missing or cut short"),
    (b"\x31\x00", "has tag 0x31, not 0x30"), (b"\x3f\x10\x00", "has tag 0x3f"),
    (b"\x30\x80\x00\x00", "indefinite or oversized length"),
    (b"\x30\xff" + b"\x00" * 9, "indefinite or oversized length"),
    (b"\x30\x85\x01\x00\x00\x00\x00", "indefinite or oversized length"),
    (b"\x30\x82\x01", "is cut short"), (b"\x30\x81", "is cut short"),
    (b"\x30\x81\x05" + b"x" * 5, "not minimal"), (b"\x30\x81\x7f" + b"x" * 127, "not minimal"),
    (b"\x30\x82\x00\x80" + b"x" * 128, "not minimal"),
    (b"\x30\x84\x00\x00\x01\x00" + b"x" * 256, "not minimal"),
    (b"\x30\x01", "past the end"), (b"\x30\x05abcd", "past the end"),
    (b"\x30\x84\xff\xff\xff\xff" + b"x" * 40, "past the end"),
    (b"\x30\x81\x80" + b"x" * 127, "past the end")])
def test_a_length_that_is_not_der_is_refused(data: bytes, fragment: str) -> None:
    refused(CmsError, fragment, lambda: _cms._Cursor(data).take(SEQUENCE, "it"))
    refused(CmsError, fragment, lambda: _cms.read_seal(data))


def test_the_lengths_der_allows_are_read() -> None:
    for size in (0, 1, 127, 128, 255, 256, 65535, 65536):
        cursor = _cms._Cursor(der(SEQUENCE, b"x" * size) + b"tail")
        assert cursor.take(SEQUENCE, "it").rest() == b"x" * size
        assert cursor.rest() == b"tail" and not cursor.done
    # an element is bounded by its container, not by the end of the data
    outer = _cms._Cursor(der(SEQUENCE, b"\x04\x05ab") + b"cde").take(SEQUENCE, "outer")
    refused(CmsError, "past the end of its container", lambda: outer.take(OCTET_STRING, "inner"))


def test_ber_and_pem_forms_of_a_genuine_seal_are_refused() -> None:
    """The same CMS value in another encoding: DER has exactly one."""
    seal_file = make_seal()
    inner = seal_file[4:]                                       # past 30 82 xx xx
    assert seal_file[:2] == b"\x30\x82"
    refused(CmsError, "indefinite", lambda: check(b"\x30\x80" + inner + b"\x00\x00"))
    refused(CmsError, "not minimal", lambda: check(b"\x30\x83\x00" + seal_file[2:]))
    refused(CmsError, "has tag 0x2d", lambda: check(
        b"-----BEGIN PKCS7-----\n" + seal_file.hex().encode()))


def test_size_caps_on_a_seal() -> None:
    def padded(size: int) -> bytes:
        filler = 14000 + size - len(make_seal(KEYS, unsigned=der(0xA1, bytes(14000))))
        seal_file = make_seal(KEYS, unsigned=der(0xA1, bytes(filler)))
        assert len(seal_file) == size
        return seal_file

    at_the_cap = padded(_cms.MAX_SEAL_BYTES)                # room for a time-stamp, or anything
    check(at_the_cap, KEYS)
    assert _chain(keys_seal=at_the_cap, seal_anchors=(A.anchor,)) == _chain()
    oversized = padded(_cms.MAX_SEAL_BYTES + 1)
    refused(CmsError, "over 16384 bytes", lambda: check(oversized, KEYS))
    refused(NodeListMalformed, "over the 16384 cap", lambda: _chain(keys_seal=oversized))


# ======================================================================================
# fuzzing: the same answer, or a typed error
# ======================================================================================
FUZZ = settings(max_examples=250, deadline=None, database=None, derandomize=True,
                suppress_health_check=[HealthCheck.too_slow])


def _verdict(seal_file: bytes, document: bytes, pin: _cms.SealCertificate) -> bool:
    """True if accepted; False on one of the two errors a bad seal may raise. Anything else,
    such as an IndexError, is not caught and fails the test."""
    try:
        check(seal_file, document, pin)
    except NodeListError as exc:
        assert type(exc) in (CmsError, NodeListSignatureError)
        return False
    return True


def test_every_prefix_of_the_live_seal_is_refused() -> None:
    for n in range(len(SEAL)):
        with pytest.raises(CmsError):
            _cms.read_seal(SEAL[:n])
        with pytest.raises(CmsError):
            _cms.read_seal(SEAL[n + 1:])                                  # and every suffix


def test_every_flipped_bit_of_the_live_seal_is_refused_outside_the_embedded_certificate() -> None:
    start = SEAL.index(SEAL_CERT_DER)
    embedded = range(start, start + len(SEAL_CERT_DER))
    accepted = set()
    for index in range(len(SEAL)):
        # one bit per byte inside the certificate, which nothing reads; all eight elsewhere
        for bit in ((index % 8,) if index in embedded else range(8)):
            mutated = bytearray(SEAL)
            mutated[index] ^= 1 << bit
            if _verdict(bytes(mutated), KEYS, PIN):
                accepted.add(index)
    assert accepted == set(embedded)


@FUZZ
@given(st.binary(max_size=300) | st.binary(max_size=300).map(lambda b: der(
    SEQUENCE, SIGNED_DATA, der(0xA0, der(SEQUENCE, VERSION_1, b)))))
def test_fuzz_the_reader_on_arbitrary_bytes(data: bytes) -> None:
    assert _verdict(data, KEYS, PIN) is False


_ops = st.lists(st.tuples(st.sampled_from(["flip", "insert", "delete", "truncate", "repeat"]),
                          st.integers(min_value=0, max_value=10 ** 6),
                          st.integers(min_value=0, max_value=255)), min_size=1, max_size=4)


def _apply(data: bytes, ops: list[tuple[str, int, int]]) -> bytes:
    out = bytearray(data)
    for op, index, value in ops:
        if not out:
            break
        i = index % len(out)
        if op == "flip":
            out[i] ^= 1 << (value % 8)
        elif op == "insert":
            out.insert(i, value)
        elif op == "delete":
            del out[i]
        elif op == "repeat":
            out[i:i] = out[i:i + value]
        else:
            del out[i:]
    return bytes(out)


@FUZZ
@given(_ops)
def test_fuzz_a_mutated_live_seal_never_authenticates_another_document(
        ops: list[tuple[str, int, int]]) -> None:
    mutated = _apply(SEAL, ops)
    _verdict(mutated, KEYS, PIN)                                 # typed, whatever the answer
    assert _verdict(mutated, KEYS + b" ", PIN) is False


@FUZZ
@given(_ops)
def test_fuzz_mutated_attributes_that_are_genuinely_signed(
        ops: list[tuple[str, int, int]]) -> None:
    """The parser behind the signature: only the holder of a pinned key can reach it, and even
    then an accepted seal names this document and this certificate."""
    content = _apply(b"".join(attributes()), ops)
    if _verdict(make_seal(attrs=[content]), DOC, A.pin):
        assert RIGHT in content and hashlib.sha256(A.der).digest() in content
    assert _verdict(make_seal(attrs=[content]), DOC + b" ", A.pin) is False


_tree = st.recursive(
    st.tuples(st.sampled_from([INTEGER, OCTET_STRING, NULL, OID, UTC_TIME, 0xA0, 0xA1]),
              st.binary(max_size=12)).map(lambda t: der(*t)),
    lambda kids: st.tuples(st.sampled_from([SEQUENCE, SET, 0xA0, 0xA1]),
                           st.lists(kids, max_size=5)).map(lambda t: der(t[0], *t[1])),
    max_leaves=25)


@FUZZ
@given(_tree, st.sampled_from([
    "digests", "encapsulated", "certificates", "revocation", "signer_version", "sid",
    "signer_digest", "signed_attrs", "signature_algorithm", "unsigned", "version"]))
def test_fuzz_well_formed_der_in_the_wrong_place(element: bytes, where: str) -> None:
    accepted = _verdict(make_seal(**{where: element}), DOC, A.pin)
    # only the two containers nothing reads may hold something else and still pass
    assert not accepted or where in ("certificates", "unsigned"), (where, element.hex())


@pytest.mark.filterwarnings("ignore:Parsed a serial number")     # one that is not positive
@FUZZ
@given(_ops)
def test_fuzz_a_pinned_certificate_is_a_config_error_or_an_anchor(
        ops: list[tuple[str, int, int]]) -> None:
    mutated = _apply(A.der, ops)
    try:
        anchor = SealAnchor(mutated)
    except NodeListConfigError:
        return
    assert anchor.sha256 == hashlib.sha256(mutated).hexdigest()
    if mutated != A.der:                              # another certificate is another pin
        with pytest.raises(NodeListError):
            _chain(seal_anchors=(anchor,), keys_seal=make_seal(KEYS, A))


def test_the_recorded_key_lists_say_what_the_seal_was_for() -> None:
    """The sealed document names no environment and no purpose, only a version: what keeps a
    key list of a test deployment out is that it would have to be sealed with the pinned key
    (ADR-0009). Fails, as a reminder to use it, if the publisher adds such a member."""
    for raw, version in ((KEYS_V2, 2), (KEYS, 3)):
        document = json.loads(raw)
        assert sorted(document) == ["keys", "threshold", "version"]
        assert document["version"] == version
