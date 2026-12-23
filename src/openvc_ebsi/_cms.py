"""openvc_ebsi._cms — the minimal CMS reader behind the key list's qualified seal.

Private. Europeum seals ``trusted-keys.json`` with a qualified electronic seal,
``trusted-keys.p7s`` (ADR-0009, open question 7). This module reads the one profile that seal
uses. What is outside it is a :class:`CmsError`, except for what is listed below as ignored: it
never guesses. ``cryptography`` does the RSA arithmetic and loads the *pinned* certificate; as
of version 51 it can write, decrypt and list the certificates of a PKCS #7 message, but it has
no function that verifies one.

**Profile.** One DER ``ContentInfo`` holding a CMS ``SignedData`` (RFC 5652) at the CAdES
baseline level B-B (ETSI EN 319 122-1 clause 6.3): version 1; detached, so the content type is
id-data and there is no content; one digest algorithm, SHA-256 (parameters absent or NULL: RFC
5754 section 2 requires accepting both); the certificates field present; no revocation
information; exactly one version 1 ``SignerInfo``, identified by issuer and serial number
(compared octet by octet), with SHA-256, signed attributes, and RSA PKCS #1 v1.5
(``rsaEncryption`` with NULL parameters). Another digest or signature algorithm, RSA-PSS
included, is refused: the algorithm fields are not covered by the signature, so there is
nothing to negotiate. So is a seal that CMS allows and this profile does not use, such as one
with a second signer or one extended with revocation data (CAdES B-LT, B-LTA).

**What the verdict rests on**, in this order (:func:`verify`):

1. the RSA signature over the signed attributes, with the key of the **pinned** certificate.
   The seal's own copy of the certificate is never read. The bytes checked are the received
   ones with the ``[0]`` tag replaced by ``SET OF`` (RFC 5652 section 5.4);
2. only then are the attributes parsed: content-type (id-data), message-digest (the SHA-256 of
   the document), signing-time and signing-certificate-v2 (the SHA-256 of the pinned
   certificate; RFC 5035 section 5.4.1 makes a mismatch an invalid signature), each exactly
   once with exactly one value.

**What it reads, and what it ignores.**

* The embedded certificates and the unsigned attributes (where a CAdES B-T time-stamp would
  go) are not covered by the signature. They are stepped over, never read and never trusted;
  anyone can edit them, and doing so changes nothing.
* A signed attribute of any other type is authentic but not understood: its frame is checked
  and its value ignored. The live seal carries one, S/MIME Capabilities.
* A sealer that breaks a rule of CMS inside the signed attributes without changing what they
  say (their order in the set, a GeneralizedTime where a UTCTime was due) is not refused: the
  octets are its own.
* The signing time is the sealer's own claim: its shape is checked, its value is not used.
* Inside signing-certificate-v2, only the first certificate hash is used.

**What it does not do.** No certification path, no revocation check, no EU Trusted List and no
qualified-status check: the pin replaces all of them, and the caller applies the pinned
certificate's validity period. Nor can it tell a seal from a signature the same key made
WITHOUT signed attributes over a file that is itself an encoded set of attributes: CMS signs
both the same way (RFC 5652 section 5.4). CAdES requires the signed attributes, so that takes a
sealer that leaves them out and signs a file somebody else chose.

Every size and count is capped, so the work is bounded by the caps, not by the input.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from openvc_ebsi.errors import CmsError, NodeListSignatureError

# ---- bounds (every one is a fail-closed cap; the live seal is far under each) -----------
MAX_SEAL_BYTES = 16384          # a .p7s file; the live one is 2812 bytes, without a time-stamp
MAX_CERTIFICATE_BYTES = 16384   # a pinned certificate; the live one is 1607 bytes
MAX_PEM_BYTES = 65536           # the same as text, with whatever a tool printed around it
MAX_ATTRIBUTES = 32             # signed attributes; the live seal has 5
_RSA_BITS = range(2048, 8193)   # a pinned key; the live one is RSA-4096

# ---- the DER tags the profile uses ------------------------------------------------------
_INTEGER, _OCTET_STRING, _OID = 0x02, 0x04, 0x06
_UTC_TIME, _GENERALIZED_TIME = 0x17, 0x18
_SEQUENCE, _SET = 0x30, 0x31
_CONTEXT_0, _CONTEXT_1 = 0xA0, 0xA1             # constructed, context-specific

# ---- object identifiers, as the content octets of their DER encoding --------------------
_ID_DATA = bytes.fromhex("2a864886f70d010701")                 # 1.2.840.113549.1.7.1
_ID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")          # 1.2.840.113549.1.7.2
_SHA256 = bytes.fromhex("608648016503040201")                  # 2.16.840.1.101.3.4.2.1
_RSA_ENCRYPTION = bytes.fromhex("2a864886f70d010101")          # 1.2.840.113549.1.1.1
_RSA_KEY = "1.2.840.113549.1.1.1"               # the same: the key type of a certificate
_CONTENT_TYPE = bytes.fromhex("2a864886f70d010903")            # 1.2.840.113549.1.9.3
_MESSAGE_DIGEST = bytes.fromhex("2a864886f70d010904")          # 1.2.840.113549.1.9.4
_SIGNING_TIME = bytes.fromhex("2a864886f70d010905")            # 1.2.840.113549.1.9.5
_SIGNING_CERTIFICATE_V2 = bytes.fromhex("2a864886f70d010910022f")   # ...1.9.16.2.47
_NULL_PARAMETERS = b"\x05\x00"
_TIME_SHAPE = {_UTC_TIME: re.compile(rb"[0-9]{12}Z"),          # RFC 5652 section 11.3
               _GENERALIZED_TIME: re.compile(rb"[0-9]{14}Z")}


@dataclass(frozen=True)
class SealCertificate:
    """A pinned certificate, as :func:`verify` needs it. ``signer`` is its issuer and serial
    number encoded the way a ``SignerInfo`` names a certificate."""
    der: bytes
    signer: bytes
    not_before: datetime
    not_after: datetime
    key: rsa.RSAPublicKey = field(compare=False, repr=False)


@dataclass(frozen=True)
class Seal:
    """A parsed but UNAUTHENTICATED seal. ``signer`` (issuer and serial number) only says which
    pinned certificate to try; ``signed_attributes`` are the exact bytes the signature covers."""
    signer: bytes
    signed_attributes: bytes
    signature: bytes


def _fail(message: str) -> CmsError:
    return CmsError(message)


# ---- DER ---------------------------------------------------------------------------------
class _Cursor:
    """The DER elements in ``data[pos:end]``, read one after another. Definite, minimal
    lengths and one-octet tags only; an element never reaches past its container."""

    __slots__ = ("_data", "_pos", "_end")

    def __init__(self, data: bytes, pos: int = 0, end: int | None = None) -> None:
        self._data = data
        self._pos = pos
        self._end = len(data) if end is None else end

    @property
    def done(self) -> bool:
        return self._pos >= self._end

    def next_is(self, tag: int) -> bool:
        return not self.done and self._data[self._pos] == tag

    def rest(self) -> bytes:
        """Every octet not read yet, as it is."""
        return self._data[self._pos:self._end]

    def close(self, what: str) -> None:
        if not self.done:
            raise _fail(f"{what} has more elements than the profile allows")

    def take(self, tag: int, what: str) -> _Cursor:
        """Step over the next element, which must have this *tag*, and return its content."""
        data, pos, end = self._data, self._pos, self._end
        if end - pos < 2:
            raise _fail(f"{what} is missing or cut short")
        if data[pos] != tag:           # a multi-octet tag is never one of the profile's
            raise _fail(f"{what} has tag 0x{data[pos]:02x}, not 0x{tag:02x}")
        length, start = data[pos + 1], pos + 2
        if length >= 0x80:
            width = length & 0x7F
            if not 1 <= width <= 4:
                raise _fail(f"{what} has an indefinite or oversized length")
            if width > end - start:
                raise _fail(f"{what} is cut short")
            length = int.from_bytes(data[start:start + width], "big")
            if length < 0x80 or data[start] == 0:
                raise _fail(f"{what} has a length that is not minimal")
            start += width
        if length > end - start:
            raise _fail(f"{what} runs past the end of its container")
        self._pos = start + length
        return _Cursor(data, start, start + length)

    def element(self, tag: int, what: str) -> bytes:
        """Like :meth:`take`, but the whole encoding, tag and length included."""
        start = self._pos
        self.take(tag, what)
        return self._data[start:self._pos]


def _algorithm(cursor: _Cursor, what: str) -> tuple[bytes, bytes]:
    """An ``AlgorithmIdentifier``: its OID and whatever encoding follows it."""
    algorithm = cursor.take(_SEQUENCE, what)
    return algorithm.take(_OID, f"{what} identifier").rest(), algorithm.rest()


def _require_sha256(cursor: _Cursor, what: str) -> None:
    oid, parameters = _algorithm(cursor, what)
    if oid != _SHA256 or parameters not in (b"", _NULL_PARAMETERS):
        raise _fail(f"{what} is not SHA-256")


def _require_version_1(cursor: _Cursor, what: str) -> None:
    if cursor.take(_INTEGER, f"{what} version").rest() != b"\x01":
        raise _fail(f"{what} version is not 1")


# ---- the seal ----------------------------------------------------------------------------
def read_seal(data: bytes) -> Seal:
    """Parse the bytes of a ``.p7s`` file. Nothing in the result is authenticated."""
    if len(data) > MAX_SEAL_BYTES:
        raise _fail(f"a seal over {MAX_SEAL_BYTES} bytes")
    top = _Cursor(data)
    info = top.take(_SEQUENCE, "the ContentInfo")
    top.close("the seal file")
    if info.take(_OID, "the content type").rest() != _ID_SIGNED_DATA:
        raise _fail("the seal is not CMS signed-data")
    content = info.take(_CONTEXT_0, "the content")
    info.close("the ContentInfo")
    signed = content.take(_SEQUENCE, "the SignedData")
    content.close("the content")

    _require_version_1(signed, "SignedData")
    digests = signed.take(_SET, "digestAlgorithms")
    _require_sha256(digests, "the digest algorithm")
    digests.close("digestAlgorithms")
    encapsulated = signed.take(_SEQUENCE, "encapContentInfo")
    if encapsulated.take(_OID, "the sealed content type").rest() != _ID_DATA:
        raise _fail("the sealed content type is not id-data")
    if not encapsulated.done:
        raise _fail("the seal carries content: only a detached seal is accepted")
    signed.take(_CONTEXT_0, "certificates")       # stepped over: never read, never trusted
    signers = signed.take(_SET, "signerInfos")
    signed.close("SignedData")

    signer = signers.take(_SEQUENCE, "the SignerInfo")
    signers.close("signerInfos")                  # exactly one signer
    _require_version_1(signer, "SignerInfo")
    identifier = signer.take(_SEQUENCE, "the signer identifier").rest()
    _require_sha256(signer, "the signer's digest algorithm")
    attributes = signer.element(_CONTEXT_0, "signedAttrs")
    if _algorithm(signer, "the signature algorithm") != (_RSA_ENCRYPTION, _NULL_PARAMETERS):
        raise _fail("the signature algorithm is not RSA PKCS #1 v1.5 (rsaEncryption, NULL)")
    signature = signer.take(_OCTET_STRING, "the signature").rest()
    if signer.next_is(_CONTEXT_1):
        signer.take(_CONTEXT_1, "unsignedAttrs")  # stepped over, like the certificates
    signer.close("the SignerInfo")
    # RFC 5652 section 5.4: what is signed carries the SET OF tag, not the [0] on the wire
    return Seal(identifier, bytes([_SET]) + attributes[1:], signature)


def _attribute_values(encoded: bytes) -> dict[bytes, _Cursor]:
    """The signed attributes, by type: the content of each one's ``SET OF`` values."""
    attributes = _Cursor(encoded).take(_SET, "signedAttrs")
    found: dict[bytes, _Cursor] = {}
    while not attributes.done:
        if len(found) >= MAX_ATTRIBUTES:
            raise _fail(f"more than {MAX_ATTRIBUTES} signed attributes")
        attribute = attributes.take(_SEQUENCE, "a signed attribute")
        kind = attribute.take(_OID, "a signed attribute's type").rest()
        values = attribute.take(_SET, "a signed attribute's values")
        attribute.close("a signed attribute")
        if kind in found:
            raise _fail("a signed attribute is repeated")
        found[kind] = values
    return found


def _values_of(found: dict[bytes, _Cursor], kind: bytes, what: str) -> _Cursor:
    values = found.get(kind)
    if values is None:
        raise _fail(f"the seal has no signed {what} attribute")
    return values


def _check_signing_time(values: _Cursor) -> None:
    for tag, shape in _TIME_SHAPE.items():
        if values.next_is(tag):
            if shape.fullmatch(values.take(tag, "the signing time").rest()) is None:
                raise _fail("the signing time is not a UTC time with seconds")
            return
    raise _fail("the signing time is neither a UTCTime nor a GeneralizedTime")


def _signing_certificate_hash(values: _Cursor) -> bytes:
    """The hash in the first ``ESSCertIDv2`` (RFC 5035 section 4), which names the certificate
    the seal was made with. Its issuer and serial, any further certificate and any policy are
    framed and ignored: the hash alone identifies the certificate."""
    attribute = values.take(_SEQUENCE, "signing-certificate-v2")
    certificates = attribute.take(_SEQUENCE, "the signing certificates")
    first = certificates.take(_SEQUENCE, "the signing certificate identifier")
    if first.next_is(_SEQUENCE):                  # absent means SHA-256, the default
        _require_sha256(first, "the signing certificate's hash algorithm")
    digest = first.take(_OCTET_STRING, "the signing certificate hash").rest()
    if not first.done:
        first.take(_SEQUENCE, "the signing certificate's issuer and serial")
    first.close("the signing certificate identifier")
    while not certificates.done:
        certificates.take(_SEQUENCE, "a further certificate identifier")
    if not attribute.done:
        attribute.take(_SEQUENCE, "the signing certificate policies")
    attribute.close("signing-certificate-v2")
    return digest


def verify(seal: Seal, document: bytes, certificate: SealCertificate) -> None:
    """Raise unless *seal* was made with *certificate*, a pinned one, over exactly *document*.

    :class:`NodeListSignatureError` when it was not; :class:`CmsError` when the signature is
    genuine but the attributes it covers are outside the profile. The certificate's validity
    period is the caller's check: this function has no clock."""
    try:
        certificate.key.verify(
            seal.signature, seal.signed_attributes, padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature as exc:
        raise NodeListSignatureError(
            "the seal's signature does not verify under the pinned certificate") from exc

    # from here on the attributes are the sealer's own
    found = _attribute_values(seal.signed_attributes)
    content_type = _values_of(found, _CONTENT_TYPE, "content-type")
    if content_type.take(_OID, "the content-type attribute").rest() != _ID_DATA:
        raise _fail("the signed content type is not id-data")
    content_type.close("the content-type attribute")
    signing_time = _values_of(found, _SIGNING_TIME, "signing-time")
    _check_signing_time(signing_time)
    signing_time.close("the signing-time attribute")
    signing_certificate = _values_of(found, _SIGNING_CERTIFICATE_V2, "signing-certificate-v2")
    certificate_hash = _signing_certificate_hash(signing_certificate)
    signing_certificate.close("the signing-certificate-v2 attribute")
    message_digest = _values_of(found, _MESSAGE_DIGEST, "message-digest")
    digest = message_digest.take(_OCTET_STRING, "the message-digest attribute").rest()
    message_digest.close("the message-digest attribute")

    if certificate_hash != hashlib.sha256(certificate.der).digest():
        raise NodeListSignatureError("the seal names another certificate than the pinned one")
    if digest != hashlib.sha256(document).digest():
        raise NodeListSignatureError("the seal is over other bytes than the document given")


# ---- the pinned certificate --------------------------------------------------------------
def certificate_der(certificate: Any) -> bytes:
    """The DER bytes of a certificate given as PEM (text or bytes, holding that certificate and
    no other block) or as DER bytes, which are returned as they are for
    :func:`read_certificate` to judge."""
    if not isinstance(certificate, (str, bytes, bytearray)):
        raise _fail("a certificate must be PEM text, or PEM or DER bytes")
    if len(certificate) > MAX_PEM_BYTES:
        raise _fail(f"a certificate over {MAX_PEM_BYTES} bytes")
    raw = (certificate.encode("ascii", "replace") if isinstance(certificate, str)
           else bytes(certificate))
    # 0x30 and a length of 128 or more: DER, whatever PEM text an extension of it may hold
    if raw[:1] == b"\x30" and raw[1:2] >= b"\x80":
        return raw
    if raw.count(b"-----BEGIN") != 1:
        raise _fail("a certificate must be DER bytes, or PEM text with exactly one block")
    try:
        return x509.load_pem_x509_certificate(raw).public_bytes(Encoding.DER)
    except Exception as exc:         # not only ValueError: x509.InvalidVersion is not one
        raise _fail("not a PEM X.509 certificate") from exc


def read_certificate(der: bytes) -> SealCertificate:
    """Load a certificate to pin. The caller vouches for it: nothing about its issuer, its
    extensions or its signature is judged here, only that its key fits the profile."""
    if type(der) is not bytes or len(der) > MAX_CERTIFICATE_BYTES:
        raise _fail(f"a certificate must be DER bytes, at most {MAX_CERTIFICATE_BYTES}")
    try:
        certificate = x509.load_der_x509_certificate(der)
        key = certificate.public_key()
        key_type = certificate.public_key_algorithm_oid.dotted_string
        not_before = certificate.not_valid_before_utc
        not_after = certificate.not_valid_after_utc
        encoded = certificate.tbs_certificate_bytes
    except Exception as exc:         # as above
        raise _fail("not a DER X.509 certificate with a supported key") from exc
    # a key for RSASSA-PSS alone (another key_type) cannot make a seal of this profile
    if (not isinstance(key, rsa.RSAPublicKey) or key_type != _RSA_KEY
            or key.key_size not in _RSA_BITS):
        raise _fail(f"the certificate's key is not RSA of {_RSA_BITS[0]} to {_RSA_BITS[-1]} bits")
    # RFC 8017 section 3.1. With an exponent of 1 anyone can sign, and cryptography 45 to 49
    # load such a key
    exponent = key.public_numbers().e
    if exponent < 3 or exponent % 2 == 0:
        raise _fail("the certificate's RSA key has an exponent that is even or below 3")
    # the exact octets of the issuer and the serial number, to compare with a SignerInfo's
    fields = _Cursor(encoded).take(_SEQUENCE, "the TBSCertificate")
    if fields.next_is(_CONTEXT_0):
        fields.take(_CONTEXT_0, "the certificate version")
    serial = fields.element(_INTEGER, "the serial number")
    fields.take(_SEQUENCE, "the certificate's signature algorithm")
    issuer = fields.element(_SEQUENCE, "the issuer")
    return SealCertificate(der, issuer + serial, not_before, not_after, key)
