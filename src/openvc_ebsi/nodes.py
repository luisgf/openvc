"""openvc_ebsi.nodes — verify the EBSI Trusted Nodes List (TNL), offline.

EBSI no longer publishes a host to call: a client picks a *node* from a signed JSON list
(``https://tnl.ebsi.eu``, source ``gitlab.com/europeum/public/trusted-nodes-list``).
:func:`verify_node_list` takes the four byte strings EBSI serves and either returns the
nodes of ONE environment as validated origins or raises a typed
:class:`~openvc_ebsi.errors.NodeListError`. It is a pure function: it reads no clock
(``now`` is a required argument), opens no socket, and keeps nothing (ADR-0007, ADR-0009).

The chain it checks::

    seal anchors (Europeum's seal certificates; pinned in the wheel, overridable)
       | one made trusted-keys.p7s          over  trusted-keys.json   (custodians, threshold)
       v
    custodians   (at least ``threshold`` distinct primary keys must sign, with OpenPGP)
       | sign tnl.json.sig                  over  tnl.json            (nodes per environment)
       v
    VerifiedNodeList

**Authenticated before parsed.** The only bytes read before a signature is checked are the
seal (16 KiB cap) and the detached-signature file (4 KiB cap). ``trusted-keys.json`` is
parsed after its seal verifies; the custodian key blocks inside it after that; ``tnl.json``
only once the threshold of custodians has signed it.

**What it gives, and what it does not.** The list authenticates the *operator* of each
node, not the content a node serves (ADR-0009 D7), and the chain's real root is the pinned
seal certificate. It is pinned whole: its issuer, the EU Trusted Lists and its revocation
status are not consulted, so a revoked seal certificate is refused only once the pin is gone,
and every pin stops working on its certificate's own expiry date. **Persistence is the
caller's**: :class:`Accepted` pairs for the list and the key list are required arguments, but
``None`` ("first run") is always passable, so what bounds a caller that persists nothing is
the two shipped floors (:data:`LIST_VERSION_FLOOR`, :data:`KEYS_VERSION_FLOOR`, raised at
each release), the optional ``max_age`` and ``min_threshold``. After you decide to accept a
result, store its ``accepted_list`` and ``accepted_keys`` and pass them back next time.

It imports nothing that needs the ``ebsi`` extra (no ``httpx``).
"""
from __future__ import annotations

import hashlib
import re
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from openvc import _json
from openvc.proof._verify_common import safe_repr, utc_instant
from openvc_ebsi import _cms, _openpgp
from openvc_ebsi._message import bounded_text, url_repr
from openvc_ebsi.errors import (
    CmsError,
    NodeListConfigError,
    NodeListEnvironmentMissing,
    NodeListExpired,
    NodeListMalformed,
    NodeListNotYetValid,
    NodeListRollback,
    NodeListSealExpired,
    NodeListSealNotYetValid,
    NodeListSignatureError,
    NodeListStale,
    NodeListThresholdError,
    OpenPgpError,
)

__all__ = [
    "Accepted", "Anchor", "DEFAULT_MIN_THRESHOLD", "EUROPEUM_KEY_LIST_ANCHOR",
    "EUROPEUM_SEAL_ANCHORS", "KEYS_VERSION_FLOOR", "LIST_VERSION_FLOOR", "Node",
    "SealAnchor", "VerifiedNodeList", "check_node_origin", "verify_node_list",
]

# ---- shipped constants (raised at each release; see the wiki) -----------------------------
#: The lowest ``tnl.json`` ``version`` accepted. A floor can only reject, so it must never
#: exceed a version EBSI has published: 5 is the newest on 2026-12-23.
LIST_VERSION_FLOOR = 5
#: The lowest ``trusted-keys.json`` ``version`` accepted: 3 is the newest on 2026-12-23.
#: Version 1, the only one Europeum signed with OpenPGP, is below it.
KEYS_VERSION_FLOOR = 3
#: ``min_threshold`` when the caller passes none: the live value, so a key list that lowers
#: the threshold to 1 fails closed until the caller says that is intended.
DEFAULT_MIN_THRESHOLD = 2

# ---- bounds ------------------------------------------------------------------------------
MAX_LIST_BYTES = 262144     # tnl.json; the live file is 7329 bytes
MAX_KEYS_BYTES = 65536      # trusted-keys.json; the live file is 2410 bytes
MAX_CUSTODIANS = 16         # the live list has 3
MAX_NODES = 512             # nodes in the whole list; the live list has 47
MAX_SEAL_ANCHORS = 8        # pinned seal certificates; the wheel ships 1
MAX_VERSION = 2 ** 63 - 1   # a version above this is refused as malformed
_SKEW = timedelta(seconds=300)          # the publisher's 5 minutes of clock skew
_MAX_VALIDITY = timedelta(days=90)      # expires is at most 90 days after issued

_ENVIRONMENTS = ("pilot", "preprod", "prod")
_PREFIX = {
    "pilot": "https://api-pilot.ebsi.",
    "preprod": "https://api-preprod.ebsi.",
    "prod": "https://api.ebsi.",
}
# fullmatch with explicit ASCII classes: Python's ``$`` accepts a trailing newline and
# ``\d`` matches other scripts' digits
_URL = re.compile(r"https://[a-z0-9.-]+")
_COUNTRY = re.compile(r"[A-Z]{2}")
_INSTANT = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")
_FINGERPRINT = re.compile(r"[0-9A-F]{40}")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
# ECMAScript ``\s`` and the characters ``.`` refuses, measured with node 26 over every code
# point: the publisher's schema pattern for ``organisation`` is ``^\S(.*\S)?$``
_ECMA_SPACE = frozenset(
    "\t\n\v\f\r \N{NO-BREAK SPACE}\N{OGHAM SPACE MARK}"
    "\N{EN QUAD}\N{EM QUAD}\N{EN SPACE}\N{EM SPACE}\N{THREE-PER-EM SPACE}"
    "\N{FOUR-PER-EM SPACE}\N{SIX-PER-EM SPACE}\N{FIGURE SPACE}\N{PUNCTUATION SPACE}"
    "\N{THIN SPACE}\N{HAIR SPACE}\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}"
    "\N{NARROW NO-BREAK SPACE}\N{MEDIUM MATHEMATICAL SPACE}\N{IDEOGRAPHIC SPACE}"
    "\N{ZERO WIDTH NO-BREAK SPACE}")
_ECMA_LINE_TERMINATORS = frozenset("\n\r\N{LINE SEPARATOR}\N{PARAGRAPH SEPARATOR}")


# ---- the caller-facing types ---------------------------------------------------------------
@dataclass(frozen=True)
class Accepted:
    """What the caller persisted when it last accepted a document: its ``version`` and the
    SHA-256 (64 lower-case hex characters) of the exact bytes. The publisher's rule is
    "higher version, or the same version only if the bytes are identical", which needs both."""
    version: int
    sha256: str

    def __post_init__(self) -> None:
        _accepted_pair(self, "Accepted")


@dataclass(frozen=True, repr=False)
class SealAnchor:
    """A certificate the key list may be sealed with. The whole certificate is pinned, as its
    DER bytes: only a seal made with its key, and naming it, is accepted, whatever certificate
    the seal carries. Build one with :meth:`from_certificate` from a certificate you obtained
    and checked out of band; never download it at runtime.

    The certificate's key must be a valid RSA key of 2048 to 8192 bits, not one restricted to
    RSASSA-PSS. Nothing else about it is judged, because pinning it is the caller's decision,
    but its validity period is enforced at every verification, so watch :attr:`not_after` and
    pin the successor before that date."""
    certificate: bytes

    def __post_init__(self) -> None:
        _seal_certificate(self)

    @classmethod
    def from_certificate(cls, certificate: str | bytes) -> SealAnchor:
        """The anchor in an X.509 certificate: PEM (text or bytes, holding that certificate and
        no other block) or DER bytes."""
        try:
            return cls(_cms.certificate_der(certificate))
        except CmsError as exc:
            raise NodeListConfigError(f"the seal certificate cannot be read: {exc}") from exc

    @property
    def sha256(self) -> str:
        """The certificate's SHA-256 fingerprint: 64 lower-case hex characters."""
        return hashlib.sha256(self.certificate).hexdigest()

    @property
    def not_before(self) -> datetime:
        """The start of the certificate's validity period (aware UTC)."""
        return _seal_certificate(self).not_before

    @property
    def not_after(self) -> datetime:
        """The end of the certificate's validity period (aware UTC). At and after this instant
        a seal made with it is refused."""
        return _seal_certificate(self).not_after

    def __repr__(self) -> str:
        return f"SealAnchor(sha256={self.sha256!r})"


@dataclass(frozen=True)
class Anchor:
    """**Deprecated**, removed at the next MAJOR release: use :class:`SealAnchor`. The OpenPGP
    key of a key list signed the way Europeum signed version 1, for ``anchor=`` with
    ``keys_sig=``: a primary key's v4 ``fingerprint`` (40 upper-case hex characters), its
    ``curve`` (``"P-256"``) and its ``public_point`` (65 bytes, SEC1 uncompressed). Build one
    from a key block you obtained out of band with :meth:`from_public_key_block`, which
    recomputes the fingerprint; never download it at runtime."""
    fingerprint: str
    curve: str
    public_point: bytes

    def __post_init__(self) -> None:
        _anchor_key(self)

    @classmethod
    def from_public_key_block(cls, block: str | bytes) -> Anchor:
        """The anchor in an ASCII-armored OpenPGP public key block (a ``keylist-key.asc``
        you pinned). The fingerprint is recomputed from the key material."""
        try:
            text = block.decode("ascii") if isinstance(block, (bytes, bytearray)) else block
            key = _openpgp.read_public_key_block(text)
        except (UnicodeDecodeError, OpenPgpError) as exc:
            raise NodeListConfigError(f"the anchor key block cannot be read: {exc}") from exc
        return cls(key.fingerprint, key.curve, key.point)


@dataclass(frozen=True)
class Node:
    """One approved node: its bare ``origin`` (``https://host``), the lower-case ``host``,
    and the operator's ISO 3166-1 alpha-2 ``country`` and ``organisation``."""
    origin: str
    host: str
    country: str
    organisation: str


@dataclass(frozen=True)
class VerifiedNodeList:
    """A verified list, bound to the ONE requested ``environment``.

    ``version``, ``issued`` and ``expires`` (aware UTC) are the list's; ``keys_version`` is
    the ``keysVersion`` it names; ``nodes`` are in list order. ``accepted_list`` and
    ``accepted_keys`` are the pairs to persist once the caller decides to accept this
    result (``accepted_keys.version`` is the key list's own version)."""
    environment: str
    version: int
    keys_version: int
    issued: datetime
    expires: datetime
    nodes: tuple[Node, ...]
    accepted_list: Accepted
    accepted_keys: Accepted

    @property
    def hosts(self) -> frozenset[str]:
        """The lower-case hosts, the form ``EbsiHttpClient(allowed_hosts=...)`` takes."""
        return frozenset(node.host for node in self.nodes)


# ---- argument checks ---------------------------------------------------------------------
def _accepted_pair(value: Any, name: str) -> tuple[int, str]:
    version, digest = value.version, value.sha256            # read once
    if type(version) is not int or not 1 <= version <= MAX_VERSION:
        raise NodeListConfigError(
            f"{name}.version must be an int of at least 1, not {safe_repr(version)}")
    if type(digest) is not str or _SHA256_HEX.fullmatch(digest) is None:
        raise NodeListConfigError(
            f"{name}.sha256 must be 64 lower-case hex characters, not {safe_repr(digest)}")
    return version, digest


def _accepted(value: Any, name: str) -> tuple[int, str] | None:
    if value is None:
        return None
    if not isinstance(value, Accepted):
        raise NodeListConfigError(
            f"{name} must be an Accepted pair or None, not {safe_repr(value)}")
    return _accepted_pair(value, name)


def _anchor_key(anchor: Any) -> _openpgp.PublicKey:
    if not isinstance(anchor, Anchor):
        raise NodeListConfigError(f"anchor must be an Anchor, not {safe_repr(anchor)}")
    fingerprint, curve, point = anchor.fingerprint, anchor.curve, anchor.public_point
    if type(fingerprint) is not str or _FINGERPRINT.fullmatch(fingerprint) is None:
        raise NodeListConfigError("anchor.fingerprint must be 40 upper-case hex characters")
    try:
        return _openpgp.make_public_key(curve, point, fingerprint)
    except OpenPgpError as exc:
        raise NodeListConfigError(f"anchor is malformed: {exc}") from exc


def _seal_certificate(anchor: Any) -> _cms.SealCertificate:
    if not isinstance(anchor, SealAnchor):
        raise NodeListConfigError(
            f"seal_anchors must hold SealAnchor values, not {safe_repr(anchor)}")
    try:
        return _cms.read_certificate(anchor.certificate)          # read once
    except CmsError as exc:
        raise NodeListConfigError(f"a seal anchor is malformed: {exc}") from exc


def _seal_pins(anchors: Any) -> dict[bytes, _cms.SealCertificate]:
    """The pinned certificates by the issuer and serial number a seal names them with."""
    if type(anchors) not in (tuple, list) or not 1 <= len(anchors) <= MAX_SEAL_ANCHORS:
        raise NodeListConfigError(
            f"seal_anchors must be a tuple or list of 1 to {MAX_SEAL_ANCHORS} SealAnchor values")
    pins: dict[bytes, _cms.SealCertificate] = {}
    for anchor in anchors:
        pin = _seal_certificate(anchor)
        if pins.setdefault(pin.signer, pin).der != pin.der:
            raise NodeListConfigError(
                "seal_anchors holds two certificates with the same issuer and serial number")
    return pins


def _floor(value: Any, name: str) -> int:
    if type(value) is not int or not 1 <= value <= MAX_VERSION:
        raise NodeListConfigError(f"{name} must be an int of at least 1, not {safe_repr(value)}")
    return value


def _snapshot(value: Any, name: str, cap: int) -> bytes:
    """The bytes of *value*, copied once through the buffer protocol: a ``bytes`` subclass
    or a ``bytearray`` that answers differently on each read cannot split what is verified
    from what is parsed and hashed."""
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise NodeListConfigError(f"{name} must be the bytes as served, not {safe_repr(value)}")
    try:
        with memoryview(value) as view:
            if view.ndim != 1 or view.itemsize != 1:
                raise NodeListConfigError(f"{name} must be a flat byte buffer")
            if view.nbytes > cap:
                raise NodeListMalformed(f"{name} is {view.nbytes} bytes, over the {cap} cap")
            return view.tobytes()
    except (TypeError, ValueError) as exc:
        raise NodeListConfigError(f"{name} cannot be read as bytes") from exc


# ---- document checks ---------------------------------------------------------------------
def _load_object(raw: bytes, name: str) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NodeListMalformed(f"{name} is not UTF-8") from exc
    if text.startswith("\N{ZERO WIDTH NO-BREAK SPACE}"):
        raise NodeListMalformed(f"{name} starts with a byte order mark")
    try:
        value = _json.loads(text, reject_ambiguous=True)
    except ValueError as exc:
        raise NodeListMalformed(f"{name} is not acceptable JSON: {exc}") from exc
    if type(value) is not dict:
        raise NodeListMalformed(f"{name} must be a JSON object")
    return value


def _members(obj: dict[str, Any], names: frozenset[str], what: str) -> None:
    if set(obj) != names:
        raise NodeListMalformed(f"{what} must have exactly the members {sorted(names)}")


def _version(value: Any, what: str) -> int:
    if type(value) is not int or not 1 <= value <= MAX_VERSION:
        raise NodeListMalformed(f"{what} must be an integer of at least 1, not {safe_repr(value)}")
    return value


def _instant(value: Any, what: str) -> datetime:
    match = _INSTANT.fullmatch(value) if type(value) is str else None
    if match is None:
        raise NodeListMalformed(
            f"{what} is not a YYYY-MM-DDTHH:MM:SSZ timestamp: {safe_repr(value)}")
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    try:
        return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError as exc:
        raise NodeListMalformed(f"{what} is not a real date and time: {safe_repr(value)}") from exc


def _check_pair(what: str, version: int, digest: str, floor: int,
                last: tuple[int, str] | None) -> None:
    """The publisher's rollback rule: below the floor or lower than the last accepted
    version is a rollback; equal is fine only for the same bytes."""
    if version < floor:
        raise NodeListRollback(f"{what} version {version} is below the shipped floor {floor}")
    if last is not None:
        if version < last[0]:
            raise NodeListRollback(
                f"{what} version {version} is lower than the last accepted {last[0]}")
        if version == last[0] and digest != last[1]:
            raise NodeListRollback(f"{what} version {version} is the last accepted version "
                                   "with different bytes")


def _check_host(host: str, what: str) -> None:
    labels = host.split(".")
    if len(host) > 253 or any(not 1 <= len(label) <= 63 or label[0] == "-" or label[-1] == "-"
                              for label in labels):
        raise NodeListMalformed(f"{bounded_text(what)}: {safe_repr(host)} is not a DNS name")


def check_node_origin(url: Any, environment: str, what: str = "url") -> str:
    """*url* if it is a node origin the list's rules allow for *environment*, else
    :class:`~openvc_ebsi.errors.NodeListMalformed` naming *what*.

    The publisher's rule, in one place: a bare ``https://`` origin (no path, port, query,
    fragment or credentials; lower-case ASCII letters, digits, ``.`` and ``-`` only) whose
    host is a DNS name and which starts with the environment's prefix
    (``https://api-pilot.ebsi.``, ``https://api-preprod.ebsi.``, ``https://api.ebsi.``).
    :func:`verify_node_list` applies it to every node it returns; a client built from a
    :class:`VerifiedNodeList` (which a caller can also build by hand) applies the same function
    again before it turns the nodes into an allow-list, so the two cannot disagree. It does
    not check for duplicates: that is a property of a whole list.

    Raises :class:`~openvc_ebsi.errors.NodeListConfigError` for an *environment* that is not
    one of ``pilot``, ``preprod`` and ``prod``."""
    if type(environment) is not str or environment not in _PREFIX:
        raise NodeListConfigError(
            f"environment must be one of pilot, preprod, prod, not {safe_repr(environment)}")
    if type(url) is not str or _URL.fullmatch(url) is None:
        raise NodeListMalformed(
            f"{bounded_text(what)} is not a bare https origin: {url_repr(url)}")
    if not url.startswith(_PREFIX[environment]):
        raise NodeListMalformed(
            f"{bounded_text(what)} does not start with {_PREFIX[environment]}")
    _check_host(url[len("https://"):], what)
    return url


def _node(entry: Any, environment: str, seen: set[str], what: str) -> Node:
    if type(entry) is not dict:
        raise NodeListMalformed(f"{what} must be a JSON object")
    _members(entry, frozenset({"url", "country", "organisation"}), what)
    url, country, organisation = entry["url"], entry["country"], entry["organisation"]
    check_node_origin(url, environment, f"{what}.url")
    host = url[len("https://"):]
    if url in seen:
        raise NodeListMalformed(f"{what}.url is listed twice: {url_repr(url)}")
    seen.add(url)
    if type(country) is not str or _COUNTRY.fullmatch(country) is None:
        raise NodeListMalformed(f"{what}.country is not two upper-case letters")
    if type(organisation) is not str:
        raise NodeListMalformed(f"{what}.organisation must be a string")
    _json.utf8(organisation, error=NodeListMalformed, what=f"{what}.organisation")
    if (not 1 <= len(organisation) <= 200 or organisation[0] in _ECMA_SPACE
            or organisation[-1] in _ECMA_SPACE
            or not _ECMA_LINE_TERMINATORS.isdisjoint(organisation)):
        raise NodeListMalformed(f"{what}.organisation is empty, over 200 characters, has leading "
                                "or trailing whitespace or contains a line terminator")
    return Node(url, host, country, organisation)


@dataclass(frozen=True)
class _Document:
    version: int
    keys_version: int
    issued: datetime
    expires: datetime
    environments: dict[str, tuple[Node, ...]]


def _parse_list(raw: bytes) -> _Document:
    doc = _load_object(raw, "tnl.json")
    _members(doc, frozenset({"version", "keysVersion", "issued", "expires", "environments"}),
             "tnl.json")
    version = _version(doc["version"], "tnl.json version")
    keys_version = _version(doc["keysVersion"], "tnl.json keysVersion")
    issued = _instant(doc["issued"], "tnl.json issued")
    expires = _instant(doc["expires"], "tnl.json expires")
    if not issued < expires or expires - issued > _MAX_VALIDITY:
        raise NodeListMalformed("tnl.json expires must be after issued and at most 90 days after")
    envs = doc["environments"]
    if type(envs) is not dict or not 1 <= len(envs) <= len(_ENVIRONMENTS) \
            or not set(envs) <= set(_ENVIRONMENTS):
        raise NodeListMalformed("tnl.json environments must hold one to three of "
                                "pilot, preprod and prod, and nothing else")
    seen: set[str] = set()
    total = 0
    parsed: dict[str, tuple[Node, ...]] = {}
    for env in _ENVIRONMENTS:
        if env not in envs:
            continue
        entries = envs[env]
        if type(entries) is not list or not entries:
            raise NodeListMalformed(f"tnl.json environments.{env} must be a non-empty array")
        total += len(entries)
        if total > MAX_NODES:
            raise NodeListMalformed(f"tnl.json lists more than {MAX_NODES} nodes")
        parsed[env] = tuple(_node(entry, env, seen, f"environments.{env}[{i}]")
                            for i, entry in enumerate(entries))
    return _Document(version, keys_version, issued, expires, parsed)


@dataclass(frozen=True)
class _Custodian:
    fingerprint: str
    armor: Any


def _parse_key_list(raw: bytes) -> tuple[int, int, list[_Custodian]]:
    doc = _load_object(raw, "trusted-keys.json")
    _members(doc, frozenset({"version", "threshold", "keys"}), "trusted-keys.json")
    version = _version(doc["version"], "trusted-keys.json version")
    threshold, keys = doc["threshold"], doc["keys"]
    if type(threshold) is not int:
        raise NodeListMalformed(
            f"trusted-keys.json threshold must be an integer, not {safe_repr(threshold)}")
    if type(keys) is not list or not 1 <= len(keys) <= MAX_CUSTODIANS:
        raise NodeListMalformed(
            f"trusted-keys.json keys must be an array of 1 to {MAX_CUSTODIANS} custodians")
    custodians = []
    for i, entry in enumerate(keys):
        if type(entry) is not dict:
            raise NodeListMalformed(f"trusted-keys.json keys[{i}] must be a JSON object")
        _members(entry, frozenset({"fingerprint", "publicKey"}), f"trusted-keys.json keys[{i}]")
        fingerprint = entry["fingerprint"]
        if type(fingerprint) is not str or _FINGERPRINT.fullmatch(fingerprint) is None:
            raise NodeListMalformed(
                f"trusted-keys.json keys[{i}].fingerprint is not 40 upper-case hex characters")
        custodians.append(_Custodian(fingerprint, entry["publicKey"]))
    return version, threshold, custodians


def _read_custodians(custodians: list[_Custodian]) -> dict[str, _openpgp.PublicKey]:
    allowed: dict[str, _openpgp.PublicKey] = {}
    points: set[bytes] = set()
    for i, custodian in enumerate(custodians):
        key = _openpgp.read_public_key_block(custodian.armor)
        if key.fingerprint != custodian.fingerprint:
            raise NodeListMalformed(
                f"trusted-keys.json keys[{i}]: the listed fingerprint is not the key's")
        # the same key listed twice under two creation times would be two fingerprints and
        # one signer: refuse the point as well as the fingerprint
        if key.fingerprint in allowed or key.point in points:
            raise NodeListMalformed(f"trusted-keys.json keys[{i}] repeats a custodian")
        allowed[key.fingerprint] = key
        points.add(key.point)
    return allowed


#: The certificates of Europeum's qualified electronic seal that the wheel pins, the default
#: of ``seal_anchors``. A tuple, so that a successor can ship before the current one expires.
#:
#: The one entry is ``seal-cert.pem`` as ``tnl.ebsi.eu`` served it on 2026-12-23: SHA-256
#: ``1E753EE0BE8AB9B09C78F5BB21D8277FA7119B6BF53482F61663261783DD5A2D``, serial
#: ``57DB01CBFCAA64EE629D135E``, subject EUROPEUM BIPO (``VATBE-1011199165``), RSA-4096, valid
#: from 2026-10-28T13:18:03Z to **2027-10-29T13:18:03Z**. From that instant this pin verifies
#: nothing. ADR-0009 (open questions 2 and 7) records what the fingerprint was checked against,
#: and one published fingerprint that disagrees.
EUROPEUM_SEAL_ANCHORS: tuple[SealAnchor, ...] = (
    SealAnchor.from_certificate("""\
-----BEGIN CERTIFICATE-----
MIIGQzCCBcigAwIBAgIMV9sBy/yqZO5inRNeMAoGCCqGSM49BAMDMH8xCzAJBgNV
BAYTAkJFMRkwFwYDVQQKExBHbG9iYWxTaWduIG52LXNhMTowOAYDVQQDEzFHbG9i
YWxTaWduIEdDQyBFNDUgUXVhbGlmaWVkIFFTQ0QgU2lnbmluZyBDQSAyMDIwMRkw
FwYDVQRhExBOVFJCRS0wNDU5MTM0MjU2MB4XDTI2MTAyODEzMTgwM1oXDTI3MTAy
OTEzMTgwM1owgbUxCzAJBgNVBAYTAkJFMSYwJAYDVQQIDB1Sw6lnaW9uIGRlIEJy
dXhlbGxlcy1DYXBpdGFsZTESMBAGA1UEBxMJRXR0ZXJiZWVrMRYwFAYDVQQKEw1F
VVJPUEVVTSBCSVBPMRYwFAYDVQQDEw1FVVJPUEVVTSBCSVBPMR8wHQYJKoZIhvcN
AQkBFhBpbmZvQGV1cm9wZXVtLmV1MRkwFwYDVQRhExBWQVRCRS0xMDExMTk5MTY1
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAlBOTkhdbrsf1vBY0k2eh
vgJNd/Dk28fxflPLlPGKNkrYmnKGJ+27k7A9s8jOJhyOQIZGX9rbmZdnBK+Ru6sK
3Du4LtxSCvXG7+4f24L1Oq5rksaqB2JyjYhj7sHArqAiHWabXDi9k06YgSIfKtBo
J0ncQinbJwk9JOX6pNh89aRHgRcCVI2SFK5hL8tvzItnH7hzdxr7fuQHBhhI2FGY
Ivmb2w54xippA5OvxLnS/yLDTstQ3YFhRpKHhbHkUx8WeM9pqSSjjIHngMbLLRi0
grJUALUoe9wDeb5zJBvTbp4HdnrIqdaeEIr5ChpA1p++XkXu0oihqvWvU/rvL0FM
fnjm6lagEV+latjtJ/h5Jp3d9wkLfJ+JR60wyWCfdWLJZPQgl37RTqDxr3AhRNJT
EkAatcKiu7zh3ozWG5n6c2vDH/HmOAf08BPRpa+pFq7kzIlLVyRZyBbczLEp9JrJ
hfBr/bygaJN4Mg1DI7Qh8wpNdH2EZYxvuUdulfLonDkncZSm8Ps4kjtvDNUQ7YAG
hZD0FbwegoSG9lLdZoLww4l8BOz5Sc+4Zg2evNOTUbCZkwWQmXdc1jBuDZXOI7pR
aO/+TLbZHL9Fn7B4kx7RQBXKDfU9MRSKI6Q+Ukd7wsEFkxCgpvYhveEHfVlCxHqv
IBlMOKXCuu+ejvTjC+Ir2TUCAwEAAaOCAiYwggIiMA4GA1UdDwEB/wQEAwIGQDCB
owYIKwYBBQUHAQEEgZYwgZMwTgYIKwYBBQUHMAKGQmh0dHA6Ly9zZWN1cmUuZ2xv
YmFsc2lnbi5jb20vY2FjZXJ0L2dzZ2NjZTQ1cXVhbHFzY2RzaWduY2EyMDIwLmNy
dDBBBggrBgEFBQcwAYY1aHR0cDovL29jc3AuZ2xvYmFsc2lnbi5jb20vZ3NnY2Nl
NDVxdWFscXNjZHNpZ25jYTIwMjAwWQYDVR0gBFIwUDBDBgsrBgEEAaAyASgkAjA0
MDIGCCsGAQUFBwIBFiZodHRwczovL3d3dy5nbG9iYWxzaWduLmNvbS9yZXBvc2l0
b3J5LzAJBgcEAIvsQAEDMEkGA1UdHwRCMEAwPqA8oDqGOGh0dHA6Ly9jcmwuZ2xv
YmFsc2lnbi5jb20vZ3NnY2NlNDVxdWFscXNjZHNpZ25jYTIwMjAuY3JsMBsGA1Ud
EQQUMBKBEGluZm9AZXVyb3BldW0uZXUwNwYIKwYBBQUHAQMEKzApMAgGBgQAjkYB
ATAIBgYEAI5GAQQwEwYGBACORgEGMAkGBwQAjkYBBgIwIAYDVR0lBBkwFwYJKoZI
hvcvAQEFBgorBgEEAYI3CgMMMAwGA1UdEwEB/wQCMAAwHwYDVR0jBBgwFoAUtYsQ
vaqPb73jSE7YXyiDFxYXPTswHQYDVR0OBBYEFJ8r9w7AywbX9XGGm/M38e/5Rb/u
MAoGCCqGSM49BAMDA2kAMGYCMQD5VtiYr9Gr+GOx2YOaNW7vh4qqP3QXHhjYUF/s
UHaiC0XYDHEqaRnGoeVCmC2O778CMQC9rQxuVMh13EC4wC2sOMhcWmUdn7Iw2fLA
RqxowWuGpmGawHFkNwYhiEQD8VOhcSE=
-----END CERTIFICATE-----
"""),
)

#: **Deprecated**, removed at the next MAJOR release: Europeum retired this key in December
#: 2026 and no longer serves it, so it verifies only version 1 of the key list, which is below
#: :data:`KEYS_VERSION_FLOOR`. It is not a default any more; use
#: :data:`EUROPEUM_SEAL_ANCHORS`. It is the key-list signing key, as pinned from
#: ``keylist-key.asc`` served by ``tnl.ebsi.eu`` on 2026-10-16 (v4, ECDSA P-256, created
#: 2026-09-30).
EUROPEUM_KEY_LIST_ANCHOR = Anchor(
    fingerprint="ACCC82E5FC8902F114929481747CB65CFB7574F9",
    curve="P-256",
    public_point=bytes.fromhex(
        "048f0be3ec98c5f92f5fded6c485bd008d3c775c068da9d78a1fff7a24758dce9d"
        "1c8daa141ab135ccd70eada1e504cc2d4c105e43cca7b844046ef9eae1469b40"),
)


# ---- what authenticates the key list ---------------------------------------------------------
_KEYS_SIG_DEPRECATION = (
    "verify_node_list(keys_sig=..., anchor=...) is deprecated: Europeum replaced the OpenPGP "
    "signature of trusted-keys.json by a qualified electronic seal in December 2026. Pass "
    "keys_seal=<the bytes of trusted-keys.p7s> instead, with seal_anchors= for a pin of your "
    "own. The OpenPGP key-list lane will be removed at the next MAJOR release")


def _check_seal(seal_file: bytes, keys: bytes, pins: dict[bytes, _cms.SealCertificate],
                now: datetime) -> None:
    """The key list must be sealed by a pinned certificate that is valid at *now*. The dates
    come last, so an error about them always means the seal itself is genuine."""
    seal = _cms.read_seal(seal_file)
    pin = pins.get(seal.signer)
    if pin is None:
        raise NodeListSignatureError("trusted-keys.json is not sealed by a pinned certificate")
    _cms.verify(seal, keys, pin)
    if now >= pin.not_after:
        raise NodeListSealExpired(
            f"the pinned certificate of this seal expired at {pin.not_after.isoformat()}: fetch "
            "the list again and, if that does not help, upgrade openvc-core or pass the "
            "successor in seal_anchors")
    if pin.not_before - now > _SKEW:
        raise NodeListSealNotYetValid(
            f"the pinned seal certificate starts at {pin.not_before.isoformat()}, after now "
            "plus 300 s")


def _check_key_list_signature(sig_file: bytes, keys: bytes, anchor: _openpgp.PublicKey) -> None:
    signers = _openpgp.verified_signers(
        _openpgp.read_signatures(sig_file), keys, {anchor.fingerprint: anchor})
    if anchor.fingerprint not in signers:
        raise NodeListSignatureError("trusted-keys.json is not signed by the anchor")


def _key_list_check(keys_seal: Any, keys_sig: Any, seal_anchors: Any,
                    anchor: Any) -> Callable[[bytes, datetime], None]:
    """The one check that authenticates the key list, from the arguments the caller passed.
    Nothing here falls back from one proof to the other."""
    if (keys_seal is None) == (keys_sig is None):
        raise NodeListConfigError(
            "pass exactly one of keys_seal (the bytes of trusted-keys.p7s) and keys_sig")
    if keys_sig is None:
        if anchor is not None:
            raise NodeListConfigError("anchor goes with keys_sig; a seal takes seal_anchors")
        pins = _seal_pins(seal_anchors)
        seal_b = _snapshot(keys_seal, "keys_seal", _cms.MAX_SEAL_BYTES)
        return lambda keys, now: _check_seal(seal_b, keys, pins, now)
    if anchor is None:
        raise NodeListConfigError(
            "keys_sig needs an explicit anchor: Europeum retired its key-list key in December "
            "2026 and seals the key list instead, so pass keys_seal (trusted-keys.p7s)")
    if seal_anchors is not EUROPEUM_SEAL_ANCHORS:
        raise NodeListConfigError("seal_anchors goes with keys_seal; keys_sig takes anchor")
    anchor_key = _anchor_key(anchor)
    sig_b = _snapshot(keys_sig, "keys_sig", _openpgp.MAX_SIGNATURE_FILE_BYTES)
    warnings.warn(_KEYS_SIG_DEPRECATION, DeprecationWarning, stacklevel=3)
    return lambda keys, _now: _check_key_list_signature(sig_b, keys, anchor_key)


# ---- the verifier ------------------------------------------------------------------------
def verify_node_list(
    *,
    tnl: bytes,
    tnl_sig: bytes,
    keys: bytes,
    keys_seal: bytes | None = None,
    keys_sig: bytes | None = None,
    environment: str,
    now: datetime,
    last_accepted_list: Accepted | None,
    last_accepted_keys: Accepted | None,
    seal_anchors: tuple[SealAnchor, ...] | list[SealAnchor] = EUROPEUM_SEAL_ANCHORS,
    anchor: Anchor | None = None,
    list_floor: int = LIST_VERSION_FLOOR,
    keys_floor: int = KEYS_VERSION_FLOOR,
    max_age: timedelta | None = None,
    min_threshold: int | None = DEFAULT_MIN_THRESHOLD,
) -> VerifiedNodeList:
    """Verify the Trusted Nodes List and return the nodes of *environment*.

    *tnl*, *tnl_sig*, *keys*, *keys_seal* are the bytes of ``tnl.json``, ``tnl.json.sig``,
    ``trusted-keys.json`` and ``trusted-keys.p7s`` exactly as served (a ``str`` is a
    :class:`NodeListConfigError`: do not re-encode). *environment* is ``"pilot"``,
    ``"preprod"`` or ``"prod"``. *now* is required and read once (a naive datetime is UTC).

    *seal_anchors* are the pinned certificates the key list may be sealed with, by default
    the shipped :data:`EUROPEUM_SEAL_ANCHORS`. Any one of them is enough, so a successor can
    be added before the current certificate expires.

    *last_accepted_list* and *last_accepted_keys* are what the caller persisted at its last
    accepted verification (``None`` on a first run; the function cannot tell an honest
    ``None`` from a convenient one). *list_floor* and *keys_floor* default to the shipped
    constants. *max_age* (off by default) rejects a list issued longer ago than that.
    *min_threshold* (default :data:`DEFAULT_MIN_THRESHOLD`; ``None`` for no minimum) rejects
    a key list whose ``threshold`` is below it.

    **Deprecated**, removed at the next MAJOR release: *keys_sig* in place of *keys_seal*, for
    a key list signed with OpenPGP. It works only with an explicit *anchor*, emits a
    ``DeprecationWarning``, and the default floors still apply.

    The order of checks is the security argument: every stage reads only bytes the previous
    one authenticated. Whatever the bytes hold, what is raised is a
    :class:`~openvc_ebsi.errors.NodeListError` subclass (a process that turns warnings into
    errors gets the ``DeprecationWarning`` of the old lane instead).
    """
    # 1. arguments, then the size caps; the bytes are copied once and only the copies are used
    if type(environment) is not str or environment not in _ENVIRONMENTS:
        raise NodeListConfigError(
            f"environment must be one of pilot, preprod, prod, not {safe_repr(environment)}")
    if now is None:                  # utc_instant(None) means the wall clock; this never reads it
        raise NodeListConfigError("now is required: the verifier reads no clock")
    instant = utc_instant(now, error=NodeListConfigError, name="now")
    last_list = _accepted(last_accepted_list, "last_accepted_list")
    last_keys = _accepted(last_accepted_keys, "last_accepted_keys")
    list_floor = _floor(list_floor, "list_floor")
    keys_floor = _floor(keys_floor, "keys_floor")
    if max_age is not None and (not isinstance(max_age, timedelta) or max_age <= timedelta(0)):
        raise NodeListConfigError(
            f"max_age must be a positive timedelta or None, not {safe_repr(max_age)}")
    minimum = None if min_threshold is None else _floor(min_threshold, "min_threshold")
    tnl_b = _snapshot(tnl, "tnl", MAX_LIST_BYTES)
    tnl_sig_b = _snapshot(tnl_sig, "tnl_sig", _openpgp.MAX_SIGNATURE_FILE_BYTES)
    keys_b = _snapshot(keys, "keys", MAX_KEYS_BYTES)
    authenticate_key_list = _key_list_check(keys_seal, keys_sig, seal_anchors, anchor)

    # 2. the key list must be sealed by a pin; nothing of `keys` is parsed before this
    authenticate_key_list(keys_b, instant)

    # 3. the key list: shape, rollback (its own version, which the seal covers), threshold
    keys_version, threshold, listed = _parse_key_list(keys_b)
    keys_digest = hashlib.sha256(keys_b).hexdigest()
    _check_pair("trusted-keys.json", keys_version, keys_digest, keys_floor, last_keys)
    if not 1 <= threshold <= len(listed):
        raise NodeListMalformed(
            f"trusted-keys.json threshold {safe_repr(threshold)} is not between 1 and the "
            f"{len(listed)} custodians")
    if minimum is not None and threshold < minimum:
        raise NodeListThresholdError(
            f"trusted-keys.json threshold {threshold} is below the minimum {minimum}")

    # 4. the custodian keys (authenticated bytes now): fingerprints recomputed, no duplicate
    custodians = _read_custodians(listed)

    # 5. the node list's signatures: identity from the hashed issuer fingerprint only
    custodian_signers = _openpgp.verified_signers(
        _openpgp.read_signatures(tnl_sig_b), tnl_b, custodians)
    if len(custodian_signers) < threshold:
        raise NodeListThresholdError(
            f"tnl.json is signed by {len(custodian_signers)} distinct custodians, "
            f"{threshold} are required")

    # 6. only now the node list itself
    document = _parse_list(tnl_b)
    list_digest = hashlib.sha256(tnl_b).hexdigest()
    _check_pair("tnl.json", document.version, list_digest, list_floor, last_list)
    if document.keys_version > keys_version:
        raise NodeListRollback(
            f"tnl.json needs key list version {document.keys_version}, "
            f"the key list given is version {keys_version}")
    if instant >= document.expires:
        raise NodeListExpired(f"the node list expired at {document.expires.isoformat()}")
    if document.issued - instant > _SKEW:
        raise NodeListNotYetValid(
            f"the node list was issued at {document.issued.isoformat()}, after now plus 300 s")
    if max_age is not None and instant - document.issued > max_age:
        raise NodeListStale(
            f"the node list was issued at {document.issued.isoformat()}, over max_age ago")
    nodes = document.environments.get(environment)
    if nodes is None:
        raise NodeListEnvironmentMissing(f"the node list has no {environment} environment")
    return VerifiedNodeList(
        environment=environment,
        version=document.version,
        keys_version=document.keys_version,
        issued=document.issued,
        expires=document.expires,
        nodes=nodes,
        accepted_list=Accepted(document.version, list_digest),
        accepted_keys=Accepted(keys_version, keys_digest),
    )
