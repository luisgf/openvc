"""
openvc.multibase — multibase ('z' base58btc, 'u' base64url-no-pad) and multicodec
varint helpers.

Used by the Data Integrity proof suites (proofValue = ``z`` + base58btc(sig) for the
classical suites; ``u`` + base64url(sig) for the EXPERIMENTAL post-quantum ``mldsa*``
suites of W3C *Quantum-Resistant Cryptosuites*) and handy for decoding did:key /
multibase key material. Pure stdlib.

The decoders take the **one** base the caller expects (``base="z"`` by default): a
classical suite never reads a ``u`` value and a PQ suite never reads a ``z`` one, so a
prefix swap is refused rather than silently decoded.
"""
from __future__ import annotations

import base64
import re

from .errors import OpenvcError

# base58btc (Bitcoin) alphabet.
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58)}

# base58 decode builds a big integer with O(n²) cost; multibase values openvc handles are
# key material / signatures (well under 200 chars), so cap the input generously to bound the
# work on an attacker-supplied publicKeyMultibase / proofValue (the fetch is capped at 1 MiB).
_MAX_B58_LEN = 4096
# A multicodec varint is a handful of bytes; bound it so a long run of 0x80 continuation
# bytes cannot build an unbounded shift/integer.
_MAX_VARINT_BYTES = 9
# base64url decoding is linear, but an attacker-supplied value is still bounded: the
# largest value openvc reads is an ML-DSA-87 signature (4627 bytes -> 6170 chars).
_MAX_B64URL_LEN = 8192
_B64URL = re.compile(r"[A-Za-z0-9_-]*")

# The multibase prefixes openvc reads and writes.
BASE58BTC = "z"
BASE64URL = "u"
_BASES = (BASE58BTC, BASE64URL)


class MultibaseError(OpenvcError):
    """Malformed multibase / base58 / varint input."""


def b58btc_decode(s: str) -> bytes:
    """Decode a base58btc string to bytes (leading '1's map to leading NUL)."""
    if len(s) > _MAX_B58_LEN:
        raise MultibaseError(f"base58 input too long ({len(s)} > {_MAX_B58_LEN})")
    num = 0
    for ch in s:
        try:
            num = num * 58 + _B58_INDEX[ch]
        except KeyError:
            raise MultibaseError(f"invalid base58 character {ch!r}") from None
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    n_leading = len(s) - len(s.lstrip("1"))
    return b"\x00" * n_leading + body


def b58btc_encode(data: bytes) -> str:
    """Encode bytes as base58btc (leading NUL bytes map to leading '1')."""
    num = int.from_bytes(data, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58[rem])
    n_leading = len(data) - len(data.lstrip(b"\x00"))
    return "1" * n_leading + "".join(reversed(chars))


def b64url_decode(s: str) -> bytes:
    """Decode **unpadded** base64url (RFC 4648 §5, multibase ``u``) strictly.

    Refuses padding, any character outside the URL-safe alphabet, an impossible length
    (``len % 4 == 1``) and a non-canonical encoding (non-zero trailing bits), so one byte
    string has exactly one accepted spelling."""
    if not isinstance(s, str):
        raise MultibaseError(f"base64url input must be a string, not {type(s).__name__}")
    if len(s) > _MAX_B64URL_LEN:
        raise MultibaseError(f"base64url input too long ({len(s)} > {_MAX_B64URL_LEN})")
    if not _B64URL.fullmatch(s):
        raise MultibaseError("invalid base64url-no-pad character")
    if len(s) % 4 == 1:
        raise MultibaseError("invalid base64url length")
    data = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if b64url_encode(data) != s:
        raise MultibaseError("non-canonical base64url encoding")
    return data


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded base64url (RFC 4648 §5, multibase ``u``)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _check_base(base: str) -> None:
    if base not in _BASES:
        raise MultibaseError(f"unsupported multibase base {base!r} (want one of {_BASES})")


def decode_multibase(value: str, *, base: str = BASE58BTC) -> bytes:
    """Decode a multibase *value* that must use *base*: ``'z'`` (base58btc, the default)
    or ``'u'`` (base64url-no-pad). Any other prefix — including the other supported
    one — is a :class:`MultibaseError`."""
    _check_base(base)
    if not isinstance(value, str) or not value.startswith(base):
        shown = value[:1] if isinstance(value, str) else type(value).__name__
        raise MultibaseError(f"unsupported multibase prefix in {shown!r} (want {base!r})")
    if base == BASE64URL:
        return b64url_decode(value[1:])
    return b58btc_decode(value[1:])


def encode_multibase(data: bytes, *, base: str = BASE58BTC) -> str:
    """Encode bytes as a multibase value: ``'z'`` + base58btc (the default) or
    ``'u'`` + base64url-no-pad."""
    _check_base(base)
    if base == BASE64URL:
        return BASE64URL + b64url_encode(data)
    return BASE58BTC + b58btc_encode(data)


def encode_varint(value: int) -> bytes:
    """Encode a non-negative int as an unsigned LEB128 varint (a multicodec prefix)."""
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise MultibaseError("varint value must be a non-negative int")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def read_varint(data: bytes) -> tuple[int, int]:
    """Read an unsigned LEB128 varint from the front of *data*.

    Returns (value, n_bytes_consumed) — e.g. to strip a multicodec prefix.
    """
    result = shift = 0
    for i, byte in enumerate(data):
        if i >= _MAX_VARINT_BYTES:
            raise MultibaseError("multicodec varint too long")
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, i + 1
        shift += 7
    raise MultibaseError("truncated multicodec varint")


__all__ = [
    "BASE58BTC",
    "BASE64URL",
    "MultibaseError",
    "b58btc_decode",
    "b58btc_encode",
    "b64url_decode",
    "b64url_encode",
    "decode_multibase",
    "encode_multibase",
    "encode_varint",
    "read_varint",
]
