"""
openvc.did.did_key — offline resolver for the did:key method (Ed25519, P-256, P-384;
EXPERIMENTAL ML-DSA behind ``allow_pq=True``).

did:key is self-contained: the public key is encoded in the identifier itself, so
resolution is pure decoding — no network. Format:

    did:key:z<base58btc( <multicodec-varint> || <raw-public-key> )>
    did:key:u<base64url-no-pad( <multicodec-varint> || <raw-public-key> )>   (ML-DSA only)

Supported multicodecs:
    0xed   Ed25519 public key   -> OKP / Ed25519 JWK
    0x1200 P-256   public key   -> EC  / P-256  JWK (from the compressed point)
    0x1201 P-384   public key   -> EC  / P-384  JWK (from the compressed point)

EXPERIMENTAL, only with ``DidKeyResolver(allow_pq=True)`` (ADR-0010 D7):
    0x1210 ML-DSA-44 public key (1312 bytes) -> AKP JWK, alg ML-DSA-44   ┐ DRAFT code points
    0x1211 ML-DSA-65 public key (1952 bytes) -> AKP JWK, alg ML-DSA-65   │ in the multiformats
    0x1212 ML-DSA-87 public key (2592 bytes) -> AKP JWK, alg ML-DSA-87   ┘ table.csv: may change

The ML-DSA code points are **draft** in the multicodec registry and may be reassigned, so a
``did:key`` built on them is not a stable identifier; ``did:jwk`` is the stable encoding for
an AKP key. The ``u`` (base64url) form: the CCG did:key draft's ABNF allows
``mb-value := (z[...]+|u[A-Za-z0-9_-]+)``, while its Read algorithm still says the value
"MUST ... begin with the letter z"; W3C *Quantum-Resistant Cryptosuites* (whose test vectors
use ``did:key:u…``) encodes PQ Multikeys with ``u``. openvc therefore reads ``u`` only for an
ML-DSA key under ``allow_pq=True`` (and also the ``z`` spelling of one), and never ``u`` for a
classical key — the opt-in widens nothing else.

The identifier is attacker-controlled (a VC-JWT ``iss``, a Data Integrity
``verificationMethod``) and nothing upstream bounds its length, so the decoding is
:mod:`openvc.multibase`'s, whose caps apply: its base58 decode (O(n²) big-integer work)
refuses more than ``openvc.multibase._MAX_B58_LEN`` characters and its varint reader more
than ``openvc.multibase._MAX_VARINT_BYTES`` bytes, so an oversized identifier is refused
before any big-integer work (#386).
"""

from __future__ import annotations

import base64

from cryptography.hazmat.primitives.asymmetric import ec

from ..multibase import BASE58BTC, BASE64URL, MultibaseError, decode_multibase, read_varint
from .base import (
    _MC_MLDSA,
    DidDocument,
    DidError,
    DidResolutionError,
    VerificationMethod,
    _mldsa_pub_jwk,
)

# multicodec codes (unsigned-varint encoded in the key bytes)
_MC_ED25519_PUB = 0xED
_MC_P256_PUB = 0x1200
_MC_P384_PUB = 0x1201


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


class DidKeyResolver:
    """Offline did:key resolver.

    *allow_pq* (EXPERIMENTAL, default ``False``; exactly ``True`` or ``False``) adds the
    ML-DSA multicodecs 0x1210 / 0x1211 / 0x1212 (DRAFT) and the base64url ``u`` spelling
    for them. Without it an ML-DSA did:key is refused as an unsupported multicodec and a
    ``u`` did:key is not supported at all, exactly as before."""

    def __init__(self, *, allow_pq: bool = False) -> None:
        if type(allow_pq) is not bool:
            raise DidError(f"allow_pq must be True or False, got {type(allow_pq).__name__}")
        self._allow_pq = allow_pq

    def supports(self, did: str) -> bool:
        return did.startswith("did:key:z") or (self._allow_pq and did.startswith("did:key:u"))

    def resolve(self, did: str) -> DidDocument:
        multibase = did[len("did:key:"):]
        b64 = multibase.startswith(BASE64URL)
        if not multibase.startswith(BASE58BTC) and not (self._allow_pq and b64):
            raise DidResolutionError("did:key must use base58btc ('z') multibase")

        try:
            # the bounded codec: the base58 / base64url length and the varint width are
            # capped by openvc.multibase, so an oversized identifier costs nothing before
            # this refusal; MultibaseError's text carries the length, never the input
            raw = decode_multibase(multibase, base=BASE64URL if b64 else BASE58BTC)
            code, offset = read_varint(raw)
        except MultibaseError as exc:
            raise DidResolutionError(f"malformed did:key: {exc}") from exc
        key_bytes = raw[offset:]

        pq_jwk = None
        if self._allow_pq and code in _MC_MLDSA:
            try:                                          # wrong length for the parameter set
                pq_jwk = _mldsa_pub_jwk(code, key_bytes)
            except ValueError as exc:
                raise DidResolutionError(f"invalid did:key ML-DSA key: {exc}") from exc
        jwk: dict[str, str]
        if pq_jwk is not None:
            jwk = pq_jwk
        elif b64:
            raise DidResolutionError(
                f"a base64url ('u') did:key is accepted only for ML-DSA, not multicodec "
                f"0x{code:x}")
        elif code == _MC_ED25519_PUB:
            jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64url(key_bytes)}
        elif code == _MC_P256_PUB:
            try:                                          # off-curve / malformed SEC1 point
                pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), key_bytes)
            except ValueError as exc:
                raise DidResolutionError(f"invalid did:key P-256 point: {exc}") from exc
            nums = pub.public_numbers()
            jwk = {
                "kty": "EC", "crv": "P-256",
                "x": _b64url(nums.x.to_bytes(32, "big")),
                "y": _b64url(nums.y.to_bytes(32, "big")),
            }
        elif code == _MC_P384_PUB:
            try:
                pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), key_bytes)
            except ValueError as exc:
                raise DidResolutionError(f"invalid did:key P-384 point: {exc}") from exc
            nums = pub.public_numbers()
            jwk = {
                "kty": "EC", "crv": "P-384",
                "x": _b64url(nums.x.to_bytes(48, "big")),
                "y": _b64url(nums.y.to_bytes(48, "big")),
            }
        else:
            raise DidResolutionError(f"unsupported did:key multicodec 0x{code:x}")

        # For did:key the verification method fragment IS the multibase value.
        vm_id = f"{did}#{multibase}"
        vm = VerificationMethod(
            id=vm_id, type="JsonWebKey2020", controller=did, public_key_jwk=jwk
        )
        raw_doc = {
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [
                {"id": vm_id, "type": "JsonWebKey2020", "controller": did,
                 "publicKeyJwk": jwk}
            ],
            "authentication": [vm_id],
            "assertionMethod": [vm_id],
        }
        return DidDocument(
            id=did, verification_methods=[vm], raw=raw_doc,
            relationships={"authentication": [vm_id], "assertionMethod": [vm_id]},
        )


__all__ = [
    "DidKeyResolver",
]
