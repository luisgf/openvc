"""
tests/test_pq_did_key_mldsa.py — EXPERIMENTAL ML-DSA ``did:key`` / Multikey decoding
(ADR-0010 D7) and the multibase ``u`` (base64url-no-pad) codec it rides on.

The ML-DSA multicodecs 0x1210 / 0x1211 / 0x1212 are DRAFT; they decode to an RFC 9964
``AKP`` JWK only with ``allow_pq=True``. ``u`` is read only for those keys.
"""
from __future__ import annotations

import base64

import pytest

from openvc.did.base import DidError, DidResolutionError, multikey_to_jwk, parse_did_document
from openvc.did.did_key import DidKeyResolver
from openvc.multibase import (
    MultibaseError,
    b58btc_encode,
    b64url_decode,
    b64url_encode,
    decode_multibase,
    encode_multibase,
    encode_varint,
    read_varint,
)
from openvc.proof._verify_common import resolve_verification_key
from openvc.proof.errors import KeyResolutionError

SIZES = {0x1210: ("ML-DSA-44", 1312), 0x1211: ("ML-DSA-65", 1952), 0x1212: ("ML-DSA-87", 2592)}
ED25519_DID = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"


def _mb(code: int, raw: bytes, base: str = "u") -> str:
    return encode_multibase(encode_varint(code) + raw, base=base)


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# --------------------------------------------------------------------------- #
# multibase 'u'
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("raw", [b"", b"\x00", b"\xff\xfe", bytes(range(256))])
def test_u_round_trip(raw):
    value = encode_multibase(raw, base="u")
    assert value == "u" + _b64(raw)
    assert decode_multibase(value, base="u") == raw
    assert b64url_decode(b64url_encode(raw)) == raw


def test_default_base_is_unchanged_z():
    assert encode_multibase(b"hello world") == "zStV1DL6CwTryKyV"
    assert decode_multibase("zStV1DL6CwTryKyV") == b"hello world"
    with pytest.raises(MultibaseError):
        decode_multibase("u" + _b64(b"hello world"))              # z expected by default


@pytest.mark.parametrize("bad", [
    "zStV1DL6CwTryKyV",   # wrong header
    "uAAA=",              # padding
    "uAA+/",              # standard (not URL-safe) alphabet
    "uA",                 # impossible length
    "uAB",                # non-canonical: non-zero trailing bits
    "U" + "AAAA",         # base64url-pad header 'U' is a different base
    "u" + "A" * 9000,     # over the length cap
])
def test_u_decode_rejects(bad):
    with pytest.raises(MultibaseError):
        decode_multibase(bad, base="u")


def test_unknown_base_and_bad_varint():
    with pytest.raises(MultibaseError):
        encode_multibase(b"x", base="m")
    with pytest.raises(MultibaseError):
        encode_varint(-1)
    for code in SIZES:
        assert read_varint(encode_varint(code)) == (code, 2)
    assert encode_varint(0x1210) == b"\x90\x24" and encode_varint(0x1211) == b"\x91\x24"
    assert encode_varint(0x1212) == b"\x92\x24"


# --------------------------------------------------------------------------- #
# did:key
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("code", sorted(SIZES))
@pytest.mark.parametrize("base", ["u", "z"])
def test_did_key_mldsa_decodes_with_opt_in(code, base):
    alg, size = SIZES[code]
    raw = bytes(range(256)) * (size // 256) + bytes(size % 256)
    mb = _mb(code, raw, base)
    did = f"did:key:{mb}"
    resolver = DidKeyResolver(allow_pq=True)
    assert resolver.supports(did)
    doc = resolver.resolve(did)
    (vm,) = doc.verification_methods
    assert vm.id == f"{did}#{mb}"
    assert vm.public_key_jwk == {"kty": "AKP", "alg": alg, "pub": _b64(raw)}
    assert doc.relationships["assertionMethod"] == [vm.id]


@pytest.mark.parametrize("code", sorted(SIZES))
def test_did_key_mldsa_refused_without_opt_in(code):
    raw = bytes(SIZES[code][1])
    u_did, z_did = f"did:key:{_mb(code, raw)}", f"did:key:{_mb(code, raw, 'z')}"
    resolver = DidKeyResolver()
    assert not resolver.supports(u_did)
    with pytest.raises(DidResolutionError, match="base58btc"):
        resolver.resolve(u_did)
    with pytest.raises(DidResolutionError, match="unsupported did:key multicodec"):
        resolver.resolve(z_did)


@pytest.mark.parametrize("code", sorted(SIZES))
def test_did_key_mldsa_wrong_length_refused(code):
    size = SIZES[code][1]
    for raw in (bytes(size - 1), bytes(size + 1)):
        with pytest.raises(DidResolutionError, match="must be"):
            DidKeyResolver(allow_pq=True).resolve(f"did:key:{_mb(code, raw)}")


def test_did_key_u_is_only_for_mldsa():
    ed = decode_multibase(ED25519_DID[len("did:key:"):])
    did_u = "did:key:" + encode_multibase(ed, base="u")
    with pytest.raises(DidResolutionError, match="only for ML-DSA"):
        DidKeyResolver(allow_pq=True).resolve(did_u)
    # the classical z did:key still resolves with or without the opt-in
    for resolver in (DidKeyResolver(), DidKeyResolver(allow_pq=True)):
        assert resolver.resolve(ED25519_DID).verification_methods[0].public_key_jwk["kty"] == "OKP"


@pytest.mark.parametrize("bad", ["true", 1, None])
def test_did_key_allow_pq_must_be_bool(bad):
    with pytest.raises(DidError):
        DidKeyResolver(allow_pq=bad)


def test_offline_did_key_fallback_is_gated():
    raw = bytes(1312)
    mb = _mb(0x1210, raw)
    vm = f"did:key:{mb}#{mb}"
    with pytest.raises(KeyResolutionError):
        resolve_verification_key(vm, proof_purpose="assertionMethod")
    jwk = resolve_verification_key(vm, proof_purpose="assertionMethod", allow_pq=True)
    assert jwk == {"kty": "AKP", "alg": "ML-DSA-44", "pub": _b64(raw)}


# --------------------------------------------------------------------------- #
# Multikey (publicKeyMultibase)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("code", sorted(SIZES))
def test_multikey_mldsa(code):
    alg, size = SIZES[code]
    raw = b"\x07" * size
    assert multikey_to_jwk(_mb(code, raw), allow_pq=True) == {
        "kty": "AKP", "alg": alg, "pub": _b64(raw)}
    with pytest.raises(MultibaseError):                       # 'u' needs the opt-in
        multikey_to_jwk(_mb(code, raw))
    with pytest.raises(ValueError, match="allow_pq"):         # and a 'z' ML-DSA is refused
        multikey_to_jwk(_mb(code, raw, "z"), allow_pq=True)


def test_multikey_classical_unchanged_and_u_classical_refused():
    ed_mb = ED25519_DID[len("did:key:"):]
    assert multikey_to_jwk(ed_mb)["crv"] == "Ed25519"
    assert multikey_to_jwk(ed_mb, allow_pq=True)["crv"] == "Ed25519"
    with pytest.raises(ValueError, match="must be ML-DSA"):
        multikey_to_jwk("u" + _b64(decode_multibase(ed_mb)), allow_pq=True)


def test_parse_did_document_skips_pq_multikey_without_opt_in():
    mb = _mb(0x1211, bytes(1952))
    ed_mb = ED25519_DID[len("did:key:"):]
    raw = {"id": "did:example:a", "verificationMethod": [
        {"id": "did:example:a#pq", "type": "Multikey", "publicKeyMultibase": mb},
        {"id": "did:example:a#ed", "type": "Multikey", "publicKeyMultibase": ed_mb}]}
    classical = parse_did_document(raw)
    assert [vm.id for vm in classical.verification_methods] == ["did:example:a#ed"]
    # the kid-less sole-key fallback a classical lane relies on is unchanged
    assert classical.key_by_kid(None).id == "did:example:a#ed"
    pq = parse_did_document(raw, allow_pq=True)
    assert [vm.public_key_jwk.get("alg") for vm in pq.verification_methods] == ["ML-DSA-65", None]
    with pytest.raises(DidResolutionError):
        parse_did_document(raw, allow_pq="yes")


def test_base58_mldsa87_did_key_within_bounds():
    """A ``z`` ML-DSA-87 did:key is ~3.5k base58 characters, under the 4096 cap."""
    raw = b"\xff" * 2592
    z = _mb(0x1212, raw, "z")
    assert z == "z" + b58btc_encode(encode_varint(0x1212) + raw)
    assert len(z) < 4096
    assert DidKeyResolver(allow_pq=True).resolve(f"did:key:{z}").verification_methods
