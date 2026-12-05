"""
tests/test_pq_di_vectors.py — the W3C *Quantum-Resistant Cryptosuites* ML-DSA test vectors
(FPWD 2026-06-16 Appendix A and the Editor's Draft ``testVectors/``) against
:mod:`openvc.proof.di_mldsa` (EXPERIMENTAL, ADR-0010 D6).

Every intermediate value the spec publishes is reproduced byte for byte — the canonical
proof configuration, the transformed (canonical) document, ``hashData`` — and every signed
credential verifies. The vectors are pinned in ``tests/fixtures/vc_di_quantum_resistant``
(provenance in its README).
"""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from openvc.did.base import multikey_to_jwk
from openvc.did.did_key import DidKeyResolver
from openvc.keys import mldsa_available
from openvc.proof._jcs import canonicalize
from openvc.proof.contexts import document_loader
from openvc.proof.data_integrity import _canonize
from openvc.proof.di_mldsa import MldsaJcsProofSuite, MldsaRdfcProofSuite
from openvc.proof.errors import KeyResolutionError

pytestmark = pytest.mark.skipif(
    not mldsa_available(), reason="ML-DSA needs cryptography>=48 built against OpenSSL>=3.5")

pytest.importorskip("pyld")

FIX = Path(__file__).parent / "fixtures"
QR = FIX / "vc_di_quantum_resistant"
FPWD = QR / "fpwd-20260616"
ED = QR / "ed"
CITIZENSHIP = "https://w3id.org/citizenship/v4rc1"
EXTRA = {CITIZENSHIP: json.loads((FIX / "ecdsa_sd" / "citizenship-v4rc1.json").read_text())}
NOW = datetime(2026, 12, 5, tzinfo=timezone.utc)          # inside validFrom..validUntil

_SUITES = {"rdfc": MldsaRdfcProofSuite, "jcs": MldsaJcsProofSuite}
_HASH = {"44": "sha256", "65": "sha384"}


def _load(path: Path):
    return json.loads(path.read_text())


def _b64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# (label, dir, parameter set, canon, transform fixture, keys fixture, keys member)
CASES = [
    ("fpwd-mldsa44-rdfc", FPWD, "44", "rdfc", "transform-rdfc-sha256.txt", "keys-mldsa44.json"),
    ("fpwd-mldsa44-jcs", FPWD, "44", "jcs", "transform-jcs.txt", "keys-mldsa44.json"),
    ("ed-mldsa44-rdfc", ED, "44", "rdfc", "transform-rdfc-sha256.txt", "KeysMLDSA.json"),
    ("ed-mldsa44-jcs", ED, "44", "jcs", "transform-jcs-sha256.txt", "KeysMLDSA.json"),
    ("ed-mldsa65-rdfc", ED, "65", "rdfc", "transform-rdfc-sha384.txt", "KeysMLDSA.json"),
    ("ed-mldsa65-jcs", ED, "65", "jcs", "transform-jcs-sha256.txt", "KeysMLDSA.json"),
]
IDS = [c[0] for c in CASES]


def _case(d: Path, ps: str, canon: str, keys_file: str):
    suite = f"mldsa{ps}-{canon}-2024"
    signed = _load(d / f"signed-{suite}.json")
    key = _load(d / keys_file)[f"mldsa{ps}"]
    return suite, signed, key


def _canonical(doc, canon: str, hash_name: str) -> bytes:
    if canon == "jcs":
        return canonicalize(doc)
    return _canonize(doc, document_loader(EXTRA), hash_name)


@pytest.mark.parametrize("label, d, ps, canon, transform, keys_file", CASES, ids=IDS)
def test_vector_verifies(label, d, ps, canon, transform, keys_file):
    suite, signed, key = _case(d, ps, canon, keys_file)
    jwk = multikey_to_jwk(key["publicKeyMultibase"], allow_pq=True)
    assert jwk == {"kty": "AKP", "alg": f"ML-DSA-{ps}",
                   "pub": base64.urlsafe_b64encode(
                       bytes.fromhex(key["publicKeyHex"])).rstrip(b"=").decode()}
    kw = {"extra_contexts": EXTRA} if canon == "rdfc" else {}
    result = _SUITES[canon](allow_pq=True).verify(signed, public_key_jwk=jwk, now=NOW, **kw)
    assert result.proof["cryptosuite"] == suite
    assert len(_b64(signed["proof"]["proofValue"][1:])) == {"44": 2420, "65": 3309}[ps]


@pytest.mark.parametrize("label, d, ps, canon, transform, keys_file", CASES, ids=IDS)
def test_vector_intermediates_reproduced(label, d, ps, canon, transform, keys_file):
    """proofConfig (§3.1.2), transform (§3.1.3) and hashData (§3.1.1) match the spec."""
    suite, signed, _ = _case(d, ps, canon, keys_file)
    hash_name = _HASH[ps]
    unsecured = {k: v for k, v in signed.items() if k != "proof"}
    cfg = {k: v for k, v in signed["proof"].items() if k != "proofValue"}
    cfg["@context"] = unsecured["@context"]

    canonical_cfg = _canonical(cfg, canon, hash_name)
    canonical_doc = _canonical(unsecured, canon, hash_name)
    assert canonical_cfg == (d / f"proofConfig-{suite}.txt").read_bytes()
    assert canonical_doc == (d / transform).read_bytes()

    digest = getattr(hashlib, hash_name)
    hash_data = digest(canonical_cfg).digest() + digest(canonical_doc).digest()
    assert hash_data.hex() == _load(d / "hashing-combined.json")[suite]
    assert len(hash_data) == {"44": 64, "65": 96}[ps]


def test_unsigned_input_matches_the_signed_vectors():
    for d, name in ((FPWD, "unsigned.json"), (ED, "employmentAuth.json")):
        unsigned = _load(d / name)
        for signed_path in d.glob("signed-*.json"):
            signed = _load(signed_path)
            assert {k: v for k, v in signed.items() if k != "proof"} == unsigned


def test_rdfc_sha384_relabels_blank_nodes():
    """RDFC-1.0 run with SHA-384 (mldsa65-rdfc-2024) yields different blank-node labels
    than with SHA-256; the spec publishes both and both are reproduced."""
    unsigned = _load(ED / "employmentAuth.json")
    loader = document_loader(EXTRA)
    assert _canonize(unsigned, loader, "sha256") == (ED / "transform-rdfc-sha256.txt").read_bytes()
    assert _canonize(unsigned, loader, "sha384") == (ED / "transform-rdfc-sha384.txt").read_bytes()
    assert (ED / "transform-rdfc-sha256.txt").read_bytes() != (
        ED / "transform-rdfc-sha384.txt").read_bytes()


@pytest.mark.parametrize("ps", ["44", "65"])
def test_ed_seed_derives_the_published_public_key(ps):
    from openvc.keys import MLDSASigningKey

    key = _load(ED / "KeysMLDSA.json")[f"mldsa{ps}"]
    sk = MLDSASigningKey.from_seed(bytes.fromhex(key["secretSeedHex"]), "k", alg=f"ML-DSA-{ps}")
    assert _b64(sk.public_jwk()["pub"]) == bytes.fromhex(key["publicKeyHex"])
    # publicKeyMultibase = 'u' + base64url(varint(0x1210 | 0x1211) + raw key)
    prefix = {"44": b"\x90\x24", "65": b"\x91\x24"}[ps]
    assert key["publicKeyMultibase"].startswith("u")
    assert _b64(key["publicKeyMultibase"][1:]) == prefix + bytes.fromhex(key["publicKeyHex"])


@pytest.mark.parametrize("label, d, ps, canon, transform, keys_file", CASES, ids=IDS)
def test_vector_verification_method_is_a_bare_did(label, d, ps, canon, transform, keys_file):
    """The vectors' ``verificationMethod`` is the bare ``did:key:u…`` DID, not a DID URL
    naming a method (``did:key:u…#u…``). VC-DI's Retrieve Verification Method dereferences
    it to a DID document, not a verification method, so resolving it fails closed; the
    key it names resolves (with the opt-in) and the proof verifies once the
    verificationMethod carries the fragment the did:key method defines. Reported
    upstream as w3c/vc-di-quantum-resistant#56 rather than accepted here."""
    suite, signed, key = _case(d, ps, canon, keys_file)
    did = signed["proof"]["verificationMethod"]
    assert did == "did:key:" + key["publicKeyMultibase"]
    kw = {"extra_contexts": EXTRA} if canon == "rdfc" else {}
    with pytest.raises(KeyResolutionError):
        _SUITES[canon](allow_pq=True).verify(signed, now=NOW, **kw)

    doc = DidKeyResolver(allow_pq=True).resolve(did)
    (vm,) = doc.verification_methods
    assert vm.id == f"{did}#{key['publicKeyMultibase']}"
    assert vm.public_key_jwk == multikey_to_jwk(key["publicKeyMultibase"], allow_pq=True)
