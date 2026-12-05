"""
openvc.proof.di_mldsa — **EXPERIMENTAL** post-quantum Data Integrity cryptosuites
``mldsa44-rdfc-2024`` / ``mldsa44-jcs-2024`` (W3C *Quantum-Resistant Cryptosuites v1.0*,
FPWD 2026-06-16) and ``mldsa65-rdfc-2024`` / ``mldsa65-jcs-2024`` (its Editor's Draft only).

Opt-in only, and not a production trust path (ADR-0010 D1/D6): every entry point refuses
with :class:`~openvc.proof.errors.UnsupportedCryptosuite` **before any crypto** unless the
suite was built with ``allow_pq=True`` (exactly ``True``). The specification is a draft and
may still change the identifiers, encodings or algorithms below.

The algorithm (spec §3.1 / §3.3), for each cryptosuite of Table 5:

==================== ======== =========== ========
cryptosuite          canon    signature   hash
==================== ======== =========== ========
mldsa44-rdfc-2024    RDFC-1.0 ML-DSA-44   SHA-256
mldsa44-jcs-2024     JCS      ML-DSA-44   SHA-256
mldsa65-rdfc-2024    RDFC-1.0 ML-DSA-65   SHA-384
mldsa65-jcs-2024     JCS      ML-DSA-65   SHA-384
==================== ======== =========== ========

1. proofConfig = the proof options (``proofValue`` removed) with the document's
   ``@context``; canonicalize it (§3.1.2). For RDFC the canonicalization's own hash
   algorithm is the suite's hash (SHA-384 for ML-DSA-65 changes the blank-node labels).
2. canonicalize the unsecured document the same way (§3.1.3).
3. ``hashData = H(canonicalProofConfig) ‖ H(canonicalDocument)`` (§3.1.1).
4. pure ML-DSA (FIPS 204, empty context) over hashData;
   ``proofValue = 'u' + base64url-no-pad(signature)`` (§2.2.1) — not the ``z`` of the
   classical suites, and a ``z`` value is refused.

The verification method is a Multikey whose ``publicKeyMultibase`` is ``u`` +
base64url(varint(0x1210 | 0x1211) ‖ raw key) (§2.1.1; DRAFT multicodec code points), e.g.
a ``did:key:u…`` resolved through :class:`~openvc.did.did_key.DidKeyResolver` with
``allow_pq=True``, or an RFC 9964 ``AKP`` JsonWebKey. Either way the key is held to the
cryptosuite: it must be ``AKP`` with the cryptosuite's ``alg`` — the parameter set is never
taken from the key, so an ML-DSA-44 key cannot verify an ``mldsa65-*`` proof.

The spec's test vectors (FPWD Appendix A and the Editor's Draft ``testVectors/``) are
pinned in ``tests/fixtures/vc_di_quantum_resistant``. ``*-sd-2024``, SLH-DSA, FALCON and
SQIsign are not implemented.
"""
from __future__ import annotations

import copy
import hashlib
from datetime import datetime
from typing import Any, Mapping

from ..errors import OpenvcError
from ..keys import mldsa_available, verify_signature
from ..multibase import BASE64URL, encode_multibase
from ._context_validation import check_context_before_expansion, validate_document
from ._jcs import JcsError, canonicalize
from ._rdfc import budgeted_verification
from ._verify_common import (
    DEFAULT_LEEWAY_S,
    check_presentation_binding,
    check_proof_created,
    check_proof_purpose,
    check_validity_window,
    leeway_seconds,
    prepare_di_proof,
    require_akp_alg,
    resolve_verification_key,
    utc_iso,
)
from .contexts import document_loader
from .data_integrity import PROOF_TYPE, VerifiedDataIntegrity, _canonize, _unsecured
from .errors import ProofError, ProofMalformed, SignatureInvalid, UnsupportedCryptosuite
from .vc_jwt import SigningKey

__all__ = [
    "MLDSA44_JCS_CRYPTOSUITE",
    "MLDSA44_RDFC_CRYPTOSUITE",
    "MLDSA65_JCS_CRYPTOSUITE",
    "MLDSA65_RDFC_CRYPTOSUITE",
    "MLDSA_CRYPTOSUITES",
    "MldsaJcsProofSuite",
    "MldsaRdfcProofSuite",
]

MLDSA44_RDFC_CRYPTOSUITE = "mldsa44-rdfc-2024"
MLDSA44_JCS_CRYPTOSUITE = "mldsa44-jcs-2024"
MLDSA65_RDFC_CRYPTOSUITE = "mldsa65-rdfc-2024"
MLDSA65_JCS_CRYPTOSUITE = "mldsa65-jcs-2024"

_RDFC = "rdfc"
_JCS = "jcs"

# cryptosuite -> (canonicalization, JOSE alg of RFC 9964, hash) — spec Table 5 (+ the
# Editor's Draft rows for ML-DSA-65). The alg and the hash come from here, never the key.
_PROFILE: dict[str, tuple[str, str, str]] = {
    MLDSA44_RDFC_CRYPTOSUITE: (_RDFC, "ML-DSA-44", "sha256"),
    MLDSA44_JCS_CRYPTOSUITE: (_JCS, "ML-DSA-44", "sha256"),
    MLDSA65_RDFC_CRYPTOSUITE: (_RDFC, "ML-DSA-65", "sha384"),
    MLDSA65_JCS_CRYPTOSUITE: (_JCS, "ML-DSA-65", "sha384"),
}

#: Every ML-DSA cryptosuite this module implements.
MLDSA_CRYPTOSUITES: frozenset[str] = frozenset(_PROFILE)


def _suite_for(canon: str, alg: Any) -> str | None:
    for name, (c, a, _) in _PROFILE.items():
        if c == canon and a == alg:
            return name
    return None


def _jcs_hash_data(
    unsecured: dict[str, Any], proof_config: dict[str, Any], hash_name: str,
) -> bytes:
    digest = getattr(hashlib, hash_name)
    try:
        return (digest(canonicalize(proof_config)).digest()
                + digest(canonicalize(unsecured)).digest())
    except (JcsError, RecursionError, ValueError, TypeError) as exc:
        raise ProofMalformed(f"document is not JCS-canonicalizable: {exc}") from exc


def _rdfc_hash_data(
    unsecured: dict[str, Any], proof_config: dict[str, Any], loader: Any, hash_name: str,
) -> bytes:
    # RDFC-1.0 runs with the suite's hash too (spec §3.1.2 / §3.1.3: "with hashing
    # parameter set to hashName"), then the same hash digests each canonical form.
    digest = getattr(hashlib, hash_name)
    return (digest(_canonize(proof_config, loader, hash_name)).digest()
            + digest(_canonize(unsecured, loader, hash_name)).digest())


class _MldsaProofSuite:
    """Shared machinery for the two ML-DSA Data Integrity suites (one per canonicalization).

    Each serves the ML-DSA-44 and ML-DSA-65 cryptosuites of its canonicalization: signing
    picks the cryptosuite from the signing key's ``alg``; verifying reads it from the proof
    and requires the key to match it."""

    _canon: str

    def __init__(self, *, leeway_s: int = DEFAULT_LEEWAY_S, allow_pq: bool = False) -> None:
        # exactly True or exactly False, as VcJwtProofSuite: `if allow_pq:` would read the
        # strings "false" and "0" as an opt-in.
        if type(allow_pq) is not bool:
            raise ProofError(f"allow_pq must be True or False, got {type(allow_pq).__name__}")
        self._allow_pq = allow_pq
        self._leeway = leeway_seconds(leeway_s)       # fail closed, up front (0..MAX_LEEWAY_S)
        self._cryptosuites = frozenset(n for n, p in _PROFILE.items() if p[0] == self._canon)

    def _require_opt_in(self) -> None:
        """The opt-in gate (ADR-0010 D1): refuse before any parsing or crypto."""
        if not self._allow_pq:
            raise UnsupportedCryptosuite(
                f"the ML-DSA {self._canon} cryptosuites are EXPERIMENTAL and disabled: "
                f"construct the suite with allow_pq=True to opt in")
        if not mldsa_available():
            raise UnsupportedCryptosuite(
                "ML-DSA is not available in this cryptography/OpenSSL build "
                "(pip install 'openvc-core[pq]'; needs OpenSSL >= 3.5)")

    def _hash_data(
        self, unsecured: dict[str, Any], proof_config: dict[str, Any], hash_name: str,
        loader: Any,
    ) -> bytes:
        if self._canon == _RDFC:
            return _rdfc_hash_data(unsecured, proof_config, loader, hash_name)
        return _jcs_hash_data(unsecured, proof_config, hash_name)

    def _add_proof(
        self,
        credential: dict[str, Any],
        *,
        signing_key: SigningKey,
        verification_method: str,
        proof_purpose: str,
        challenge: str | None,
        domain: str | None,
        created: datetime | None,
        extra_contexts: Mapping[str, dict] | None,
    ) -> dict[str, Any]:
        self._require_opt_in()
        cryptosuite = _suite_for(self._canon, signing_key.alg)
        if cryptosuite is None:
            raise UnsupportedCryptosuite(
                f"the ML-DSA {self._canon} cryptosuites sign with ML-DSA-44 or ML-DSA-65, "
                f"got {signing_key.alg!r}")
        if "@context" not in credential:
            raise ProofMalformed("credential has no @context")
        if "proof" in credential:
            raise ProofMalformed("credential already carries a proof")
        _, _, hash_name = _PROFILE[cryptosuite]

        proof: dict[str, Any] = {
            "type": PROOF_TYPE,
            "cryptosuite": cryptosuite,
            "created": utc_iso(created, error=ProofMalformed, name="created"),
            "verificationMethod": verification_method,
            "proofPurpose": proof_purpose,
        }
        if challenge is not None:
            proof["challenge"] = challenge
        if domain is not None:
            proof["domain"] = domain
        proof_config = dict(proof)
        proof_config["@context"] = credential["@context"]

        unsecured = _unsecured(credential)
        loader = document_loader(extra_contexts) if self._canon == _RDFC else None
        data = self._hash_data(unsecured, proof_config, hash_name, loader)
        if loader is not None:
            # never sign JSON the signature would not cover (see _context_validation)
            validate_document(unsecured, proof_config, loader)
        signature = signing_key.sign(data)               # raw ML-DSA (FIPS 204, empty ctx)

        secured = copy.deepcopy(credential)
        secured["proof"] = dict(proof, proofValue=encode_multibase(signature, base=BASE64URL))
        return secured

    def _verify(
        self,
        secured: dict[str, Any],
        *,
        public_key_jwk: dict[str, Any] | None,
        resolver: Any,
        expected_proof_purpose: str | None,
        expected_challenge: str | None,
        expected_domain: str | None,
        now: datetime | None,
        extra_contexts: Mapping[str, dict] | None,
        check_temporal: bool,
    ) -> VerifiedDataIntegrity:
        self._require_opt_in()
        proof, proof_config, signature = prepare_di_proof(
            secured, proof_type=PROOF_TYPE, cryptosuite=self._cryptosuites,
            multibase=BASE64URL)
        cryptosuite = proof["cryptosuite"]
        _, alg, hash_name = _PROFILE[cryptosuite]
        check_proof_created(proof)                      # INVALID_PROOF_DATETIME (§3.1.2)

        unsecured = _unsecured(secured)
        if self._canon == _RDFC:
            check_context_before_expansion(unsecured)   # cheap and exact; before any pyld work
        jwk = public_key_jwk or resolve_verification_key(
            proof.get("verificationMethod"),
            proof_purpose=proof.get("proofPurpose"),
            resolver=resolver,
            allow_pq=True,
        )
        # The cryptosuite names the parameter set; the key must be AKP of exactly that alg.
        require_akp_alg(jwk, alg, cryptosuite=cryptosuite)
        loader = document_loader(extra_contexts) if self._canon == _RDFC else None
        data = self._hash_data(unsecured, proof_config, hash_name, loader)
        public = {"kty": "AKP", "alg": alg, "pub": jwk["pub"]}
        try:
            ok = verify_signature(
                alg=alg, public_jwk=public, signing_input=data, signature=signature)
        except (OpenvcError, ValueError, KeyError, TypeError) as exc:   # e.g. bad key length
            raise SignatureInvalid(f"{cryptosuite} proof does not verify: {exc}") from exc
        if not ok:
            raise SignatureInvalid(f"{cryptosuite} proof does not verify")
        if loader is not None:
            # The signature covers the RDF dataset; the checks below read the JSON.
            validate_document(unsecured, proof_config, loader)

        check_proof_purpose(proof, expected_proof_purpose)
        check_presentation_binding(
            proof, expected_challenge=expected_challenge, expected_domain=expected_domain)
        expired = check_validity_window(
            unsecured, proof, now=now, leeway_s=self._leeway, check_temporal=check_temporal)

        issuer = secured.get("issuer")
        issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
        subject = (secured.get("credentialSubject") or {})
        subject_id = subject.get("id") if isinstance(subject, dict) else None
        return VerifiedDataIntegrity(
            credential=secured, issuer=issuer, subject=subject_id, proof=proof,
            expired=expired)


class MldsaRdfcProofSuite(_MldsaProofSuite):
    """**EXPERIMENTAL** ``mldsa44-rdfc-2024`` / ``mldsa65-rdfc-2024``: ML-DSA over RDFC-1.0
    (needs ``pyld``, the ``[data-integrity]`` extra, and ML-DSA, the ``[pq]`` extra).

    Disabled unless built with ``allow_pq=True``: otherwise :meth:`add_proof` and
    :meth:`verify` raise :class:`UnsupportedCryptosuite` before any crypto."""

    _canon = _RDFC

    def add_proof(
        self,
        credential: dict[str, Any],
        *,
        signing_key: SigningKey,
        verification_method: str,
        proof_purpose: str = "assertionMethod",
        challenge: str | None = None,
        domain: str | None = None,
        created: datetime | None = None,
        extra_contexts: Mapping[str, dict] | None = None,
    ) -> dict[str, Any]:
        """Return a copy of *credential* secured with an ``mldsa44-rdfc-2024`` (an
        ``ML-DSA-44`` *signing_key*) or ``mldsa65-rdfc-2024`` (``ML-DSA-65``) proof.

        Parameters behave as in
        :meth:`~openvc.proof.data_integrity.DataIntegrityProofSuite.add_proof`; any
        non-bundled ``@context`` must be supplied through *extra_contexts*. The
        ``proofValue`` is multibase ``u`` (base64url-no-pad)."""
        return self._add_proof(
            credential, signing_key=signing_key, verification_method=verification_method,
            proof_purpose=proof_purpose, challenge=challenge, domain=domain, created=created,
            extra_contexts=extra_contexts)

    @budgeted_verification
    def verify(
        self,
        secured: dict[str, Any],
        *,
        public_key_jwk: dict[str, Any] | None = None,
        resolver: Any = None,
        expected_proof_purpose: str | None = "assertionMethod",
        expected_challenge: str | None = None,
        expected_domain: str | None = None,
        now: datetime | None = None,
        extra_contexts: Mapping[str, dict] | None = None,
        check_temporal: bool = True,
    ) -> VerifiedDataIntegrity:
        """Verify an ``mldsa44-rdfc-2024`` / ``mldsa65-rdfc-2024`` proof end to end.

        Key selection, proof-purpose authorization, presentation binding and the validity
        window behave as :meth:`~openvc.proof.data_integrity.DataIntegrityProofSuite.verify`.
        The resolved (or injected) key must be an ``AKP`` JWK whose ``alg`` is the
        cryptosuite's; a ``did:key`` is resolved offline with the ML-DSA code points
        enabled."""
        return self._verify(
            secured, public_key_jwk=public_key_jwk, resolver=resolver,
            expected_proof_purpose=expected_proof_purpose,
            expected_challenge=expected_challenge, expected_domain=expected_domain, now=now,
            extra_contexts=extra_contexts, check_temporal=check_temporal)


class MldsaJcsProofSuite(_MldsaProofSuite):
    """**EXPERIMENTAL** ``mldsa44-jcs-2024`` / ``mldsa65-jcs-2024``: ML-DSA over RFC 8785 JCS
    (no ``pyld``; needs ML-DSA, the ``[pq]`` extra).

    Disabled unless built with ``allow_pq=True``: otherwise :meth:`add_proof` and
    :meth:`verify` raise :class:`UnsupportedCryptosuite` before any crypto."""

    _canon = _JCS

    def add_proof(
        self,
        credential: dict[str, Any],
        *,
        signing_key: SigningKey,
        verification_method: str,
        proof_purpose: str = "assertionMethod",
        challenge: str | None = None,
        domain: str | None = None,
        created: datetime | None = None,
    ) -> dict[str, Any]:
        """Return a copy of *credential* secured with an ``mldsa44-jcs-2024`` (an
        ``ML-DSA-44`` *signing_key*) or ``mldsa65-jcs-2024`` (``ML-DSA-65``) proof.

        Parameters behave as in :meth:`~openvc.proof.di_jcs.EddsaJcsProofSuite.add_proof`.
        The ``proofValue`` is multibase ``u`` (base64url-no-pad)."""
        return self._add_proof(
            credential, signing_key=signing_key, verification_method=verification_method,
            proof_purpose=proof_purpose, challenge=challenge, domain=domain, created=created,
            extra_contexts=None)

    def verify(
        self,
        secured: dict[str, Any],
        *,
        public_key_jwk: dict[str, Any] | None = None,
        resolver: Any = None,
        expected_proof_purpose: str | None = "assertionMethod",
        expected_challenge: str | None = None,
        expected_domain: str | None = None,
        now: datetime | None = None,
        check_temporal: bool = True,
    ) -> VerifiedDataIntegrity:
        """Verify an ``mldsa44-jcs-2024`` / ``mldsa65-jcs-2024`` proof end to end; see
        :meth:`MldsaRdfcProofSuite.verify` (only the canonicalization differs)."""
        return self._verify(
            secured, public_key_jwk=public_key_jwk, resolver=resolver,
            expected_proof_purpose=expected_proof_purpose,
            expected_challenge=expected_challenge, expected_domain=expected_domain, now=now,
            extra_contexts=None, check_temporal=check_temporal)
