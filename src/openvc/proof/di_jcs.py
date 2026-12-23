"""
openvc.proof.di_jcs — the JCS Data Integrity cryptosuites (``eddsa-jcs-2022`` and
``ecdsa-jcs-2019``).

Same Data Integrity flow as :mod:`openvc.proof.data_integrity` — ::

    hashData = SHA-256(canonicalize(proofConfig)) ‖ SHA-256(canonicalize(unsecuredDocument))

sign it, embed the signature as a multibase ``proofValue`` — but the canonical
form is **RFC 8785 JCS** (:mod:`openvc.proof._jcs`) instead of RDF N-Quads. That
makes these a whole-document Data Integrity path with **no ``pyld`` dependency**:
the JCS suites canonicalize pure-stdlib. ``eddsa-jcs-2022`` signs Ed25519;
``ecdsa-jcs-2019`` signs ECDSA over SHA-256 (P-256) or SHA-384 (P-384) — raw R‖S,
like the JOSE path — the digest chosen by the key's curve.

The two suites share every step except the key algorithm, so they are one base
class parameterised by ``(_cryptosuite, _alg)``; :class:`DataIntegrityProofSuite`
(the RDF ``eddsa-rdfc-2022`` path, pinned byte-for-byte to the W3C vectors) is left
untouched.
"""
from __future__ import annotations

import copy
import hashlib
from datetime import datetime
from typing import Any

from ..errors import OpenvcError
from ..keys import verify_signature
from ..multibase import encode_multibase
from ._jcs import JcsError, canonicalize
from ._verify_common import (
    ALG_PROFILE,
    DEFAULT_LEEWAY_S,
    check_presentation_binding,
    check_proof_purpose,
    check_validity_window,
    leeway_seconds,
    match_alg,
    prepare_di_proof,
    resolve_verification_key,
    utc_iso,
)
from .data_integrity import PROOF_TYPE, VerifiedDataIntegrity, _unsecured
from .errors import ProofMalformed, SignatureInvalid, UnsupportedCryptosuite
from .vc_jwt import SigningKey

__all__ = [
    "EddsaJcsProofSuite",
    "EcdsaJcsProofSuite",
    "EDDSA_JCS_CRYPTOSUITE",
    "ECDSA_JCS_CRYPTOSUITE",
]

EDDSA_JCS_CRYPTOSUITE = "eddsa-jcs-2022"
ECDSA_JCS_CRYPTOSUITE = "ecdsa-jcs-2019"


# The JOSE-alg -> (kty, crv, digest) table and the key->alg matcher are shared with the
# RDF ECDSA suite (di_ecdsa_rdfc) via _verify_common.ALG_PROFILE / match_alg, so the
# curve->digest rule is single-sourced. The digest is used for BOTH halves of hashData.


def _hash_data(
    unsecured: dict[str, Any], proof_config: dict[str, Any], hash_name: str,
) -> bytes:
    """``hashData = H(JCS(proofConfig)) ‖ H(JCS(unsecuredDocument))`` where ``H`` is
    *hash_name* (SHA-256 or, for ecdsa-jcs-2019 over P-384, SHA-384).

    Identical shape to the RDF suite's ``_hash_data``, only the canonicalizer
    differs — so a proof produced here verifies against any implementation that
    reads eddsa-jcs-2022 / ecdsa-jcs-2019.

    A document that cannot be JCS-canonicalized — a non-finite number (``json``
    accepts ``NaN``/``Infinity`` by default), an integer whose digits JCS would change,
    a non-JSON value type, or hostile deep nesting — fails **closed** as
    :class:`ProofMalformed` rather than leaking a bare ``JcsError`` /
    ``RecursionError`` past the ``ProofError`` contract.
    """
    digest = getattr(hashlib, hash_name)
    try:
        return (digest(canonicalize(proof_config)).digest()
                + digest(canonicalize(unsecured)).digest())
    except (JcsError, RecursionError, ValueError, TypeError) as exc:
        raise ProofMalformed(f"document is not JCS-canonicalizable: {exc}") from exc


class _JcsProofSuite:
    """Shared machinery for the JCS Data Integrity cryptosuites.

    Subclasses set ``_cryptosuite`` (the ``proof.cryptosuite`` string) and
    ``_allowed_algs`` (the JOSE algs the key may use — ``{"EdDSA"}`` for
    eddsa-jcs-2022, ``{"ES256", "ES384"}`` for ecdsa-jcs-2019). The digest and the
    accepted JWK ``kty``/``crv`` follow from the alg via the shared
    ``_verify_common.ALG_PROFILE`` / ``match_alg``, so a cross-type key (e.g. an Ed25519
    key under an ``ecdsa`` cryptosuite) fails closed before it can crash inside the verifier.
    """

    _cryptosuite: str
    _allowed_algs: frozenset[str]

    def __init__(self, *, leeway_s: int = DEFAULT_LEEWAY_S) -> None:
        self._leeway = leeway_seconds(leeway_s)       # fail closed, up front (0..MAX_LEEWAY_S)

    def _match_alg(self, jwk: dict[str, Any]) -> str:
        """The allowed alg whose (kty, crv) matches *jwk*, or fail closed."""
        return match_alg(jwk, self._allowed_algs, cryptosuite=self._cryptosuite)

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
        """Return a copy of *credential* secured with a JCS Data Integrity proof.

        *verification_method* is embedded verbatim (a did:key / did:web URL a
        verifier can resolve). For a presentation proof (``proof_purpose=
        "authentication"``) pass *challenge* / *domain* to bind it to a verifier
        session; both are covered by the signature. The input is not mutated.
        Unlike the RDF suite this needs no ``@context`` term resolution, but the
        document must still carry ``@context`` — it is canonicalized (and signed)
        as an ordinary member, so tampering with it breaks the proof.

        JCS signs a number as an IEEE 754 double. An integer past ±2^53 whose digits are
        not the ones it signs is :class:`ProofMalformed`: carry a longer identifier as a
        string (RFC 8785 §3.1). For a presentation that includes the credentials inside it,
        whatever proof they have.

        *created* is a ``datetime`` or ``None`` (the current UTC time): a naive value is
        UTC, never the host's local time, an aware one is converted, and the signed
        string is whole seconds (truncated). Anything else, or a value with no UTC
        equivalent, is :class:`ProofMalformed` before anything is signed. No openvc
        verifier reads ``created`` back.
        """
        if signing_key.alg not in self._allowed_algs:
            raise UnsupportedCryptosuite(
                f"{self._cryptosuite} requires one of {sorted(self._allowed_algs)}, "
                f"got {signing_key.alg!r}")
        if "@context" not in credential:
            raise ProofMalformed("credential has no @context")
        if "proof" in credential:
            raise ProofMalformed("credential already carries a proof")

        proof: dict[str, Any] = {
            "type": PROOF_TYPE,
            "cryptosuite": self._cryptosuite,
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

        hash_name = ALG_PROFILE[signing_key.alg][2]
        data = _hash_data(_unsecured(credential), proof_config, hash_name)
        signature = signing_key.sign(data)           # raw Ed25519 / ES256 R‖S / ES384 R‖S

        secured = copy.deepcopy(credential)
        secured["proof"] = dict(proof, proofValue=encode_multibase(signature))
        return secured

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
        """Verify the embedded JCS proof end to end.

        Key selection, proof-purpose authorization, presentation binding and the
        validity window behave exactly as :meth:`DataIntegrityProofSuite.verify`;
        only the canonicalization (JCS, not RDF) and the accepted ``cryptosuite``
        differ.
        """
        proof, proof_config, signature = prepare_di_proof(
            secured, proof_type=PROOF_TYPE, cryptosuite=self._cryptosuite)

        unsecured = _unsecured(secured)
        jwk = public_key_jwk or resolve_verification_key(
            proof.get("verificationMethod"),
            proof_purpose=proof.get("proofPurpose"),
            resolver=resolver,
        )
        # The resolved key's (kty, crv) picks the alg + digest — and rejects a
        # cross-type key (e.g. an OKP key under ecdsa) before verify_signature would
        # read a wrong JWK member (an OKP key has no "y") and crash.
        alg = self._match_alg(jwk)
        data = _hash_data(unsecured, proof_config, ALG_PROFILE[alg][2])
        try:
            ok = verify_signature(
                alg=alg, public_jwk=jwk, signing_input=data, signature=signature)
        except (OpenvcError, ValueError, KeyError) as exc:   # e.g. wrong-length R‖S, bad key
            raise SignatureInvalid(
                f"{self._cryptosuite} proof does not verify: {exc}") from exc
        if not ok:
            raise SignatureInvalid(f"{self._cryptosuite} proof does not verify")

        check_proof_purpose(proof, expected_proof_purpose)
        check_presentation_binding(
            proof, expected_challenge=expected_challenge, expected_domain=expected_domain)
        expired = check_validity_window(
            unsecured, proof, now=now, leeway_s=self._leeway,
            check_temporal=check_temporal)

        issuer = secured.get("issuer")
        issuer = issuer.get("id") if isinstance(issuer, dict) else issuer
        subject = (secured.get("credentialSubject") or {})
        subject_id = subject.get("id") if isinstance(subject, dict) else None
        return VerifiedDataIntegrity(
            credential=secured, issuer=issuer, subject=subject_id, proof=proof,
            expired=expired)


class EddsaJcsProofSuite(_JcsProofSuite):
    """Data Integrity ``eddsa-jcs-2022``: Ed25519 over RFC 8785 JCS (no ``pyld``)."""

    _cryptosuite = EDDSA_JCS_CRYPTOSUITE
    _allowed_algs = frozenset({"EdDSA"})


class EcdsaJcsProofSuite(_JcsProofSuite):
    """Data Integrity ``ecdsa-jcs-2019``: ECDSA over RFC 8785 JCS (no ``pyld``).

    Whole-document (non-selective) ECDSA Data Integrity — **P-256/SHA-256** (ES256) or
    **P-384/SHA-384** (ES384), selected by the signing/verification key's curve. Unlike
    its selective-disclosure sibling :mod:`openvc.proof.ecdsa_sd` it needs no ``pyld``.
    """

    _cryptosuite = ECDSA_JCS_CRYPTOSUITE
    _allowed_algs = frozenset({"ES256", "ES384"})
