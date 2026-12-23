"""
openvc.proof.vp_jwt — Verifiable Presentation in JWT form (VP-JWT).

A **holder** wraps one or more credentials in a ``vp`` object and signs it: this
proves possession of the holder key and binds the presentation to a specific
verifier (``aud``) and a one-time challenge (``nonce``) so it cannot be replayed.

    holder  -> sign(credentials, holder_key, audience, nonce)   (a VP-JWT)
    verifier-> verify(vp, ..., audience, nonce)                 (holder sig + aud/nonce
                                                                 + every embedded VC)

Verification checks the holder signature (allow-listed ``{ES256, ES384, EdDSA, Ed25519}``,
plus the **EXPERIMENTAL** ML-DSA set only when the suite is built with ``allow_pq=True``), the
temporal claims, ``aud`` and ``nonce``, then **verifies each embedded credential
through the generic pipeline** (:func:`openvc.verify.verify_credential`) — so a VP
is only accepted when the holder is authentic *and* every credential in it is.

The holder key is resolved from the untrusted ``iss``/``kid`` via an injected
``resolver`` (as in the pipeline, defaulting to its ``default_resolver``), or pinned
with ``holder_key_jwk``. The resolver also serves the embedded credentials' issuers.
Before the holder key is resolved, ``verify`` applies the algorithm allow-list, the
``crit`` check and the same explicit-typing and SD-JWT-marker tests as the VC-JWT lane to
the presentation (#291).
"""
from __future__ import annotations

import time
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ._jws import parse_compact, sign_compact, verify_compact
from ._verify_common import (
    check_jwt_temporal,
    leeway_seconds,
    reject_unknown_crit,
    safe_repr,
    utc_epoch,
)
from .errors import ProofError
from .vc_jwt import (
    ALLOWED_ALGS,
    ALLOWED_ALGS_PQ,
    ClaimsInvalid,
    MalformedToken,
    SigningKey,
    UnsupportedAlgorithm,
    _reject_sd_jwt_payload,
    _reject_sd_jwt_typ,
)

DEFAULT_LEEWAY_S = 60
_VP_CONTEXT = "https://www.w3.org/ns/credentials/v2"


@dataclass(frozen=True)
class VerifiedPresentation:
    """A successfully verified VP-JWT."""
    holder: str | None
    credentials: tuple                 # a VerificationResult per embedded credential
    claims: dict[str, Any]             # the full JWT claim set (aud, nonce, vp, ...)
    vp: dict[str, Any]                 # the `vp` object


class VpJwtProofSuite:
    """Sign and verify VP-JWT holder presentations.

    *allow_pq* (**EXPERIMENTAL**, ADR-0010 D3, default ``False``) adds the ML-DSA algorithms
    (``ML-DSA-44`` / ``-65`` / ``-87``, RFC 9964) to this suite's allow-list, for signing with
    an :class:`~openvc.keys.MLDSASigningKey` and for verifying a holder ``AKP`` key — not a
    production trust path. Off, an ML-DSA presentation is rejected at the allow-list, before
    any key is resolved or any crypto runs. It must be exactly ``True`` or ``False``: a string
    such as ``"false"`` from a configuration file is refused (``ProofError``), as in
    :class:`~openvc.proof.vc_jwt.VcJwtProofSuite`. The holder signature is verified by
    :func:`openvc.keys.verify_signature`, which binds an AKP key to the header ``alg``.
    """

    def __init__(self, *, leeway_s: int = DEFAULT_LEEWAY_S, allow_pq: bool = False) -> None:
        self._leeway = leeway_seconds(leeway_s)       # fail closed, up front (0..MAX_LEEWAY_S)
        # Exactly True or exactly False (type(), never isinstance() or truthiness): the
        # string "false" from a config must not switch the opt-in on. Same rule as VC-JWT.
        if type(allow_pq) is not bool:
            raise ProofError(f"allow_pq must be True or False, got {type(allow_pq).__name__}")
        self._algs = ALLOWED_ALGS | ALLOWED_ALGS_PQ if allow_pq else ALLOWED_ALGS
        self._allow_pq = allow_pq

    # -- untrusted inspection --------------------------------------------- #

    def peek_holder(self, vp_jwt: str) -> tuple[str | None, str | None]:
        """Return (holder, kid) WITHOUT verifying. UNTRUSTED — use only to select
        which key to resolve."""
        header, payload, _, _ = parse_compact(vp_jwt)
        return self._holder_and_kid(header, payload)

    @staticmethod
    def _holder_and_kid(
        header: dict[str, Any], payload: dict[str, Any],
    ) -> tuple[str | None, str | None]:
        vp = payload.get("vp")
        holder = payload.get("iss") or (vp.get("holder") if isinstance(vp, dict) else None)
        kid = header.get("kid")
        if kid is not None and not isinstance(kid, str):     # as VcJwtProofSuite.peek_issuer
            raise MalformedToken("kid must be a string")
        return (holder if isinstance(holder, str) else None), kid

    # -- holder presentation ---------------------------------------------- #

    def sign(
        self,
        credentials: list,
        *,
        holder_key: SigningKey,
        audience: str,
        nonce: str,
        holder: str | None = None,
        expires_in_s: int | None = None,
    ) -> str:
        """Wrap *credentials* (VC-JWT / SD-JWT strings, or Data Integrity dicts) in a
        VP-JWT signed by *holder_key*, bound to *audience* and *nonce*. The key's ``alg``
        is allow-listed before signing (``UnsupportedAlgorithm``); an ML-DSA key needs a
        suite built with ``allow_pq=True`` (EXPERIMENTAL)."""
        now = int(time.time())
        holder_id = holder or holder_key.kid.split("#", 1)[0]
        vp = {
            "@context": [_VP_CONTEXT],
            "type": ["VerifiablePresentation"],
            "verifiableCredential": list(credentials),
            "holder": holder_id,
        }
        payload: dict[str, Any] = {
            "iss": holder_id, "aud": audience, "nonce": nonce,
            "nbf": now, "iat": now, "vp": vp,
        }
        if expires_in_s is not None:
            payload["exp"] = now + expires_in_s
        header = {"alg": holder_key.alg, "typ": "JWT", "kid": holder_key.kid}
        return sign_compact(header, payload, signing_key=holder_key, allowed_algs=self._algs)

    # -- verification ------------------------------------------------------ #

    def verify(
        self,
        vp_jwt: str,
        *,
        audience: str,
        nonce: str,
        holder_key_jwk: dict[str, Any] | None = None,
        resolver: Any = None,
        expected_holder: str | None = None,
        require_holder_binding: bool = False,
        now: datetime | None = None,
        **credential_verify_kwargs: Any,
    ) -> VerifiedPresentation:
        """Verify a VP-JWT end to end: the holder signature, temporal claims,
        ``aud`` and ``nonce``, then every embedded credential via
        :func:`openvc.verify.verify_credential` (passing *resolver* and any
        *credential_verify_kwargs*, e.g. ``policy=`` / ``resolve_status_list=``).

        The holder key is *holder_key_jwk* if given, else resolved from the peeked
        ``iss``/``kid`` through *resolver*. *resolver* defaults to
        :func:`openvc.verify.default_resolver`, as in ``verify_credential``. A pinned
        holder key never goes through it, but the embedded credentials' issuers
        still do.

        *now* pins the instant at which the presentation's **own** ``exp``/``nbf``/``iat``
        are judged, plus the suite's leeway (``None``: the current time; a naive datetime
        is UTC). It does not reach the embedded credentials, which follow *policy*: pin
        ``policy.now`` too (:class:`openvc.verify.VerificationPolicy` says which of their
        checks honour it; a JOSE credential's own dates use the current time).

        **Holder binding.** By default (``require_holder_binding=False``) this proves
        the *holder* signed the presentation and each credential is *valid*, but does
        NOT require the credentials to have been issued to that holder — a holder can
        legitimately present a third party's credential. Set
        ``require_holder_binding=True`` to additionally require every embedded
        credential's ``credentialSubject.id`` to equal the holder, so a presenter
        cannot pass off a credential issued to someone else as their own. (Off by
        default to match ``SdJwtVcProofSuite``'s ``require_key_binding``.) The
        holder's identity is authenticated only in resolver mode (the key is
        resolved *from* ``iss``); with a **pinned** ``holder_key_jwk`` the ``iss``
        is signer-supplied, so *expected_holder* must be given to bind and to trust
        the returned holder. *expected_holder*, if set, requires ``iss`` to equal
        it. *audience* and *nonce* are required and must be non-empty — VP-JWT has
        no unbound mode.

        A VP with no ``verifiableCredential`` (VCDM allows one, e.g. DID Auth) verifies
        with an empty *credentials* tuple — a caller that needs a credential must check
        for one (:func:`openvc.openid4vp.verify_vp_token` does). A
        ``verifiableCredential`` that is neither a credential nor an array (a number,
        a bool, ``null``) raises ``ClaimsInvalid``.

        **Nested SD-JWT VCs.** An embedded SD-JWT VC (bare, or inside an
        ``EnvelopedVerifiableCredential``) that carries a Key Binding JWT has it
        verified against **this** presentation's *audience* and *nonce* — whatever
        ``audience``/``nonce`` a passed ``policy`` holds — so its result's
        ``key_bound=True`` means bound to this exchange. A KB-JWT made for another
        verifier or nonce fails the whole presentation (``ClaimsInvalid``). One with no
        KB-JWT reports ``key_bound=False``: the VP signature authenticates the presenter,
        never the credential's ``cnf`` key. If you need that, pass
        ``policy=VerificationPolicy(require_key_binding=True)``, or use
        *require_holder_binding*."""
        if not audience or not nonce:
            raise ClaimsInvalid("VP-JWT verify requires a non-empty audience and nonce")

        # As the VC-JWT lane, in the same order: algorithm allow-list, `crit`, then explicit
        # typing — a JWS typed (or built) as an SD-JWT issuer JWT is not a VP-JWT (#291).
        # All before any key is resolved; verify_compact repeats the first two on the
        # signature path.
        header_peek, payload_peek, _, _ = parse_compact(vp_jwt)
        alg = header_peek.get("alg")
        if not isinstance(alg, str) or alg not in self._algs:
            raise UnsupportedAlgorithm(f"algorithm {safe_repr(alg)} is not permitted")
        reject_unknown_crit(header_peek)
        _reject_sd_jwt_typ(header_peek)
        _reject_sd_jwt_payload(payload_peek)

        # the resolver serves the holder key (unless pinned) and the cascade, which
        # resolves every embedded credential's issuer even when the holder key IS
        # pinned: default it like verify_credential does (batch_resolvers needs one)
        if resolver is None:
            from ..verify import default_resolver
            resolver = default_resolver(allow_pq=self._allow_pq)

        pinned = holder_key_jwk is not None
        if holder_key_jwk is None:
            holder_key_jwk = self._resolve_holder_key(header_peek, payload_peek, resolver)
        header, claims = verify_compact(
            vp_jwt, public_key_jwk=holder_key_jwk, allowed_algs=self._algs)

        self._check_temporal(claims, now=now)
        self._check_audience(claims.get("aud"), audience)
        if claims.get("nonce") != nonce:
            raise ClaimsInvalid("nonce does not match the expected challenge")

        vp = claims.get("vp")
        if not isinstance(vp, dict):
            raise ClaimsInvalid("VP-JWT has no `vp` object")
        holder = claims.get("iss") or vp.get("holder")
        if not isinstance(holder, str) or not holder:
            raise ClaimsInvalid("VP-JWT has no holder (iss / vp.holder)")
        if vp.get("holder") and vp.get("holder") != holder:
            raise ClaimsInvalid("vp.holder does not match iss")
        if expected_holder is not None and holder != expected_holder:
            raise ClaimsInvalid(f"holder {holder!r} != expected {expected_holder!r}")

        # binding is sound only against an AUTHENTICATED holder: resolver mode binds
        # iss to the key; a pinned key does not, so it needs expected_holder (checked
        # up front, before the cascade even runs)
        if require_holder_binding and pinned and expected_holder is None:
            raise ClaimsInvalid(
                "require_holder_binding with a pinned holder key needs "
                "expected_holder to authenticate the presenter")

        from ..cache import batch_resolvers
        from ..verify import verify_credential
        # VCDM: `verifiableCredential` is optional (a VP with none, e.g. DID Auth, stays
        # valid here), else one credential or an array. Any other shape — a number, a
        # bool, an explicit null — is a malformed presentation, not an empty one.
        raw = vp.get("verifiableCredential", [])
        if isinstance(raw, (str, dict)):
            entries = [raw]
        elif isinstance(raw, list):
            entries = raw
        else:
            raise ClaimsInvalid(
                f"vp.verifiableCredential must be a credential or an array, "
                f"not {type(raw).__name__}")
        # Dedupe resolution across the embedded credentials: a VP whose 5 credentials share
        # an issuer resolves that DID once, not five times (and fetches+verifies a shared
        # status list once). The cascade stays fail-fast — a VP is valid only if *every*
        # credential is — so the first failure still propagates.
        cascade_kwargs = dict(credential_verify_kwargs)
        # A nested SD-JWT VC's KB-JWT, if any, must be bound to THIS presentation's
        # aud + nonce — else key_bound=True would vouch for a holder proof made for
        # another verifier. Set after the copy, so no passed kwarg can widen it.
        cascade_kwargs["_kb_binding"] = (audience, nonce)
        shared = batch_resolvers(
            resolver,
            resolve_status_list=cascade_kwargs.pop("resolve_status_list", None),
            resolve_status_list_token=cascade_kwargs.pop("resolve_status_list_token", None),
            resolve_credential_schema=cascade_kwargs.pop("resolve_credential_schema", None),
            jwt_vc_issuer_fetch=cascade_kwargs.pop("jwt_vc_issuer_fetch", None),
        )
        results = tuple(
            verify_credential(entry, **shared, **cascade_kwargs) for entry in entries)

        if require_holder_binding:
            for result in results:
                if not result.subject or result.subject != holder:
                    raise ClaimsInvalid(
                        f"credential subject {safe_repr(result.subject)} is not the holder "
                        f"{holder!r} (holder binding required)")

        return VerifiedPresentation(
            holder=holder, credentials=results, claims=claims, vp=vp)

    # -- internals --------------------------------------------------------- #

    def _resolve_holder_key(
        self, header: dict[str, Any], payload: dict[str, Any], resolver: Any,
    ) -> dict[str, Any]:
        holder, kid = self._holder_and_kid(header, payload)
        if not holder:
            raise MalformedToken("VP-JWT has no holder (iss / vp.holder) to resolve")
        from ..verify import KeyResolutionFailed, _resolve_jose_key
        try:
            return _resolve_jose_key(resolver, holder, kid, purpose="authentication")
        except KeyResolutionFailed as exc:
            raise ClaimsInvalid(f"could not resolve holder key: {exc}") from exc

    def _check_temporal(self, claims: dict[str, Any], *, now: datetime | None) -> None:
        # single-sourced with the other JOSE suites: a present exp/nbf/iat must be a
        # finite number (null included), and a future iat is rejected. No waiver here —
        # policy.require_not_expired reaches only the embedded credentials.
        # An unpinned clock stays None (unrounded); a pin is read as for the KB-JWT (#402).
        current = None if now is None else utc_epoch(now, error=ClaimsInvalid)
        check_jwt_temporal(claims, leeway_s=self._leeway, subject="presentation", now=current)

    @staticmethod
    def _check_audience(aud: Any, expected: str) -> None:
        ok = aud == expected or (isinstance(aud, list) and expected in aud)
        if not ok:
            raise ClaimsInvalid(f"aud {safe_repr(aud)} != expected verifier {expected!r}")


__all__ = [
    "VerifiedPresentation",
    "VpJwtProofSuite",
]
