"""
openvc.resolvers — blessed, SSRF-guarded default resolvers for the status and
schema fetch paths.

:func:`~openvc.verify.verify_credential`'s ``resolve_status_list``,
``resolve_status_list_token`` and ``resolve_credential_schema`` are **caller-injected**:
the transport, the SSRF policy for each issuer-named host, and — for status — the
proof verification of the fetched list are the caller's concern, so
``openvc.fetch``'s guard protects these URLs only if you pass a guarded fetch. That
makes the secure path the *opt-in* path.

These factories are the safe drop-in that makes the secure path the *easy* path:
they fetch through the SSRF-guarded https fetch (``openvc.fetch``: https-only,
private/loopback/link-local blocked, redirects refused, connection pinned to the
validated IP) and — for status — **verify** the fetched status list through the
pipeline before trusting it. Pass one of these to ``verify_credential``; a custom
resolver deliberately opts out of the guard.

    from openvc import verify_credential
    from openvc.resolvers import (default_status_list_resolver,
                                  default_credential_schema_resolver)

    verify_credential(
        cred, resolver=reg,
        resolve_status_list=default_status_list_resolver(resolver=reg),
        resolve_credential_schema=default_credential_schema_resolver())

**Caching for high-volume verification.** A default status resolver **fetches and
re-verifies** the status list on every call — a batch of N credentials from one issuer
would otherwise download and verify one shared list N times. :func:`openvc.verify.verify_many`
(and its async twin) already deduplicate this *within a call* via
:func:`openvc.cache.batch_resolvers` (each distinct issuer / status list resolved once). For
repeated **single** ``verify_credential`` calls in a long-lived verifier, wrap your resolvers
with :func:`openvc.cache.cached_resolve` (a short-TTL memo) and your DID resolver with
:class:`openvc.cache.CachingDidResolver`, so a hot status list / DID document is not refetched
per credential.
"""
from __future__ import annotations

import json
from typing import Any

from . import _json
from .fetch import (
    https_bytes_fetch,
    https_bytes_fetch_async,
    https_text_fetch,
    https_text_fetch_async,
)
from .proof._verify_common import leeway_seconds
from .schema import AsyncResolveCredentialSchema, ResolveCredentialSchema
from .status import (
    AsyncResolveStatusList,
    AsyncResolveStatusListToken,
    ResolveStatusList,
    ResolveStatusListToken,
    StatusListError,
)
from .type_metadata import ResolveTypeMetadata


def _check_allow_pq(allow_pq: Any) -> bool:
    """*allow_pq* (**EXPERIMENTAL**, ADR-0010) for a status-list resolver: exactly ``True``
    or ``False`` (type(), never truthiness), else :class:`StatusListError` when the
    resolver is built. ``True`` lets the fetched list be signed with ML-DSA (the W3C list
    through ``VerificationPolicy(allow_pq=True)``, the IETF token through
    ``verify_status_list_token(..., allow_pq=True)``) and opts in the default DID
    resolver built when *resolver* is ``None``. It is the resolver's own switch: the
    pipeline's ``policy.allow_pq`` does not reach a resolver you built."""
    if type(allow_pq) is not bool:
        raise StatusListError(f"allow_pq must be True or False, got {type(allow_pq).__name__}")
    return allow_pq


def default_credential_schema_resolver(
    *, fetch: Any = https_bytes_fetch,
) -> ResolveCredentialSchema:
    """A ``resolve_credential_schema`` that fetches the raw schema bytes over the
    SSRF-guarded https fetch. Returning bytes lets the pipeline verify a
    ``credentialSchema.digestSRI`` over the exact response before parsing."""
    def resolve(url: str) -> bytes:
        return fetch(url)
    return resolve


def default_type_metadata_resolver(
    *, fetch: Any = https_bytes_fetch,
) -> ResolveTypeMetadata:
    """A ``resolve`` for :func:`openvc.type_metadata.validate_type_metadata` that
    fetches the raw Type Metadata bytes from a ``vct`` / ``extends`` URL over the
    SSRF-guarded https fetch. Returning the exact bytes lets ``vct#integrity`` /
    ``extends#integrity`` be verified over the response before parsing."""
    def resolve(url: str) -> bytes:
        return fetch(url)
    return resolve


def default_status_list_resolver(
    *, resolver: Any = None, jwt_vc_issuer_fetch: Any = None,
    leeway_s: int = 60, extra_contexts: Any = None, fetch: Any = https_text_fetch,
    expected_issuer: str | None = None, allow_pq: bool = False,
) -> ResolveStatusList:
    """A ``resolve_status_list`` (W3C Bitstring) that fetches the status-list
    credential over the SSRF-guarded https fetch and **verifies** it through the
    pipeline before returning it — a fetched-but-unverified status list would let a
    forged one clear revocation. Status-of-status recursion is turned off
    (``require_status=False``); *resolver* resolves the status issuer's key.

    The returned body names its issuer: a list whose body names a different one than its
    signer is refused (``ClaimsInvalid`` on a VC-JWT or ``vc+sd-jwt`` list, where the
    pipeline reconciles ``iss`` and ``issuer`` first; ``StatusListError`` on a
    ``dc+sd-jwt`` list, where it does not), and one whose body names no one (the issuer is
    in the JWT ``iss`` only) gets the verified signer filled in, on a copy, so
    ``require_status_issuer_binding`` can bind it (ADR-0006, #226). A body that names no
    ``id`` gets the JWT ``jti`` filled in the same way, so the status check can bind the
    list to the URL the entry named (#377).

    *allow_pq* (**EXPERIMENTAL**, ADR-0010, default ``False``) accepts a list signed with
    ML-DSA. It is this resolver's own switch, exactly ``True`` or ``False``: the
    pipeline's ``policy.allow_pq`` does not reach it."""
    leeway_s = leeway_seconds(leeway_s, error=StatusListError)
    allow_pq = _check_allow_pq(allow_pq)

    def resolve(url: str) -> dict:
        from .verify import VerificationPolicy, verify_credential
        credential = _as_credential(fetch(url))
        _require_expected_issuer(_claimed_list_issuer(credential), expected_issuer)
        result = verify_credential(
            credential, resolver=resolver, jwt_vc_issuer_fetch=jwt_vc_issuer_fetch,
            policy=VerificationPolicy(require_status=False, leeway_s=leeway_s,
                                      allow_pq=allow_pq),
            extra_contexts=extra_contexts)
        return authenticated_status_list(result)
    return resolve


def default_status_list_token_resolver(
    *, resolver: Any = None, jwt_vc_issuer_fetch: Any = None,
    leeway_s: int = 60, fetch: Any = https_text_fetch,
    expected_issuer: str | None = None, allow_pq: bool = False,
) -> ResolveStatusListToken:
    """A ``resolve_status_list_token`` (IETF) that fetches the ``statuslist+jwt``
    token over the SSRF-guarded https fetch, resolves the issuer key, verifies the
    token (typ + signature + ``exp`` + ``sub`` == the fetched URI, the IETF
    anti-swap check), and returns its claims. *allow_pq* (**EXPERIMENTAL**) accepts an
    ML-DSA-signed token, as on :func:`default_status_list_resolver`."""
    leeway_s = leeway_seconds(leeway_s, error=StatusListError)
    allow_pq = _check_allow_pq(allow_pq)

    def resolve(uri: str) -> dict:
        from .proof._jws import parse_compact
        from .status import StatusListError, verify_status_list_token
        from .verify import _resolve_jose_key, default_resolver
        token = fetch(uri).strip()
        header, payload, _, _ = parse_compact(token)
        iss, kid = payload.get("iss"), header.get("kid")
        if not isinstance(iss, str) or not iss:
            raise StatusListError(
                "status list token has no string `iss` to resolve its key")
        _require_expected_issuer(iss, expected_issuer)
        reg = resolver if resolver is not None else default_resolver(allow_pq=allow_pq)
        jwk = _resolve_jose_key(reg, iss, kid, jwt_vc_issuer_fetch)
        return verify_status_list_token(
            token, public_key_jwk=jwk, expected_uri=uri, leeway_s=leeway_s,
            allow_pq=allow_pq)
    return resolve


def authenticated_status_list(result: Any) -> dict:
    """The body a ``resolve_status_list`` must return for a W3C status list it verified
    with :func:`openvc.verify.verify_credential` (or the async twin): *result* is that
    call's ``VerificationResult``. **A custom resolver must return this, not
    ``result.credential``**: it fills in, on a copy, the two identities the status check
    binds on and the VCDM 1.1 JWT encoding keeps in the envelope — the authenticated
    ``issuer`` where the body names no one (ADR-0006, #226) and the ``id`` a VC-JWT list
    carries only in ``jti`` (#377). The blessed resolvers of this module call it.

        def resolve(url):
            return authenticated_status_list(
                verify_credential(fetch(url), policy=VerificationPolicy(require_status=False)))

    The ``issuer`` the body names is the issuer the pipeline authenticated
    (``result.issuer``). The ADR-0006 binding reads that field from the body, and an IETF
    SD-JWT's ``issuer`` claim is not reconciled with its ``iss``: a list signed by A that
    names B must not pass as B's.

    * A body whose ``issuer`` names someone else is refused (``StatusListError``; a VC-JWT
      or ``vc+sd-jwt`` list never gets here with one, the pipeline having refused the
      ``iss`` / ``issuer`` conflict with ``ClaimsInvalid`` first).
    * A body that names the signer is returned as it is.
    * A body that names no one (``issuer`` absent, or an object with no ``id`` / ``@id``,
      which is what the VCDM 1.1 JWT encoding leaves behind when it moves the issuer's
      id to ``iss``) gets ``result.issuer`` filled in, on a copy: the signer is the only
      identity the list has proved. The binding then compares that signer with the
      credential's issuer, so a list signed by an attacker is still refused, naming the
      attacker (#226).

    The same for the list's ``id``: the status check binds the list to the entry that
    named it by comparing its ``id`` with the entry's ``statusListCredential`` (#377), and
    the VCDM 1.1 JWT encoding moves the credential's id to ``jti``, which the VC-JWT lane
    never copies back into ``vc.id``. A body with no ``id`` gets a string ``jti`` filled in,
    on a copy; a present ``id`` is left alone (the lane has already refused a ``jti`` that
    differs from it), and a body with neither stays id-less, bound by issuer and types.

    ``result.credential`` is never written to: it is the verified claim set, and an
    SD-JWT result shares it with ``result.claims``."""
    from .proof._verify_common import issuer_identifiers, safe_repr
    credential: dict = _identified_list(result.credential, getattr(result, "claims", None))
    signer = result.issuer
    if "issuer" not in credential:
        return {**credential, "issuer": signer} if _is_identity(signer) else credential
    issuer = credential["issuer"]
    identifiers = issuer_identifiers(issuer)
    if any(name != signer for name in identifiers):
        from .status import StatusListError
        raise StatusListError(
            f"status list names issuer {safe_repr(issuer)} "
            f"but is signed by {signer!r}")
    if identifiers or not isinstance(issuer, dict) or not _is_identity(signer):
        return credential
    return {**credential, "issuer": {**issuer, "id": signer}}


_authenticated_list = authenticated_status_list        # the name the 1.31.0 / 1.35.0 work used


def _identified_list(credential: dict, claims: Any) -> dict:
    """*credential* with the ``id`` its JWT envelope carries, when the body has none (under
    either spelling, ``id`` or ``@id``) and the envelope's ``jti`` is a non-empty string —
    on a copy. The W3C status check compares that ``id`` with the entry's
    ``statusListCredential``; without it a VCDM 1.1 VC-JWT list would be bound by issuer
    and types only."""
    if "id" in credential or "@id" in credential or not isinstance(claims, dict):
        return credential
    jti = claims.get("jti")
    return {**credential, "id": jti} if isinstance(jti, str) and jti else credential


def _is_identity(signer: Any) -> bool:
    """Whether *signer* can stand as an issuer id: a non-empty string. Every lane that
    reaches :func:`_authenticated_list` reports one; this keeps a missing one failing
    closed at the binding ("no issuer to bind against") rather than filling in garbage."""
    return isinstance(signer, str) and bool(signer)


def _require_expected_issuer(claimed: str | None, expected: str | None) -> None:
    """Refuse a foreign-issuer list before its key is resolved (skip-work).

    Never admits a list: only skips the second hop when both issuers are
    readable strings and differ. Unreadable values leave the decision to the
    authenticated binding check after verification.
    """
    if expected is None or claimed is None:
        return
    if claimed != expected:
        from .status import StatusListError
        raise StatusListError(
            f"status list issuer {claimed!r} does not match expected issuer {expected!r}")


def _claimed_list_issuer(credential: Any) -> str | None:
    if isinstance(credential, dict):
        issuer = credential.get("issuer")
        if isinstance(issuer, str):
            return issuer
        if isinstance(issuer, dict):
            ident = issuer.get("id")
            return ident if isinstance(ident, str) else None
        return None
    if isinstance(credential, str):
        from .proof._jws import parse_compact
        try:
            _, payload, _, _ = parse_compact(credential.strip())
        except Exception:  # noqa: BLE001 — skip-work; unverified parse
            return None
        iss = payload.get("iss")
        if isinstance(iss, str):
            return iss
        vc = payload.get("vc")
        if isinstance(vc, dict):
            inner = vc.get("issuer")
            if isinstance(inner, str):
                return inner
            if isinstance(inner, dict):
                ident = inner.get("id")
                return ident if isinstance(ident, str) else None
    return None


def _as_credential(raw: str) -> Any:
    """A fetched status-list credential is JSON (Data Integrity) or a compact JWS
    (VC-JWT): return a dict for the former, the JWS string for the latter."""
    text = raw.strip()
    try:
        obj = _json.loads(text)
    except (ValueError, json.JSONDecodeError, RecursionError):
        return text
    return obj if isinstance(obj, dict) else text


# --------------------------------------------------------------------------- #
# Async variants (additive — see docs/adr/ADR-0002-async-verification.md). Same
# guards and same status-verification, over the async fetch + async pipeline.
# --------------------------------------------------------------------------- #

def default_credential_schema_resolver_async(
    *, fetch: Any = https_bytes_fetch_async,
) -> AsyncResolveCredentialSchema:
    """Async :func:`default_credential_schema_resolver` — fetches the raw schema
    bytes over the SSRF-guarded async https fetch."""
    async def resolve(url: str) -> bytes:
        return await fetch(url)
    return resolve


def default_status_list_resolver_async(
    *, resolver: Any = None, jwt_vc_issuer_fetch: Any = None,
    leeway_s: int = 60, extra_contexts: Any = None, fetch: Any = https_text_fetch_async,
    expected_issuer: str | None = None, allow_pq: bool = False,
) -> AsyncResolveStatusList:
    """Async :func:`default_status_list_resolver` — fetches the status-list credential
    over the SSRF-guarded async fetch and **verifies** it through the async pipeline
    before returning it. *resolver* is an :class:`AsyncDidResolver`. The returned body
    names its issuer and its ``id`` exactly as :func:`default_status_list_resolver`'s
    does."""
    leeway_s = leeway_seconds(leeway_s, error=StatusListError)
    allow_pq = _check_allow_pq(allow_pq)

    async def resolve(url: str) -> dict:
        from .aio import verify_credential_async
        from .verify import VerificationPolicy
        credential = _as_credential(await fetch(url))
        _require_expected_issuer(_claimed_list_issuer(credential), expected_issuer)
        result = await verify_credential_async(
            credential, resolver=resolver, jwt_vc_issuer_fetch=jwt_vc_issuer_fetch,
            policy=VerificationPolicy(require_status=False, leeway_s=leeway_s,
                                      allow_pq=allow_pq),
            extra_contexts=extra_contexts)
        return authenticated_status_list(result)
    return resolve


def default_status_list_token_resolver_async(
    *, resolver: Any = None, jwt_vc_issuer_fetch: Any = None,
    leeway_s: int = 60, fetch: Any = https_text_fetch_async,
    expected_issuer: str | None = None, allow_pq: bool = False,
) -> AsyncResolveStatusListToken:
    """Async :func:`default_status_list_token_resolver` — fetches the ``statuslist+jwt``
    over the SSRF-guarded async fetch, resolves the issuer key via the async pipeline,
    and verifies the token (typ + signature + ``exp`` + ``sub`` == the fetched URI)."""
    leeway_s = leeway_seconds(leeway_s, error=StatusListError)
    allow_pq = _check_allow_pq(allow_pq)

    async def resolve(uri: str) -> dict:
        from .aio import _resolve_jose_key_async, default_async_resolver
        from .proof._jws import parse_compact
        from .status import StatusListError, verify_status_list_token
        token = (await fetch(uri)).strip()
        header, payload, _, _ = parse_compact(token)
        iss, kid = payload.get("iss"), header.get("kid")
        if not isinstance(iss, str) or not iss:
            raise StatusListError(
                "status list token has no string `iss` to resolve its key")
        _require_expected_issuer(iss, expected_issuer)
        reg = resolver if resolver is not None else default_async_resolver(allow_pq=allow_pq)
        jwk = await _resolve_jose_key_async(reg, iss, kid, jwt_vc_issuer_fetch)
        return verify_status_list_token(
            token, public_key_jwk=jwk, expected_uri=uri, leeway_s=leeway_s,
            allow_pq=allow_pq)
    return resolve


__all__ = [
    "authenticated_status_list",
    "default_credential_schema_resolver",
    "default_credential_schema_resolver_async",
    "default_status_list_resolver",
    "default_status_list_resolver_async",
    "default_status_list_token_resolver",
    "default_status_list_token_resolver_async",
    "default_type_metadata_resolver",
]
