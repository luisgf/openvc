"""
openvc.verify — the generic verification pipeline.

One call, :func:`verify_credential`, that

  1. **detects the format** — VC-JWT, SD-JWT VC, Data Integrity (eddsa-rdfc-2022 /
     ecdsa-sd-2023 over RDF, or eddsa-jcs-2022 / ecdsa-jcs-2019 over RFC 8785 JCS),
     or an enveloped VCDM 2.0 credential;
  2. **resolves the issuer key** via a :class:`~openvc.did.base.DidResolverRegistry`
     (JOSE formats peek the untrusted ``iss``/``kid``; Data Integrity resolves the
     proof's ``verificationMethod``);
  3. **verifies the proof** through the matching suite; and
  4. **applies a** :class:`VerificationPolicy` — expected type(s)/``vct``, audience
     and holder-binding for SD-JWT, ``proofPurpose`` for Data Integrity, and
     status-list revocation.

It turns the per-format proof suites into a single verifier. The EBSI glue
(:func:`openvc_ebsi.verify.verify_ebsi_badge`) is a specialisation of this shape
with the extra TIR trust step.

**Status is fail-closed by default** (``policy.require_status``). Every format is
checked against **both** status conventions — the W3C ``credentialStatus`` and the
IETF token ``status`` reference — so a status declared in the shape that does not
match the proof format is not silently skipped. If a status is declared and no
matching resolver is supplied, verification *fails* (:class:`StatusUnavailable`)
rather than skipping revocation — you opt out explicitly, not by omission. So does
a ``credentialStatus`` entry of a type we cannot check, even next to one we can (it is
refused before any resolver is called). A
resolved *revoked* status raises :class:`~openvc.status.CredentialRevoked`; a
*suspended* one raises :class:`~openvc.status.CredentialSuspended`.

**Selective disclosure caveat:** for SD-JWT VC and ecdsa-sd-2023 the verifier only
sees what the holder discloses. A holder can withhold the ``credentialStatus`` /
``status`` claim entirely, in which case there is nothing to check and the
fail-closed gate cannot fire. An issuer that wants status enforced **must make it
mandatory / non-selectively-disclosable** (mark the pointer mandatory for
ecdsa-sd; keep it outside ``disclosable`` for SD-JWT).

**Data Integrity issuer binding:** the embedded-proof formats are accepted only
when the proof's ``verificationMethod`` is controlled by the credential's
``issuer`` (same DID) — otherwise anyone could sign a credential naming an
arbitrary issuer with their own key (:class:`IssuerBindingError`).

Errors: a proof/temporal/purpose failure raises a
:class:`~openvc.proof.errors.ProofError` subclass (shared by every suite); a
pipeline-level failure (unknown format, key resolution, type mismatch, missing
status resolver) raises a :class:`VerificationError` subclass; a revoked
credential raises :class:`~openvc.status.CredentialRevoked`. A key-resolution failure is
a :class:`KeyResolutionFailed` on **every** lane: the JOSE lanes raise it, and the Data
Integrity lanes (sync and async alike) raise its subclass
:class:`~openvc.proof.errors.KeyResolutionError`, which is also a ``ProofError``, so
``except KeyResolutionFailed``, ``except VerificationError`` and ``except ProofError``
each catch a Data Integrity key-resolution failure. (The asynchronous API raises the same
classes as the synchronous one.)
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any, Sequence, Union

if TYPE_CHECKING:
    from .did.base import DidResolverRegistry

from . import _json
from .cache import batch_resolvers
from .errors import KeyResolutionFailed, OpenvcError, VerificationError
from .observability import logger, span
from .proof._rdfc import verification_budget
from .proof._verify_common import (
    DEFAULT_KB_MAX_AGE_S,
    DEFAULT_LEEWAY_S,
    leeway_seconds,
    non_negative_seconds,
    safe_repr,
)
from .proof.errors import ClaimsInvalid, ProofError
from .schema import (
    SchemaUnavailable,
    SchemaValidationResult,
    validate_credential_schema,
)
from .status import (
    CredentialRevoked,
    CredentialSuspended,
    StatusResult,
    TokenStatusResult,
    check_credential_status,
    check_token_status,
    parse_status_entries,
    unrecognised_status_entries,
    parse_token_status_ref,
)

# --------------------------------------------------------------------------- #
# Format tags
# --------------------------------------------------------------------------- #

FORMAT_VC_JWT = "vc-jwt"
FORMAT_SD_JWT_VC = "sd-jwt-vc"
FORMAT_DI_EDDSA = "data-integrity:eddsa-rdfc-2022"
FORMAT_DI_ECDSA_SD = "data-integrity:ecdsa-sd-2023"
FORMAT_DI_EDDSA_JCS = "data-integrity:eddsa-jcs-2022"
FORMAT_DI_ECDSA_JCS = "data-integrity:ecdsa-jcs-2019"
FORMAT_DI_ECDSA_RDFC = "data-integrity:ecdsa-rdfc-2019"
FORMAT_ENVELOPED = "enveloped-verifiable-credential"

_CRYPTOSUITE_FORMAT = {
    "eddsa-rdfc-2022": FORMAT_DI_EDDSA,
    "ecdsa-sd-2023": FORMAT_DI_ECDSA_SD,
    "eddsa-jcs-2022": FORMAT_DI_EDDSA_JCS,
    "ecdsa-jcs-2019": FORMAT_DI_ECDSA_JCS,
    "ecdsa-rdfc-2019": FORMAT_DI_ECDSA_RDFC,
}

# EXPERIMENTAL post-quantum Data Integrity formats (ADR-0010 D6, W3C Quantum-Resistant
# Cryptosuites, a draft). Detected only under ``VerificationPolicy(allow_pq=True)``: with
# the default policy an ``mldsa*`` cryptosuite is the same UnknownCredentialFormat as any
# other unsupported one. The names are spelled out here (not imported from
# openvc.proof.di_mldsa) so importing the pipeline stays light; a test pins them equal
# to ``di_mldsa.MLDSA_CRYPTOSUITES``.
FORMAT_DI_MLDSA44_RDFC = "data-integrity:mldsa44-rdfc-2024"
FORMAT_DI_MLDSA44_JCS = "data-integrity:mldsa44-jcs-2024"
FORMAT_DI_MLDSA65_RDFC = "data-integrity:mldsa65-rdfc-2024"
FORMAT_DI_MLDSA65_JCS = "data-integrity:mldsa65-jcs-2024"

_PQ_CRYPTOSUITE_FORMAT = {
    "mldsa44-rdfc-2024": FORMAT_DI_MLDSA44_RDFC,
    "mldsa44-jcs-2024": FORMAT_DI_MLDSA44_JCS,
    "mldsa65-rdfc-2024": FORMAT_DI_MLDSA65_RDFC,
    "mldsa65-jcs-2024": FORMAT_DI_MLDSA65_JCS,
}
_PQ_DI_JCS_FORMATS = frozenset({FORMAT_DI_MLDSA44_JCS, FORMAT_DI_MLDSA65_JCS})
_PQ_DI_RDFC_FORMATS = frozenset({FORMAT_DI_MLDSA44_RDFC, FORMAT_DI_MLDSA65_RDFC})
# The Data Integrity formats canonicalized with RFC 8785 JCS (no JSON-LD, no extra_contexts).
_JCS_DI_FORMATS = frozenset({FORMAT_DI_EDDSA_JCS, FORMAT_DI_ECDSA_JCS}) | _PQ_DI_JCS_FORMATS


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #

# VerificationError and KeyResolutionFailed are defined in openvc.errors, because
# openvc.proof.errors.KeyResolutionError subclasses the second and openvc.proof cannot
# import this module. They are re-exported here (and in __all__) and keep
# __module__ == "openvc.verify".
class UnknownCredentialFormat(VerificationError): ...
class TypeMismatch(VerificationError): ...
class IssuerBindingError(VerificationError): ...


class StatusListIssuerUntrusted(VerificationError):
    """The resolved status list's issuer is neither the credential's issuer nor an
    allow-listed delegate, and ``require_status_issuer_binding`` is set (ADR-0006)."""


class StatusUnavailable(VerificationError):
    """The credential declares a status but no resolver was given and
    ``require_status`` is set (fail-closed)."""


class InvalidPolicy(ProofError):
    """A :class:`VerificationPolicy` knob is out of range: ``leeway_s`` is not a whole
    number of seconds from 0 to ``MAX_LEEWAY_S`` (one day), or ``kb_max_age_s`` is not a
    non-negative ``int``. Raised where the policy is built, so a misconfiguration fails
    once, before any credential is read, instead of once per credential. The one knob that
    needs an argument of the call, ``require_x5c`` with no ``x5c_trust_anchors``, is
    reported by the call, also before any credential is read. It is a
    :class:`~openvc.proof.errors.ProofError`, the family the per-suite check raises."""


# --------------------------------------------------------------------------- #
# Policy + result
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class VerificationPolicy:
    """What to assert beyond the signature. All fields have safe defaults.

    ``require_status`` is **True** by default (fail-closed): a credential that
    declares a status but is verified without a resolver is rejected.
    ``require_schema`` is **False** by default (opt-in): ``credentialSchema`` is
    validated only when a ``resolve_credential_schema`` fetch is supplied; set it
    True to reject a credential that declares a schema but is verified without
    one. ``now`` pins the evaluation instant for Data Integrity temporal checks and
    for the SD-JWT Key Binding JWT freshness window (the JOSE suites' ``exp``/``nbf``,
    and the VCDM ``validFrom``/``validUntil`` they enforce, use the current time).
    ``kb_max_age_s`` bounds how old a KB-JWT's ``iat`` may be (RFC 9901 §7.3 step
    5.5). ``audience`` and ``nonce`` bind an SD-JWT KB-JWT together (step 5.6): a
    KB-JWT checked against only one of them, or an empty one, is rejected
    (``ClaimsInvalid``), while ``audience`` alone still pins a VC-JWT's ``aud``. That
    does not make the KB-JWT required — ``require_key_binding`` does. ``audience`` is also
    the audience an SD-JWT VC issuer JWT's own ``aud`` must name, when it has one (RFC 7519
    §4.1.3; nested in a presentation, that presentation's audience).
    ``expected_types`` pins a W3C credential's ``type`` (a bare string is one type); an
    IETF SD-JWT VC is typed by ``vct``, so a policy that sets it rejects one — pin those
    with ``expected_vct``. On the RDF Data Integrity suites a name matches by IRI,
    resolved through the contexts the verifier serves (bundled or ``extra_contexts``),
    never the credential's own ``@context``: a type only an inline ``@vocab`` names
    needs a served context naming it, or its full IRI.

    ``leeway_s`` is the clock-skew tolerance every lane adds to its temporal checks: a
    whole number of seconds from 0 to ``MAX_LEEWAY_S`` (86 400, one day). A float
    (``60.5``, ``NaN``, ``Infinity``), a negative, a ``bool``, a string, ``None`` or
    anything wider raises :class:`InvalidPolicy` when the policy is built; to verify as
    of another date, pin ``now``. ``kb_max_age_s`` must be a non-negative ``int``.

    ``allow_pq`` (**EXPERIMENTAL**, ADR-0010, default ``False``) opts every lane into the
    post-quantum ML-DSA identifiers: ``ML-DSA-44/65/87`` (RFC 9964) on VC-JWT, SD-JWT VC
    (issuer JWT and KB-JWT), an ``x5c`` ML-DSA leaf (RFC 9881), and the draft W3C
    ``mldsa44-*`` / ``mldsa65-*`` Data Integrity cryptosuites. It is not a production trust
    path: the DI suites and the ``did:key`` code points are drafts. It must be exactly
    ``True`` or ``False`` (else :class:`InvalidPolicy`). It also opts in the default DID
    resolver the pipeline builds when none is passed; a resolver you construct yourself
    (``DidKeyResolver`` / ``DidWebResolver`` / ``DidWebvhResolver``, or the status-list
    resolvers of :mod:`openvc.resolvers`) keeps its own ``allow_pq``, which you set.
    With it off an ML-DSA credential fails exactly as before: an ``mldsa*`` cryptosuite is
    :class:`UnknownCredentialFormat`, an ML-DSA JOSE ``alg`` is ``UnsupportedAlgorithm``.

    ``require_x5c`` (default ``False``) lets the policy, and not the credential, decide how
    the issuer's key is found (SD-JWT VC draft-28 §2.5): from an ``x5c`` chain that validates
    to the ``x5c_trust_anchors`` of the call, or not at all. Without it a token that carries
    no ``x5c`` is resolved from its ``iss`` even when anchors are configured, so a
    self-issued DID needs no certificate. With it, a VC-JWT or SD-JWT VC with no ``x5c`` (an
    empty one counts as none) and every Data Integrity credential, which has no place for
    one, raise :class:`KeyResolutionFailed` before a DID is resolved or issuer metadata
    fetched. It holds for a credential in an envelope or a presentation and for the
    credential that wraps a JSON Schema, not for a holder's own signature or for a status
    list, whose resolver you build. It must be exactly ``True`` or ``False``, and needs at
    least one trust anchor in the call (else :class:`InvalidPolicy`)."""
    leeway_s: int = DEFAULT_LEEWAY_S
    expected_types: Sequence[str] | None = None
    expected_vct: str | None = None
    audience: str | None = None
    nonce: str | None = None
    require_key_binding: bool = False
    proof_purpose: str = "assertionMethod"
    require_status: bool = True
    require_schema: bool = False
    now: datetime | None = None
    # Status-list issuer trust (ADR-0006). Off by default (a status list is authenticated
    # but its issuer is unconstrained — delegation is spec-legal). Opt in to bind the status
    # list's issuer to the credential's issuer; the allow-list adds trusted delegates.
    require_status_issuer_binding: bool = False
    status_issuer_allowlist: frozenset[str] | None = None
    # Independent of authenticity. False still verifies the signature, issuer,
    # holder-binding, nbf and status *list* — it only stops a matching
    # expired/revoked *disposition* from failing the call. Default True
    # (fail-closed). JOSE ``now`` is still wall-clock unless a suite pins it.
    require_not_expired: bool = True
    require_not_revoked: bool = True
    # How old an SD-JWT KB-JWT's `iat` may be, evaluated at `now` (RFC 9901 §7.3 step
    # 5.5). Any KB-JWT present is held to it. To re-verify an archived one, pin `now`
    # to the receipt time your system recorded — never a value read from the token.
    kb_max_age_s: int = DEFAULT_KB_MAX_AGE_S
    # EXPERIMENTAL post-quantum opt-in (ADR-0010); see the class docstring. Add-only.
    allow_pq: bool = False
    # The issuer's key comes from a validated `x5c` chain or not at all. Add-only, last.
    require_x5c: bool = False

    def __post_init__(self) -> None:
        leeway_seconds(self.leeway_s, error=InvalidPolicy)
        non_negative_seconds(self.kb_max_age_s, name="kb_max_age_s", error=InvalidPolicy)
        # type(), never truthiness: the string "false" from a config must not opt in
        for name in ("allow_pq", "require_x5c"):
            value = getattr(self, name)
            if type(value) is not bool:
                raise InvalidPolicy(f"{name} must be True or False, got {type(value).__name__}")


@dataclass(frozen=True)
class VerificationResult:
    """The outcome of a successful :func:`verify_credential`."""
    format: str
    credential: dict[str, Any]                 # the VC (SD-JWT: the disclosed claims)
    issuer: str | None
    subject: str | None
    claims: dict[str, Any] | None = None       # full JWT/SD-JWT claim set, if any
    key_bound: bool | None = None              # SD-JWT: a valid KB-JWT verified
    status: Union[StatusResult, TokenStatusResult, None] = None
    schema: SchemaValidationResult | None = None  # credentialSchema validation, if run
    raw: Any = None                            # the underlying suite result
    # True when ``require_not_expired`` waived an expiry the default policy would
    # have rejected: the proof suite reports the check it skipped (``raw.expired``),
    # with the same clock and fields it enforces. Always False when the policy
    # enforces expiry. Default False so existing constructions stay valid (add-only).
    expired: bool = False


def _schema_inner_policy(policy: VerificationPolicy) -> VerificationPolicy:
    """The policy a ``JsonSchemaCredential`` (the schema wrapped in its own signed VC)
    is verified under — shared by the sync and async pipelines.

    It keeps the leeway, the evaluation instant and the status knobs, but not the
    outer ``expected_types`` / ``expected_vct`` / ``audience`` / ``nonce``, which
    constrain the outer credential. Nor does it inherit ``require_not_expired`` /
    ``require_not_revoked``: those waive the *verified credential's* own disposition,
    and the schema VC is a trust input it depends on — like a status-list credential
    (verified by the blessed resolvers under the default policy) or an ``x5c`` chain.
    An expired or revoked schema VC fails under every policy; nothing on the result
    could otherwise tell the caller the schema came from a lapsed authority. ``allow_pq``
    is kept: it widens the algorithm allow-list, it waives no check. So is ``require_x5c``:
    dropping it would let the schema's issuer pick how its key is found."""
    return VerificationPolicy(
        leeway_s=policy.leeway_s,
        require_status=policy.require_status,
        now=policy.now,
        require_status_issuer_binding=policy.require_status_issuer_binding,
        status_issuer_allowlist=policy.status_issuer_allowlist,
        kb_max_age_s=policy.kb_max_age_s,
        allow_pq=policy.allow_pq,
        require_x5c=policy.require_x5c,
    )


def _check_x5c_anchors(policy: VerificationPolicy, x5c_trust_anchors: Any) -> None:
    """``require_x5c`` with nothing to validate a chain to could only refuse, so it is a
    configuration error. Every entry point calls this first (sync and async): it is raised
    once and before any credential is read."""
    if policy.require_x5c and not x5c_trust_anchors:
        raise InvalidPolicy(
            "require_x5c needs x5c_trust_anchors: pass at least one trusted root certificate")


@dataclass(frozen=True)
class BatchResult:
    """One credential's outcome in a :func:`verify_many` batch. On success *result* is set
    and *error* is ``None``; on a fail-closed verification failure *error* is set and
    *result* is ``None``. *index* is the credential's position in the input sequence, and
    *ok* is **derived** from *error* so it can never disagree with it."""
    index: int
    result: VerificationResult | None = None
    error: OpenvcError | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


# --------------------------------------------------------------------------- #
# Default resolver
# --------------------------------------------------------------------------- #

def default_resolver(*, allow_pq: bool = False) -> "DidResolverRegistry":
    """A :class:`DidResolverRegistry` with the offline ``did:key`` and ``did:jwk``
    resolvers and the SSRF-guarded ``did:web`` and ``did:webvh`` resolvers — the
    pipeline's default when none is passed. (``did:web`` / ``did:webvh`` only reach the
    network when such a DID is resolved.)

    *allow_pq* (**EXPERIMENTAL**, ADR-0010) is handed to the ``did:key``, ``did:web`` and
    ``did:webvh`` resolvers, so they decode an ML-DSA key (DRAFT multicodec). The pipeline
    passes ``policy.allow_pq`` here when it builds the default itself."""
    from .did.base import DidResolverRegistry
    from .did.did_jwk import DidJwkResolver
    from .did.did_key import DidKeyResolver
    from .fetch import default_did_web_resolver, default_did_webvh_resolver
    return DidResolverRegistry(
        [DidKeyResolver(allow_pq=allow_pq), DidJwkResolver(),
         default_did_web_resolver(allow_pq=allow_pq),
         default_did_webvh_resolver(allow_pq=allow_pq)])


# --------------------------------------------------------------------------- #
# Format detection
# --------------------------------------------------------------------------- #

def detect_format(credential: Any, *, allow_pq: bool = False) -> str:
    """Classify *credential* into one of the ``FORMAT_*`` tags. Raises
    :class:`UnknownCredentialFormat` if it matches nothing.

    *allow_pq* (**EXPERIMENTAL**) also recognises the ``mldsa44-*`` / ``mldsa65-*`` Data
    Integrity cryptosuites; without it they are unsupported, as before."""
    if isinstance(credential, str):
        if "~" in credential:
            return FORMAT_SD_JWT_VC              # SD-JWT: issuer-jwt ~ disclosures ~ kb
        if credential.count(".") == 2:
            return FORMAT_VC_JWT                 # a compact JWS
        raise UnknownCredentialFormat("string is neither a compact JWS nor an SD-JWT")

    if isinstance(credential, dict):
        types = credential.get("type", [])
        types = [types] if isinstance(types, str) else types
        if not isinstance(types, (list, tuple)):         # VCDM: a string or an array; a
            raise UnknownCredentialFormat(               # null/number/bool/object is malformed
                f"credential `type` must be a string or an array, "
                f"not {type(types).__name__}")
        if "EnvelopedVerifiableCredential" in types:
            return FORMAT_ENVELOPED
        proof = credential.get("proof")
        if isinstance(proof, dict):
            cryptosuite = proof.get("cryptosuite")
            fmt = _CRYPTOSUITE_FORMAT.get(cryptosuite) if isinstance(cryptosuite, str) else None
            if fmt is None and allow_pq is True and isinstance(cryptosuite, str):
                fmt = _PQ_CRYPTOSUITE_FORMAT.get(cryptosuite)
            if fmt is None:
                # name a non-str by its type: repr() of a deeply nested one raises a
                # bare RecursionError
                shown = (repr(cryptosuite) if isinstance(cryptosuite, str)
                         else type(cryptosuite).__name__)
                raise UnknownCredentialFormat(
                    f"unsupported Data Integrity cryptosuite {shown}")
            return fmt
        raise UnknownCredentialFormat(
            "dict has no `proof` and is not an EnvelopedVerifiableCredential")

    raise UnknownCredentialFormat(f"cannot verify a {type(credential).__name__}")


def _unwrap_enveloped(doc: dict[str, Any]) -> Any:
    """Extract the secured credential from a VCDM 2.0
    ``EnvelopedVerifiableCredential`` ``data:`` URL, ready to re-dispatch."""
    eid = doc.get("id")
    if not isinstance(eid, str) or not eid.startswith("data:"):
        raise UnknownCredentialFormat(
            "EnvelopedVerifiableCredential has no `data:` id to unwrap")
    meta, _, payload = eid[len("data:"):].partition(",")
    if not payload:
        raise UnknownCredentialFormat("enveloped `data:` id has no payload")
    params = meta.split(";")
    media = params[0]
    try:                                                 # attacker-controlled payload
        if "base64" in params[1:]:
            payload = base64.b64decode(payload).decode("utf-8")
        if media in ("application/vc+jwt", "application/jwt"):
            return payload                               # a compact JWS -> VC-JWT
        if "sd-jwt" in media:
            return payload                               # an SD-JWT string
        if media in ("application/vc+ld+json", "application/vc", "application/ld+json"):
            return _json.loads(payload)                   # a JSON VC (embedded proof)
    except (ValueError, RecursionError) as exc:          # bad base64/utf-8/JSON or hostile depth
        raise UnknownCredentialFormat(
            f"malformed enveloped payload for media {media!r}: {exc}") from exc
    raise UnknownCredentialFormat(f"unsupported enveloped media type {media!r}")


# --------------------------------------------------------------------------- #
# The pipeline
# --------------------------------------------------------------------------- #

def verify_credential(
    credential: Any,
    *,
    policy: VerificationPolicy | None = None,
    resolver: Any = None,
    resolve_status_list: Any = None,
    resolve_status_list_token: Any = None,
    resolve_credential_schema: Any = None,
    jwt_vc_issuer_fetch: Any = None,
    x5c_trust_anchors: Any = None,
    extra_contexts: Any = None,
    _depth: int = 0,
    _kb_binding: tuple[str, str] | None = None,
) -> VerificationResult:
    """Verify a credential in any supported format against *policy*.

    *resolver* (a ``DidResolver`` / ``DidResolverRegistry``) resolves a DID issuer
    key; it defaults to :func:`default_resolver` (offline ``did:key`` / ``did:jwk``
    + SSRF-guarded ``did:web``). *jwt_vc_issuer_fetch* opts into **https issuer**
    key discovery: when a JOSE credential's ``iss`` is an https URL, its key is
    resolved from ``/.well-known/jwt-vc-issuer`` using this fetch callable (pass
    :func:`openvc.fetch.https_json_fetch` for the SSRF-guarded one) — omit it and an
    https issuer raises. *x5c_trust_anchors* (a sequence of trusted root
    ``x509.Certificate`` objects) opts into **X.509 issuer trust**: when a JOSE
    header carries an ``x5c`` chain, it is validated to those anchors and bound to
    ``iss`` before its leaf key is used (see :mod:`openvc.x5c`). A token with no ``x5c``
    still resolves from its ``iss``, unless ``policy.require_x5c`` is set. *resolve_status_list*
    fetches and **verifies** a W3C status-list credential (VC-JWT / Data Integrity);
    *resolve_status_list_token* the same for an IETF status-list token (SD-JWT).
    *resolve_credential_schema* opts into **JSON Schema validation**: when the
    credential declares a ``credentialSchema`` (``JsonSchema`` type), its schema is
    fetched with this callable (pass :func:`openvc.fetch.https_json_fetch`) and the
    credential validated against it — omit it and the schema is not checked unless
    ``policy.require_schema`` is set (see :mod:`openvc.schema`).
    *extra_contexts* is passed to the Data Integrity canonicaliser for offline
    non-bundled contexts.

    The status/schema resolvers are caller-injected, so ``openvc.fetch``'s SSRF
    guard protects those issuer-named URLs only if you pass a guarded fetch. Use the
    blessed defaults in :mod:`openvc.resolvers` (which fetch through the guarded
    https fetch and verify the fetched status list) for the safe drop-in; a custom
    resolver opts out of the guard.
    """
    policy = policy or VerificationPolicy()
    _check_x5c_anchors(policy, x5c_trust_anchors)
    resolver = (resolver if resolver is not None
                else default_resolver(allow_pq=policy.allow_pq))

    _reject_deep_credential(credential)
    fmt = detect_format(credential, allow_pq=policy.allow_pq)
    logger.debug("verify: format=%s", fmt)
    with span("openvc.verify_credential", format=fmt):
        try:
            # _kb_binding is internal: the (audience, nonce) of the presentation this
            # credential is nested in (VP-JWT / ldp_vc). Only the SD-JWT handler reads
            # it — a KB-JWT the credential carries must be bound to that same exchange.
            result = _verify_by_format(
                credential, fmt, policy, resolver, resolve_status_list,
                resolve_status_list_token, resolve_credential_schema,
                jwt_vc_issuer_fetch, x5c_trust_anchors, extra_contexts, _depth,
                _kb_binding)
        except OpenvcError as exc:              # which check failed, no secrets
            logger.info("verify failed: format=%s error=%s", fmt, type(exc).__name__)
            raise
        except RecursionError as exc:           # backstop: a value nested past the stack
            logger.info("verify failed: format=%s error=RecursionError", fmt)
            raise UnknownCredentialFormat(
                "credential is nested too deeply to verify") from exc
        logger.debug("verify ok: format=%s issuer=%s", result.format, result.issuer)
    return result


def _reject_deep_credential(credential: Any) -> None:
    """Hold a credential handed over already parsed to the depth bound of openvc's
    JSON loader (:data:`openvc._json.MAX_DEPTH`) before anything formats, compares or
    walks it. A deeper one raises :class:`UnknownCredentialFormat`."""
    if not isinstance(credential, str) and _json.nesting_exceeds(credential):
        raise UnknownCredentialFormat(
            f"credential is nested deeper than {_json.MAX_DEPTH} levels")


def _verify_by_format(
    credential: Any, fmt: str, policy: VerificationPolicy, resolver: Any,
    resolve_status_list: Any, resolve_status_list_token: Any,
    resolve_credential_schema: Any, jwt_vc_issuer_fetch: Any, x5c_trust_anchors: Any,
    extra_contexts: Any, _depth: int, kb_binding: tuple[str, str] | None = None,
) -> VerificationResult:
    if fmt == FORMAT_ENVELOPED:
        if _depth >= 2:
            raise UnknownCredentialFormat("enveloped credential nested too deeply")
        # The envelope is transparent: an SD-JWT inside it keeps the binding.
        return verify_credential(
            _unwrap_enveloped(credential), policy=policy, resolver=resolver,
            resolve_status_list=resolve_status_list,
            resolve_status_list_token=resolve_status_list_token,
            resolve_credential_schema=resolve_credential_schema,
            jwt_vc_issuer_fetch=jwt_vc_issuer_fetch,
            x5c_trust_anchors=x5c_trust_anchors,
            extra_contexts=extra_contexts, _depth=_depth + 1, _kb_binding=kb_binding)

    # Closure the schema layer uses to verify a JsonSchemaCredential (the schema
    # wrapped in its own signed VC); built here where every resolver + _depth is in
    # scope, then threaded to the handler that runs _check_schema after the proof.
    verify_inner = _make_schema_verifier(
        policy, resolver, resolve_status_list, resolve_status_list_token,
        jwt_vc_issuer_fetch, x5c_trust_anchors, extra_contexts, _depth)

    if fmt == FORMAT_VC_JWT:
        return _verify_vc_jwt(
            credential, policy, resolver, resolve_status_list,
            resolve_status_list_token, resolve_credential_schema,
            jwt_vc_issuer_fetch, x5c_trust_anchors, verify_inner)
    if fmt == FORMAT_SD_JWT_VC:
        return _verify_sd_jwt(
            credential, policy, resolver, resolve_status_list,
            resolve_status_list_token, resolve_credential_schema,
            jwt_vc_issuer_fetch, x5c_trust_anchors, verify_inner, kb_binding)
    _refuse_format_without_x5c(fmt, policy)
    return _verify_data_integrity(
        credential, fmt, policy, resolver, resolve_status_list,
        resolve_status_list_token, resolve_credential_schema, extra_contexts,
        verify_inner)


def _refuse_format_without_x5c(fmt: str, policy: VerificationPolicy) -> None:
    """A Data Integrity credential has no JOSE header to carry an ``x5c``, so under
    ``require_x5c`` it is refused here, before its ``verificationMethod`` is resolved
    (shared by the sync and async pipelines)."""
    if policy.require_x5c:
        raise KeyResolutionFailed(
            f"a {fmt} credential cannot carry the x5c that the policy requires (require_x5c)")


def _make_schema_verifier(
    policy: VerificationPolicy, resolver: Any, resolve_status_list: Any,
    resolve_status_list_token: Any, jwt_vc_issuer_fetch: Any, x5c_trust_anchors: Any,
    extra_contexts: Any, _depth: int,
) -> Any:
    """Build the ``verify_inner`` closure the schema layer calls to verify a
    ``JsonSchemaCredential`` — the JSON Schema wrapped in its own signed VC.

    It runs the schema-defining VC through the **same** pipeline, so every format /
    DID / x5c / status resolver the caller wired applies to it too (fail-closed:
    an inner VC that declares a status but has no resolver still fails). Schema
    validation is **off** on that inner pass (``resolve_credential_schema=None``):
    the VC's own ``credentialSchema`` — the meta-schema — is not re-fetched, which
    bounds recursion so a hostile chain of schema-VCs cannot loop. The inner policy
    is :func:`_schema_inner_policy` — no outer constraints, and no expiry or
    revocation waiver."""
    def verify_inner(raw: bytes) -> dict[str, Any]:
        return verify_credential(
            _bytes_to_credential(raw), policy=_schema_inner_policy(policy),
            resolver=resolver,
            resolve_status_list=resolve_status_list,
            resolve_status_list_token=resolve_status_list_token,
            resolve_credential_schema=None,          # bound recursion (see docstring)
            jwt_vc_issuer_fetch=jwt_vc_issuer_fetch,
            x5c_trust_anchors=x5c_trust_anchors,
            extra_contexts=extra_contexts, _depth=_depth + 1,
        ).credential
    return verify_inner


def _bytes_to_credential(raw: bytes) -> Any:
    """Turn the raw bytes fetched for a ``JsonSchemaCredential`` into a credential
    the pipeline can re-dispatch: the parsed JSON object for an embedded-proof VC,
    else the decoded string for a compact VC-JWT."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UnknownCredentialFormat(
            f"JsonSchemaCredential bytes are not valid UTF-8: {exc}") from exc
    try:
        obj = _json.loads(text)
    except (ValueError, RecursionError):
        return text                       # not JSON / hostile depth -> a compact JWS (VC-JWT)
    return obj if isinstance(obj, dict) else text


def verify_many(
    credentials: Sequence[Any],
    *,
    policy: VerificationPolicy | None = None,
    resolver: Any = None,
    resolve_status_list: Any = None,
    resolve_status_list_token: Any = None,
    resolve_credential_schema: Any = None,
    jwt_vc_issuer_fetch: Any = None,
    x5c_trust_anchors: Any = None,
    extra_contexts: Any = None,
) -> list[BatchResult]:
    """Verify many credentials in one call, resolving each distinct issuer DID / status
    list / schema / issuer-metadata URL **once** — roughly O(distinct issuers), not
    O(credentials). A 5-credential batch from one issuer resolves that DID once and
    fetches+verifies a shared status list once, via per-call caches
    (:func:`openvc.cache.batch_resolvers`), discarded when the call returns.

    Each credential is verified **independently and fail-closed**: a failure in one (bad
    signature, revoked, unresolvable key, malformed, …) becomes that item's ``error`` and
    never aborts the others. Returns one :class:`BatchResult` per input credential, in
    input order. Every keyword means exactly what it does in :func:`verify_credential`.

    Verification is **sequential** — the win is deduplicated resolution (each distinct
    issuer / status list resolved once), not parallelism; distinct issuers are still
    resolved one at a time.
    """
    policy = policy or VerificationPolicy()
    _check_x5c_anchors(policy, x5c_trust_anchors)      # once, not as the error of each item
    if resolver is None:
        resolver = default_resolver(allow_pq=policy.allow_pq)
    shared = batch_resolvers(
        resolver,
        resolve_status_list=resolve_status_list,
        resolve_status_list_token=resolve_status_list_token,
        resolve_credential_schema=resolve_credential_schema,
        jwt_vc_issuer_fetch=jwt_vc_issuer_fetch,
    )
    out: list[BatchResult] = []
    ok_count = 0
    with span("openvc.verify_many", count=len(credentials)):
        for index, credential in enumerate(credentials):
            try:
                result = verify_credential(
                    credential, policy=policy, x5c_trust_anchors=x5c_trust_anchors,
                    extra_contexts=extra_contexts, **shared)
                out.append(BatchResult(index=index, result=result))
                ok_count += 1               # counted here so the debug args stay O(1)
            except OpenvcError as exc:          # per-credential fail-closed; one bad
                out.append(BatchResult(index=index, error=exc))  # item never aborts the rest
    logger.debug("verify_many: %d credentials, %d ok", len(out), ok_count)
    return out


# -- per-format handlers ---------------------------------------------------- #

def _verify_vc_jwt(token: str, policy: VerificationPolicy, resolver: Any,
                   resolve_status_list: Any, resolve_status_list_token: Any,
                   resolve_credential_schema: Any, jwt_vc_issuer_fetch: Any,
                   x5c_trust_anchors: Any, verify_inner: Any) -> VerificationResult:
    from .proof.vc_jwt import VcJwtProofSuite

    suite = VcJwtProofSuite(leeway_s=policy.leeway_s, allow_pq=policy.allow_pq)
    iss, kid = suite.peek_issuer(token)
    jwk = _resolve_jose_key_with_x5c(
        token, iss, kid, sd_jwt=False, resolver=resolver,
        jwt_vc_issuer_fetch=jwt_vc_issuer_fetch,
        x5c_trust_anchors=x5c_trust_anchors, now=policy.now, allow_pq=policy.allow_pq,
        require_x5c=policy.require_x5c)
    verified = suite.verify(
        token, public_key_jwk=jwk, audience=policy.audience,
        check_temporal=policy.require_not_expired)
    _check_types(verified.credential, policy.expected_types)
    # W3C status is in the vc object; an IETF `status` claim is in the JWT payload
    status = _check_status(verified.credential, verified.claims, policy,
                           resolve_status_list, resolve_status_list_token,
                           credential_issuer=verified.issuer)
    schema = _check_schema(verified.credential, policy, resolve_credential_schema,
                           verify_inner)
    return VerificationResult(
        format=FORMAT_VC_JWT, credential=verified.credential, claims=verified.claims,
        issuer=verified.issuer, subject=verified.subject, status=status,
        schema=schema, raw=verified,
        expired=verified.expired)


def _verify_sd_jwt(sd_jwt: str, policy: VerificationPolicy, resolver: Any,
                   resolve_status_list: Any, resolve_status_list_token: Any,
                   resolve_credential_schema: Any, jwt_vc_issuer_fetch: Any,
                   x5c_trust_anchors: Any, verify_inner: Any,
                   kb_binding: tuple[str, str] | None = None) -> VerificationResult:
    from .proof.sd_jwt import SdJwtVcProofSuite

    suite = SdJwtVcProofSuite(leeway_s=policy.leeway_s, allow_pq=policy.allow_pq)
    iss, kid = suite.peek_issuer(sd_jwt)
    jwk = _resolve_jose_key_with_x5c(
        sd_jwt, iss, kid, sd_jwt=True, resolver=resolver,
        jwt_vc_issuer_fetch=jwt_vc_issuer_fetch,
        x5c_trust_anchors=x5c_trust_anchors, now=policy.now, allow_pq=policy.allow_pq,
        require_x5c=policy.require_x5c)
    # Nested in a presentation, the KB-JWT is held to that presentation's audience +
    # nonce, overriding the policy's: key_bound=True must never vouch for a holder proof
    # made for another verifier or transaction (RFC 9901 §7.3 step 5.6). It is scoped to
    # the KB-JWT — a nested VC-JWT's own `aud` is not the verifier's to pin.
    if kb_binding is None:
        audience, nonce = policy.audience, policy.nonce
    elif (isinstance(kb_binding, tuple) and len(kb_binding) == 2
          and all(isinstance(v, str) and v for v in kb_binding)):
        audience, nonce = kb_binding
    else:                       # (None, None) would silently switch the binding off
        raise ClaimsInvalid("a presentation binding must be a non-empty (audience, nonce)")
    verified = suite.verify(
        sd_jwt, public_key_jwk=jwk, audience=audience, nonce=nonce,
        require_key_binding=policy.require_key_binding, expected_vct=policy.expected_vct,
        check_temporal=policy.require_not_expired,
        kb_max_age_s=policy.kb_max_age_s, now=policy.now)
    _check_sd_jwt_types(verified, policy.expected_types)
    # the disclosed claims may carry either a W3C credentialStatus or an IETF status
    status = _check_status(verified.claims, verified.claims, policy,
                           resolve_status_list, resolve_status_list_token,
                           credential_issuer=verified.issuer)
    # SD-JWT: only disclosed claims are visible; a withheld credentialSchema cannot
    # be validated. (A status pointer can no longer be disclosable: the suite refuses
    # it, #229 — though a third-party one the holder withheld is still unseen.)
    schema = _check_schema(verified.claims, policy, resolve_credential_schema,
                           verify_inner)
    return VerificationResult(
        format=FORMAT_SD_JWT_VC, credential=verified.claims, claims=verified.claims,
        issuer=verified.issuer, subject=_as_str(verified.claims.get("sub")),
        key_bound=verified.key_bound, status=status, schema=schema, raw=verified,
        expired=verified.expired)


def _verify_data_integrity(
    doc: dict[str, Any], fmt: str, policy: VerificationPolicy, resolver: Any,
    resolve_status_list: Any, resolve_status_list_token: Any,
    resolve_credential_schema: Any, extra_contexts: Any, verify_inner: Any,
) -> VerificationResult:
    suite = _di_suite(fmt, policy)

    # The JCS suites canonicalize with RFC 8785 (no JSON-LD term resolution), so —
    # unlike the RDF suites — they take no extra_contexts.
    with verification_budget():            # the suite and the types check share one budget
        if fmt in _JCS_DI_FORMATS:
            verified = suite.verify(
                doc, resolver=resolver, expected_proof_purpose=policy.proof_purpose,
                now=policy.now, check_temporal=policy.require_not_expired)
        else:
            verified = suite.verify(
                doc, resolver=resolver, expected_proof_purpose=policy.proof_purpose,
                now=policy.now, extra_contexts=extra_contexts,
                check_temporal=policy.require_not_expired)
        _bind_issuer_to_verification_method(verified)
        _check_di_types(verified.credential, policy.expected_types, fmt, extra_contexts)
    # DI credentials use W3C credentialStatus, but pass the doc as the IETF source
    # too so a (non-conformant) token `status` on one is not silently skipped
    status = _check_status(verified.credential, verified.credential, policy,
                           resolve_status_list, resolve_status_list_token,
                           credential_issuer=verified.issuer)
    schema = _check_schema(verified.credential, policy, resolve_credential_schema,
                           verify_inner)
    return VerificationResult(
        format=fmt, credential=verified.credential, issuer=verified.issuer,
        subject=verified.subject, status=status, schema=schema, raw=verified,
        expired=verified.expired)


def _di_suite(fmt: str, policy: VerificationPolicy) -> Any:
    """The Data Integrity suite for *fmt* (shared by the sync and async pipelines). An
    ML-DSA format is reachable only through ``detect_format(..., allow_pq=True)``, and
    its suite is built with the policy's flag, so it refuses again if that is off."""
    if fmt in _PQ_DI_JCS_FORMATS:
        from .proof.di_mldsa import MldsaJcsProofSuite
        return MldsaJcsProofSuite(leeway_s=policy.leeway_s, allow_pq=policy.allow_pq)
    if fmt in _PQ_DI_RDFC_FORMATS:
        from .proof.di_mldsa import MldsaRdfcProofSuite
        return MldsaRdfcProofSuite(leeway_s=policy.leeway_s, allow_pq=policy.allow_pq)
    if fmt == FORMAT_DI_ECDSA_SD:
        from .proof.ecdsa_sd import EcdsaSdProofSuite
        suite: Any = EcdsaSdProofSuite(leeway_s=policy.leeway_s)
    elif fmt == FORMAT_DI_EDDSA_JCS:
        from .proof.di_jcs import EddsaJcsProofSuite
        suite = EddsaJcsProofSuite(leeway_s=policy.leeway_s)
    elif fmt == FORMAT_DI_ECDSA_JCS:
        from .proof.di_jcs import EcdsaJcsProofSuite
        suite = EcdsaJcsProofSuite(leeway_s=policy.leeway_s)
    elif fmt == FORMAT_DI_ECDSA_RDFC:
        from .proof.di_ecdsa_rdfc import EcdsaRdfcProofSuite
        suite = EcdsaRdfcProofSuite(leeway_s=policy.leeway_s)
    else:
        from .proof.data_integrity import DataIntegrityProofSuite
        suite = DataIntegrityProofSuite(leeway_s=policy.leeway_s)
    return suite


# -- shared helpers --------------------------------------------------------- #

def _resolve_jose_key_with_x5c(
    token: str, iss: str, kid: str | None, *, sd_jwt: bool, resolver: Any,
    jwt_vc_issuer_fetch: Any, x5c_trust_anchors: Any, now: Any, allow_pq: bool = False,
    require_x5c: bool = False,
) -> dict[str, Any]:
    """Prefer an X.509 ``x5c`` header (validated to *x5c_trust_anchors* and bound to
    *iss*) when the caller opted into it and the token carries one; otherwise resolve
    the key from the issuer (DID registry or https well-known), or refuse the token when
    *require_x5c* is set. A chain that is there and fails never falls through. *allow_pq*
    (EXPERIMENTAL) accepts an ML-DSA leaf."""
    if x5c_trust_anchors is not None:
        from .proof._jws import parse_compact
        jws = token.split("~", 1)[0] if sd_jwt else token
        header, _, _, _ = parse_compact(jws)
        x5c = header.get("x5c")
        if x5c:
            from .x5c import X5cError, resolve_x5c_key
            try:
                return resolve_x5c_key(x5c, iss, trust_anchors=x5c_trust_anchors, now=now,
                                       allow_pq=allow_pq)
            except X5cError as exc:
                raise KeyResolutionFailed(
                    f"x5c key resolution failed for issuer {safe_repr(iss)}: {exc}") from exc
    if require_x5c:
        raise _missing_x5c(iss)
    return _resolve_jose_key(resolver, iss, kid, jwt_vc_issuer_fetch)


def _missing_x5c(iss: str) -> KeyResolutionFailed:
    return KeyResolutionFailed(
        f"the token of issuer {safe_repr(iss)} carries no x5c, which the policy requires "
        "(require_x5c)")


def _resolve_jose_key(
    resolver: Any, iss: str, kid: str | None, jwt_vc_issuer_fetch: Any = None,
    purpose: str = "assertionMethod",
) -> dict[str, Any]:
    from .did.base import DidDocument, DidError

    # an https issuer is resolved via /.well-known/jwt-vc-issuer (opt-in), never
    # through the DID registry
    if iss.startswith("https://"):
        if jwt_vc_issuer_fetch is None:
            raise KeyResolutionFailed(
                f"issuer {safe_repr(iss)} is an https URL; pass jwt_vc_issuer_fetch "
                "(e.g. openvc.fetch.https_json_fetch) to resolve its key")
        from .jwt_vc_issuer import JwtVcIssuerError, resolve_jwt_vc_issuer_key
        try:
            return resolve_jwt_vc_issuer_key(iss, kid, fetch=jwt_vc_issuer_fetch)
        # DidError covers the injected fetch's own SSRF / transport failures
        except (JwtVcIssuerError, DidError) as exc:
            raise KeyResolutionFailed(
                f"could not resolve issuer key for {safe_repr(iss)}: {exc}") from exc

    try:
        doc = resolver.resolve(iss)
    except DidError as exc:
        raise KeyResolutionFailed(
            f"could not resolve issuer DID {safe_repr(iss)}: {exc}") from exc
    vm = doc.key_by_kid(kid)
    if vm is None:
        raise KeyResolutionFailed(
            f"no verification method for kid {safe_repr(kid)} in DID {safe_repr(iss)}")
    # a resolver's own document type has no relationships to check: only a DidDocument
    if isinstance(doc, DidDocument) and not doc.grants(vm, purpose):
        raise KeyResolutionFailed(
            f"verification method {safe_repr(kid)} of DID {safe_repr(iss)} is not "
            f"authorized for {purpose}")
    return vm.public_key_jwk


def _bind_issuer_to_verification_method(verified: Any) -> None:
    """Bind a Data Integrity proof's ``verificationMethod`` to the credential's
    ``issuer``: the proof authenticates whoever controls that key, so its DID must
    equal the issuer's DID — otherwise a signer could name an arbitrary issuer and
    sign with their own key. (Delegated trust across DIDs is the job of a
    specialised verifier such as ``verify_ebsi_badge``, not this base pipeline.)"""
    issuer = verified.issuer
    proof = verified.proof if isinstance(verified.proof, dict) else {}
    vm = proof.get("verificationMethod")
    if not isinstance(issuer, str) or not issuer:
        raise IssuerBindingError("Data Integrity credential has no issuer to bind the key to")
    if not isinstance(vm, str) or vm.split("#", 1)[0] != issuer:
        raise IssuerBindingError(
            f"proof verificationMethod {safe_repr(vm)} is not controlled by issuer "
            f"{safe_repr(issuer)}")


def _check_types(credential: dict[str, Any], expected: Sequence[str] | None) -> None:
    if not expected:
        return
    if isinstance(expected, str):                     # one type, not its characters
        expected = [expected]
    types = credential.get("type", [])
    # a VC-JWT's `vc.type` is issuer-signed but still attacker-shaped: a non-array
    # carries none of the expected types (a typed TypeMismatch, never a bare TypeError,
    # and never an object whose KEYS would pass the membership test)
    types = ([types] if isinstance(types, str)
             else types if isinstance(types, (list, tuple)) else [])
    missing = [t for t in expected if t not in types]
    if missing:
        raise TypeMismatch(f"credential is missing required type(s): {missing}")


# The Data Integrity formats whose proof covers the RDF dataset, not the JSON.
_RDF_DI_FORMATS = frozenset({FORMAT_DI_EDDSA, FORMAT_DI_ECDSA_RDFC, FORMAT_DI_ECDSA_SD}
                            | _PQ_DI_RDFC_FORMATS)


def _check_di_types(credential: dict[str, Any], expected: Sequence[str] | None, fmt: str,
                    extra_contexts: Any) -> None:
    """``expected_types`` on the Data Integrity lane. A JCS proof signs the JSON, so its
    ``type`` strings are compared as on VC-JWT. An RDF proof signs each type's IRI, and
    the holder can re-spell an IRI with an inline ``@vocab`` that ends inside it, so
    there each name is resolved through the contexts the verifier serves and compared
    with the expanded types (``missing_types``, GHSA-h9rq-wxcw-4rjc)."""
    if fmt not in _RDF_DI_FORMATS:
        _check_types(credential, expected)
        return
    if not expected:
        return
    if isinstance(expected, str):                     # one type, not its characters
        expected = [expected]
    from .proof._context_validation import missing_types
    from .proof.contexts import document_loader

    missing = missing_types(credential, list(expected), document_loader(extra_contexts))
    if missing:
        raise TypeMismatch(
            f"credential is missing required type(s): {missing}. An RDF Data Integrity "
            f"credential is typed by IRI: a name matches only through a context the "
            f"verifier serves (bundled or extra_contexts), never the credential's own "
            f"@context, so serve the context (or @vocab) that defines it, or pin the "
            f"full type IRI")


def _check_sd_jwt_types(verified: Any, expected: Sequence[str] | None) -> None:
    """``expected_types`` on the SD-JWT lane. A W3C VCDM payload (``verified.vcdm``, the
    suite's own verdict) is checked like VC-JWT / Data Integrity (VC-JOSE-COSE §5.4).
    An IETF SD-JWT VC is typed by ``vct``, not ``type``: a pin the lane cannot check
    rejects instead of passing silently — which would also let a holder dodge it by
    withholding a disclosable ``@context``."""
    if verified.vcdm:
        _check_types(verified.claims, expected)
    elif expected:
        raise TypeMismatch(
            "expected_types constrains a W3C credential's `type`; this IETF SD-JWT VC is "
            "typed by `vct` (pin it with expected_vct)")


def _enforce_status_issuer(status_obj: Any, field: str,
                           credential_issuer: str, policy: VerificationPolicy) -> None:
    """Bind a resolved status list's issuer to the credential's (ADR-0006): it must equal
    the credential issuer or be an allow-listed delegate, else fail closed."""
    si = status_obj.get(field) if isinstance(status_obj, dict) else None
    if isinstance(si, dict):                           # W3C issuer may be {"id": ...}
        si = si.get("id")
    if not isinstance(si, str) or not si:
        raise StatusListIssuerUntrusted("resolved status list has no issuer to bind against")
    if si == credential_issuer:
        return
    if policy.status_issuer_allowlist and si in policy.status_issuer_allowlist:
        return
    raise StatusListIssuerUntrusted(
        f"status list issuer {safe_repr(si)} is not the credential issuer "
        f"{safe_repr(credential_issuer)} "
        "nor an allow-listed delegate (require_status_issuer_binding)")


def _bind_status_issuer(inner: Any, credential_issuer: str,
                        policy: VerificationPolicy, *, field: str) -> Any:
    """Wrap a status resolver so the resolved list's issuer is checked (W3C reads
    ``issuer``, the IETF token claims read ``iss``)."""
    if inner is None:
        return None

    def resolve(uri: str) -> Any:
        obj = inner(uri)
        _enforce_status_issuer(obj, field, credential_issuer, policy)
        return obj
    return resolve


def _check_status(
    w3c_source: dict[str, Any],
    ietf_source: dict[str, Any] | None,
    policy: VerificationPolicy,
    resolve_status_list: Any,
    resolve_status_list_token: Any,
    credential_issuer: str | None = None,
) -> Union[StatusResult, TokenStatusResult, None]:
    """Enforce BOTH status conventions the credential might declare — the W3C
    ``credentialStatus`` (on *w3c_source*) and the IETF ``status`` reference (on
    *ietf_source*, if any). Checking both for every format stops a status declared
    in the shape that does not match the proof format from being silently skipped.
    Returns the resolved result (W3C preferred), or None."""
    if policy.require_status_issuer_binding:
        if not credential_issuer:
            raise StatusListIssuerUntrusted(
                "require_status_issuer_binding is set but the credential has no issuer")
        resolve_status_list = _bind_status_issuer(
            resolve_status_list, credential_issuer, policy, field="issuer")
        resolve_status_list_token = _bind_status_issuer(
            resolve_status_list_token, credential_issuer, policy, field="iss")

    result: Union[StatusResult, TokenStatusResult, None] = None

    entries = parse_status_entries(w3c_source)
    unrecognised = unrecognised_status_entries(w3c_source)
    if unrecognised and policy.require_status:
        # an entry we cannot check fails closed even when others can be checked, and
        # before any resolver is called (the issuer may publish revocation through it)
        raise StatusUnavailable(
            f"credential declares {unrecognised} credentialStatus entr"
            f"{'y' if unrecognised == 1 else 'ies'} of an unrecognised type "
            "(set policy.require_status=False to skip)")
    if entries:
        if resolve_status_list is None:
            _fail_closed(policy, "credentialStatus", "resolve_status_list")
        else:
            w3c = check_credential_status(w3c_source, resolve_status_list=resolve_status_list)
            if w3c.revoked and policy.require_not_revoked:
                raise CredentialRevoked(
                    f"credential {_as_str(w3c_source.get('id'))!r} is revoked")
            if w3c.suspended:
                raise CredentialSuspended(
                    f"credential {_as_str(w3c_source.get('id'))!r} is suspended")
            result = w3c

    if ietf_source is not None:
        ref = parse_token_status_ref(ietf_source)
        if ref is not None:
            if resolve_status_list_token is None:
                _fail_closed(policy, "status reference", "resolve_status_list_token")
            else:
                ietf = check_token_status(
                    ietf_source, resolve_status_list_token=resolve_status_list_token)
                if ietf is not None:
                    if ietf.revoked and policy.require_not_revoked:
                        raise CredentialRevoked("token is revoked")
                    if ietf.suspended:
                        raise CredentialSuspended("token is suspended")
                    result = result if result is not None else ietf
        elif ietf_source.get("status") is not None and policy.require_status:
            # a `status` claim is present but not a recognised reference -> fail closed
            raise StatusUnavailable(
                "credential declares a status of an unrecognised shape "
                "(set policy.require_status=False to skip)")

    return result


def _check_schema(
    credential: dict[str, Any],
    policy: VerificationPolicy,
    resolve_credential_schema: Any,
    verify_inner: Any,
) -> SchemaValidationResult | None:
    """Validate the credential against its declared ``credentialSchema`` (opt-in).

    Runs only when *resolve_credential_schema* is supplied. When the credential
    declares a schema but none is supplied, this is fail-closed **only** if
    ``policy.require_schema`` is set (schema conformance is data-shape, not a
    revocation gate — see :mod:`openvc.schema`); otherwise the schema is left
    unchecked. A malformed ``credentialSchema`` shape is not inspected unless the
    caller opted in, so a credential that merely carries one does not break
    verification for callers who never asked for schema validation. *verify_inner*
    lets the schema layer verify a ``JsonSchemaCredential`` (schema-in-a-VC) through
    this same pipeline."""
    if not credential.get("credentialSchema"):
        return None
    if resolve_credential_schema is None:
        if policy.require_schema:
            raise SchemaUnavailable(
                "credential declares a credentialSchema but no "
                "resolve_credential_schema was given "
                "(set policy.require_schema=False to skip)")
        return None
    return validate_credential_schema(
        credential, resolve_credential_schema=resolve_credential_schema,
        verify_inner=verify_inner)


def _fail_closed(policy: VerificationPolicy, declared: str, resolver_arg: str) -> None:
    """Raise (fail-closed) when a status is declared but its resolver is missing,
    unless the caller opted out via ``require_status=False``."""
    if policy.require_status:
        raise StatusUnavailable(
            f"credential declares a {declared} but no {resolver_arg} was given "
            "(set policy.require_status=False to skip)")


def _as_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None


__all__ = [
    "FORMAT_DI_ECDSA_SD",
    "FORMAT_DI_EDDSA",
    "FORMAT_ENVELOPED",
    "FORMAT_SD_JWT_VC",
    "FORMAT_VC_JWT",
    "BatchResult",
    "InvalidPolicy",
    "IssuerBindingError",
    "KeyResolutionFailed",
    "StatusListIssuerUntrusted",
    "StatusUnavailable",
    "TypeMismatch",
    "UnknownCredentialFormat",
    "VerificationError",
    "VerificationPolicy",
    "VerificationResult",
    "default_resolver",
    "detect_format",
    "verify_credential",
    "verify_many",
]
