"""
openvc_ebsi.verify — the end-to-end verify_ebsi_badge glue.

Wires the pieces the other modules expose into one call:

    peek issuer/kid (UNTRUSTED, just to select a key)
      -> resolve the DID document       (DID Registry adapter)
      -> select the verification method  (by kid)
      -> verify signature + temporal claims + VC-JWT reconciliation (proof suite)
      -> check issuer trust in the TIR   (a live-role accreditation for the type)

Trust has two modes (see ``verify_ebsi_badge``):

* **Single level** (default) — the *issuer itself* must hold a valid accreditation
  with a live role (``RootTAO``, ``TAO`` or ``TI``, never ``Revoked``) authorising the
  credential's type(s). At least one such accreditation must be inside its own validity
  window and, when ``resolve_status_list`` is given, not revoked (#390). Its signature is
  not checked, nor that it was issued for this DID.
* **Recursive** (pass ``trust_anchors``) — the full ``TI -> TAO -> RootTAO`` chain
  is walked and every accreditation's signature verified, up to a trusted anchor
  (:mod:`openvc_ebsi.trust`).

Between the signature and the trust check, the credential's ``type`` must be a string or a
list of strings: any other shape is :class:`CredentialTypeMalformed`, in both trust modes and
whatever ``require_trust`` says (#359).

Credential revocation is checked too when a ``resolve_status_list`` is supplied
(a set revocation bit raises :class:`~openvc.status.CredentialRevoked`; for an
accreditation, in either mode, :class:`~openvc_ebsi.trust.AccreditationRevoked`).
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from openvc.did.base import DidResolutionError
from openvc.proof._verify_common import (
    DEFAULT_LEEWAY_S,
    check_jwt_temporal,
    check_validity_window,
    safe_repr,
)
from openvc.proof.errors import ProofError
from openvc.proof.vc_jwt import VcJwtProofSuite, VerifiedCredential
from openvc.status import (
    CredentialRevoked,
    ResolveStatusList,
    StatusListError,
    StatusResult,
    check_credential_status,
)

from ._message import bounded_text, url_repr
from .errors import EbsiError
from .models import Accreditation, IssuerRecord, specific_types
from .trust import (
    AccreditationInvalid,
    AccreditationRevoked,
    TrustChain,
    TrustChainError,
    accreditation_ineligibility,
    ineligible_note,
    verify_trust_chain,
)
from .versioning import DidEbsiResolver


class EbsiVerificationError(EbsiError): ...
class VerificationMethodNotFound(EbsiVerificationError): ...
class IssuerNotTrusted(EbsiVerificationError): ...


class CredentialTypeMalformed(EbsiVerificationError):
    """The signed credential's ``type`` is neither a string nor a list of strings (VCDM 1.1 and
    2.0 define it as one of the two): ``null``, a number, a bool, an object, or a list with an
    entry that is not a string. Raised after the signature verified (the value is the issuer's)
    and before the trust decision, in both trust modes and whatever ``require_trust`` says: a
    credential whose types cannot be read is malformed, not untrusted (#359). The message shows
    the value through ``safe_repr``: bounded, never a bare ``TypeError`` past ``EbsiError``."""


@dataclass(frozen=True)
class VerifiedEbsiBadge:
    """The result of a successful (or trust-optional) EBSI verification.

    In single-level mode (no ``trust_anchors``) ``issuer_record`` +
    ``accreditation`` describe the check and ``chain`` is None. In recursive mode
    (``trust_anchors`` given) ``chain`` carries the full verified path and
    ``accreditation`` is the leaf hop's; ``issuer_record`` is None (the chain is
    the richer artifact).
    """
    credential: dict[str, Any]
    issuer: str
    subject: str | None
    trusted: bool                          # issuer holds a valid accreditation
    accreditation: Accreditation | None    # the one that granted trust, if any
    issuer_record: IssuerRecord | None
    verified: VerifiedCredential           # the raw proof-suite result
    chain: TrustChain | None = None        # the recursive path, if walked
    status: StatusResult | None = None     # revocation check, if resolve given


def _credential_types(credential: dict[str, Any]) -> list[str]:
    """The credential's ``type`` as the list of strings the trust decision reads.

    A string is one type (``""`` included: a type no accreditation lists), a list of strings is
    itself, an absent ``type`` is no types (nothing to be accredited for, #367). Anything else is
    :class:`CredentialTypeMalformed`, a list with one non-string entry included: it is rejected,
    not filtered, so a shape the reader does not know is never read in part (#352's rule); an
    object's keys are not its types either. One pass over the list, bounded message (#359)."""
    t = credential.get("type", [])
    if isinstance(t, str):
        return [t]
    if not isinstance(t, list):
        raise CredentialTypeMalformed(
            f"credential type is neither a string nor a list of strings: {safe_repr(t)}")
    for i, x in enumerate(t):
        if not isinstance(x, str):
            raise CredentialTypeMalformed(
                f"credential type[{i}] is not a string: {safe_repr(x)}")
    return list(t)


def _covering_accreditations(
    record: IssuerRecord, credential_types: list[str]
) -> Iterator[Accreditation]:
    """The accreditations of *record* that are eligible at the leaf and list every specific type
    of the credential, in the registry's order (the rules: :func:`evaluate_issuer_trust`)."""
    wanted = specific_types(credential_types)
    if not record.has_attributes or not wanted:
        return
    for acc in record.accreditations:
        if accreditation_ineligibility(acc, leaf=True) is not None:
            continue
        if wanted <= acc.specific_credential_types:   # every specific type is listed
            yield acc


def evaluate_issuer_trust(
    record: IssuerRecord, credential_types: list[str]
) -> Accreditation | None:
    """Return the accreditation that authorises this issuer for the credential,
    or ``None`` if untrusted.

    Single-level policy, fail-closed: pick the first accreditation that is eligible at the
    leaf (:func:`~openvc_ebsi.trust.accreditation_ineligibility`: a live ``issuerType``, #358;
    a ``vc.type`` naming ``VerifiableAccreditationToAttest`` and an ``accreditedFor`` that
    lists at least one specific type, #368, #367) and whose specific ``accreditedFor`` types
    cover **every** specific type of the credential (#367, rule (b); the generic
    ``VerifiableCredential`` / ``VerifiableAttestation`` / ``VerifiableAccreditation`` are
    ignored on both sides). A credential with only generic types has nothing to be accredited
    for: ``None``. There is no unrestricted accreditation, and one scoped to other types does
    not count. The same rule as the recursive walk's leaf (one function, `_pick_accreditation`
    agrees by construction).

    The accreditation's dates, status and signature are not read here;
    :func:`verify_ebsi_badge` checks the first two (#390).
    """
    return next(_covering_accreditations(record, credential_types), None)


def _check_accreditation_in_force(
    acc: Accreditation, *, issuer: str, proof_suite: VcJwtProofSuite,
    resolve_status_list: ResolveStatusList | None,
) -> None:
    """Refuse a single-level accreditation that is outside its validity window or revoked
    (#390): the JWT ``exp`` / ``nbf`` / ``iat``, the ``vc``'s own dates and, with a resolver,
    its ``credentialStatus``, with the errors the recursive walk raises. As there, what the
    resolver itself raises (a list it cannot reach) is not a verdict and is not caught. The
    token is only PEEKED: its signature is not checked. A record with no token (built by
    hand: an adapter gives a body-less accreditation no types, so it never covers any) has
    nothing to read."""
    if not acc.credential_jwt:
        return
    who = f"the accreditation for {safe_repr(issuer)}"
    try:
        claims = proof_suite.peek_claims(acc.credential_jwt)
        vc = claims.get("vc", {})
        if not isinstance(vc, dict):
            raise AccreditationInvalid(f"{who} has a vc that is not an object: {safe_repr(vc)}")
        # the leeway the suite applies; it has no public accessor, and a wrapper may lack it
        leeway_s = getattr(proof_suite, "_leeway", DEFAULT_LEEWAY_S)
        check_jwt_temporal(claims, leeway_s=leeway_s)
        check_validity_window(vc, {}, now=None, leeway_s=leeway_s)
    except ProofError as exc:
        raise AccreditationInvalid(
            f"{who} cannot be used: {bounded_text(exc)}") from exc
    if resolve_status_list is None:
        return
    try:
        status = check_credential_status(vc, resolve_status_list=resolve_status_list)
    except StatusListError as exc:
        raise AccreditationInvalid(
            f"{who} has a credentialStatus that cannot be checked: {bounded_text(exc)}") from exc
    if status.revoked:
        raise AccreditationRevoked(f"{who} is revoked via its status list")


def verify_ebsi_badge(
    token: str,
    *,
    resolver: DidEbsiResolver,
    proof_suite: VcJwtProofSuite,
    expected_types: list[str] | None = None,
    require_trust: bool = True,
    trust_anchors: set[str] | None = None,
    resolve_status_list: ResolveStatusList | None = None,
    audience: str | None = None,
) -> VerifiedEbsiBadge:
    """Verify an EBSI-issued VC-JWT badge end to end.

    ``expected_types`` (if given) are asserted present in the credential.

    Trust modes:

    * ``trust_anchors`` **omitted** — single-level check: the issuer itself holds
      an accreditation with a live role (not ``Revoked``) for the credential's types, and
      that accreditation is in force: its JWT ``exp`` / ``nbf`` / ``iat``, its ``vc``
      validity dates and (with ``resolve_status_list``) its ``credentialStatus`` (#390).
      One is enough: an expired one next to the one that renewed it does not count against
      the issuer. Its signature is not checked.
    * ``trust_anchors`` **given** — the full recursive chain is walked and every
      accreditation's signature verified, up to a trusted RootTAO in that set.

    ``proof_suite`` is ONE suite for the leaf badge and for every accreditation hop of the
    chain, so ``VcJwtProofSuite(allow_es256k=True)`` (the opt-in a Core API v1 RootTAO needs)
    also admits an ES256K-signed leaf badge; there is no separate suite for the hops.

    ``require_trust`` controls only whether an untrusted result raises (single
    level: :class:`IssuerNotTrusted` when no accreditation covers the types, or the
    :class:`~openvc_ebsi.trust.AccreditationInvalid` /
    :class:`~openvc_ebsi.trust.AccreditationRevoked` of the first one that does when none
    is in force; recursive: a :class:`~openvc_ebsi.trust.TrustChainError`) or is returned with
    ``trusted=False``. A credential whose ``type`` is neither a string nor a list of
    strings is :class:`CredentialTypeMalformed` in both modes, whatever ``require_trust``
    says: it is malformed, not untrusted (#359).

    ``resolve_status_list`` (if given) enables revocation checking: it must fetch
    and **verify** a status-list credential URL and return it as a dict. A set
    revocation bit raises :class:`~openvc.status.CredentialRevoked` regardless of
    ``require_trust`` — a revoked credential is invalid. The check runs only after
    the signature verifies. It also covers the accreditation(s) trust rests on, in both
    modes; there a set bit means untrusted (``require_trust`` applies). An error it raises
    itself (a list it cannot reach) always reaches the caller.
    """
    # 1) select the key to resolve (UNTRUSTED peek).
    issuer_hint, kid = proof_suite.peek_issuer(token)

    # 2) resolve the issuer DID and (3) pick the verification method.
    try:
        doc = resolver.resolve(issuer_hint)
    except DidResolutionError as exc:
        raise EbsiVerificationError(
            f"could not resolve issuer DID {safe_repr(issuer_hint)}: {exc}") from exc
    vm = doc.key_by_kid(kid)
    if vm is None:
        raise VerificationMethodNotFound(
            f"no verification method for kid {safe_repr(kid)} in DID {safe_repr(issuer_hint)}")

    # 4) verify signature + temporal claims + envelope reconciliation.
    verified = proof_suite.verify(
        token, public_key_jwk=vm.public_key_jwk,
        expected_types=expected_types, audience=audience)

    # 5) issuer trust — recursive chain if anchors were supplied, else single level.
    cred_types = _credential_types(verified.credential)
    chain: TrustChain | None = None
    record: IssuerRecord | None = None
    if trust_anchors is not None:
        try:
            chain = verify_trust_chain(
                verified.issuer, cred_types, resolver=resolver,
                proof_suite=proof_suite, anchors=trust_anchors,
                resolve_status_list=resolve_status_list)
        except TrustChainError:
            if require_trust:
                raise
            chain = None
        trusted = chain is not None
        accreditation = chain.hops[0].accreditation if (chain and chain.hops) else None
    else:
        try:
            record = resolver.issuer_record(verified.issuer)
        except DidResolutionError as exc:
            # `verified.issuer` was resolved in step 2, so this cannot be reached from a
            # token; it is wrapped because `issuer_record` is public (#266). A
            # MalformedRegistryResponse (a record that is not about the issuer, #267)
            # is not caught: it is malformed input, not an untrusted issuer.
            raise EbsiVerificationError(
                f"could not read the registry record of issuer "
                f"{safe_repr(verified.issuer)}: {exc}") from exc
        accreditation = None
        refusal: TrustChainError | None = None
        for acc in _covering_accreditations(record, cred_types):
            try:
                _check_accreditation_in_force(
                    acc, issuer=verified.issuer, proof_suite=proof_suite,
                    resolve_status_list=resolve_status_list)
            except TrustChainError as exc:
                # Not the verdict yet: a registry lists a renewed accreditation next to the
                # one it replaces, and one in force is enough.
                refusal = refusal or exc
                continue
            accreditation = acc
            break
        trusted = accreditation is not None
        if require_trust and refusal is not None and not trusted:
            raise refusal
        if require_trust and not trusted:
            # both are the credential's own claims, and a 70 000-character `type` entry (or a
            # list of that many) made the message as long (#351)
            raise IssuerNotTrusted(
                f"issuer {safe_repr(verified.issuer)} has no valid accreditation for "
                f"types {bounded_text(cred_types)}"
                + ("" if specific_types(cred_types) else
                   "; the credential names no specific type (VerifiableCredential, "
                   "VerifiableAttestation and VerifiableAccreditation are generic): nothing "
                   "to be accredited for")
                + ineligible_note(record, leaf=True))

    # 6) revocation — a set revocation bit invalidates the credential outright.
    status: StatusResult | None = None
    if resolve_status_list is not None:
        status = check_credential_status(
            verified.credential, resolve_status_list=resolve_status_list)
        if status.revoked:
            cred_id = verified.credential.get("id")    # never repr() a hostile shape
            raise CredentialRevoked(
                f"credential {url_repr(cred_id if isinstance(cred_id, str) else None)} "
                "is revoked")

    return VerifiedEbsiBadge(
        credential=verified.credential,
        issuer=verified.issuer,
        subject=verified.subject,
        trusted=trusted,
        accreditation=accreditation,
        issuer_record=record,
        verified=verified,
        chain=chain,
        status=status,
    )
