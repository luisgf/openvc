"""
openvc.trustlist.consume — verify + walk an EU Trusted List hierarchy into a set
of X.509 trust anchors.

:func:`walk_lotl` starts at the **caller-pinned** LOTL signer certificate(s) (the
Commission keys — there is no implicit root, ADR-0003 D5), verifies the LOTL's XML
signature via an **injected** ``verify_signature`` callback (fail-closed — a list is
never trusted unverified), follows each pointer to a national TL, verifies *that*
TL against the signer certs the LOTL vouched for, and collects the selected trust
services' certificates. A TL that cannot be fetched, verified, or is expired — or
is **closed** (a null ``NextUpdate``, ETSI TS 119 612 clause 5.3.15) — contributes
**zero** anchors and is recorded in :attr:`TrustAnchorSet.problems` — never
silently trusted, never aborting the walk (ADR-0003 D6).

XML-signature verification is not in core (ETSI XAdES is heavy): pass a
``verify_signature`` — the ``[trustlist]`` extra ships a reference one, or inject
your own. Without it, consumption raises :class:`TrustListSignatureUnavailable`.
"""
from __future__ import annotations

import calendar
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Callable, Sequence

from ..proof._verify_common import utc_instant
from .errors import (
    TrustListError,
    TrustListParseError,
    TrustListSignatureError,
    TrustListSignatureUnavailable,
)
from .model import TrustAnchorSet, TrustList, TrustListProblem, TrustServiceAnchor
from .parse import DEFAULT_MAX_BYTES, _parse_datetime, parse_trust_list

# Verify a TL's enveloped XML signature over *xml* against the expected signer
# certificate(s); MUST raise on any failure and return None on success.
VerifySignature = Callable[[bytes, "Sequence[Any]"], None]
# Fetch a TL URL -> its raw bytes (pass an SSRF-guarded fetch).
FetchTrustList = Callable[[str], bytes]

_ETSI = "http://uri.etsi.org/TrstSvc"


class ServiceStatus:
    """ETSI TS 119 612 ``ServiceStatus`` URIs (the ones a verifier usually gates on)."""
    GRANTED = f"{_ETSI}/TrustedList/Svcstatus/granted"
    WITHDRAWN = f"{_ETSI}/TrustedList/Svcstatus/withdrawn"
    DEPRECATED_AT_NATIONAL_LEVEL = f"{_ETSI}/TrustedList/Svcstatus/deprecatedatnationallevel"


class ServiceType:
    """ETSI TS 119 612 ``ServiceTypeIdentifier`` URIs.

    A convenience set of the identifiers observed on the live EU Trusted Lists under
    **TLv6** (ETSI TS 119 612 v2.4.1, mandatory since 29 Apr 2026). These are just
    names — :class:`Select` matches ``ServiceTypeIdentifier`` verbatim, so **any** URI
    works, including the EUDI-wallet trust services (issuance of QEAA / EAA / PuB-EAA,
    qualified electronic ledgers) that v2.4.1 introduces but national lists have not
    widely populated yet: pass their URI to :class:`Select` as it rolls out.
    """
    CA_QC = f"{_ETSI}/Svctype/CA/QC"                 # CA issuing qualified certificates
    CA_PKC = f"{_ETSI}/Svctype/CA/PKC"              # CA issuing public-key certificates
    NATIONAL_ROOT_CA_QC = f"{_ETSI}/Svctype/NationalRootCA-QC"
    OCSP_QC = f"{_ETSI}/Svctype/Certstatus/OCSP/QC"
    OCSP = f"{_ETSI}/Svctype/Certstatus/OCSP"        # non-qualified OCSP
    CRL_QC = f"{_ETSI}/Svctype/Certstatus/CRL/QC"
    TSA_QTST = f"{_ETSI}/Svctype/TSA/QTST"           # qualified timestamping
    TSA = f"{_ETSI}/Svctype/TSA"                     # non-qualified timestamping
    # Other qualified eIDAS trust services carried on TLv6 national lists:
    EDS_Q = f"{_ETSI}/Svctype/EDS/Q"                 # qualified electronic delivery
    EDS_REM_Q = f"{_ETSI}/Svctype/EDS/REM/Q"         # qualified registered e-mail delivery
    PSES_Q = f"{_ETSI}/Svctype/PSES/Q"               # qualified preservation of e-signatures
    QES_VALIDATION_Q = f"{_ETSI}/Svctype/QESValidation/Q"          # qualified QES validation
    REMOTE_QSIGCD_MANAGEMENT_Q = f"{_ETSI}/Svctype/RemoteQSigCDManagement/Q"
    REMOTE_QSEALCD_MANAGEMENT_Q = f"{_ETSI}/Svctype/RemoteQSealCDManagement/Q"
    ARCHIVING = f"{_ETSI}/Svctype/Archiv"            # archiving


@dataclass(frozen=True)
class Select:
    """A filter over trust services. A ``None`` facet matches everything; a set
    restricts to its members. The default (see :data:`DEFAULT_SELECT`) keeps
    ``granted`` qualified-CA services — the ones that issue EUDI issuer certs.

    A *statuses* set also judges when the status takes effect: a service whose
    ``status_starting_time`` is in the future is not selected (#411). With
    ``statuses=None`` the start is not judged."""
    service_types: frozenset[str] | None = None
    statuses: frozenset[str] | None = None
    territories: frozenset[str] | None = None

    def matches(self, anchor: TrustServiceAnchor, *, now: datetime | None = None) -> bool:
        """Whether *anchor* passes every facet. When *statuses* is set, the listed
        status must also be in effect at *now* (``None``: the current time; naive is
        UTC): ``status_starting_time`` absent or not after it. A *now* that is not a
        ``datetime`` is a :class:`TrustListError`."""
        if self.service_types is not None and anchor.service_type not in self.service_types:
            return False
        if self.statuses is not None:
            if anchor.service_status not in self.statuses:
                return False
            # ETSI TS 119 612 clause 5.5.5: a later start is a status not yet held (#411).
            instant = utc_instant(now, error=TrustListError)
            start = anchor.status_starting_time
            if start is not None and start > instant:
                return False
        if self.territories is not None and (anchor.territory or "") not in self.territories:
            return False
        return True


DEFAULT_SELECT = Select(
    service_types=frozenset({ServiceType.CA_QC}),
    statuses=frozenset({ServiceStatus.GRANTED}),
)


def default_trust_list_fetch(url: str) -> bytes:
    """The blessed SSRF-guarded TL fetch: :func:`openvc.fetch.https_bytes_fetch` with a
    TL-sized byte cap (national TLs run to a few MB)."""
    from ..fetch import https_bytes_fetch
    return https_bytes_fetch(url, max_bytes=DEFAULT_MAX_BYTES)


def consume_trust_list(
    xml: bytes, *,
    verify_signature: VerifySignature | None,
    expected_signer_certs: Sequence[Any],
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> TrustList:
    """Verify a TL's XML signature (fail-closed) **then** parse it into a
    :class:`TrustList`.

    *verify_signature* is handed the raw bytes and *expected_signer_certs* and must
    raise on any failure; if it is ``None`` this raises
    :class:`TrustListSignatureUnavailable` — a list is never parsed-and-trusted
    unverified. Signature verification runs before parsing so an unauthentic list is
    rejected outright.

    ``consume_trust_list`` establishes authenticity and well-formedness — **not
    freshness**: staging an expired or **closed** list (``NextUpdate`` in the past, or
    null per ETSI TS 119 612 clause 5.3.15) is :func:`walk_lotl`'s job, as on the
    LoTE lane (``consume_lote`` / ``walk_lote``). A closed list comes back with its
    services attached and ``next_update is None``; a caller using
    ``consume_trust_list`` directly must check ``next_update`` itself.

    Services are returned whatever their ``status_starting_time``: a caller who reads
    them directly must check that the listed status has started, or use
    :meth:`Select.matches`."""
    if verify_signature is None:
        raise TrustListSignatureUnavailable(
            "no verify_signature callback given; a trust list is never trusted "
            "unverified (pass openvc.trustlist.verify_xades_enveloped from the "
            "[trustlist] extra, or inject your own)")
    try:
        verify_signature(bytes(xml), tuple(expected_signer_certs))
    except TrustListError:
        raise
    except Exception as exc:                    # any raise from the callback = not authentic
        raise TrustListSignatureError(
            f"trust list signature verification failed: {exc}") from exc
    return parse_trust_list(xml, max_bytes=max_bytes)


def walk_lotl(
    lotl_url: str, *,
    lotl_signer_certs: Sequence[Any],
    verify_signature: VerifySignature | None,
    fetch: FetchTrustList = default_trust_list_fetch,
    select: Select | None = DEFAULT_SELECT,
    now: datetime | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> TrustAnchorSet:
    """Walk the LOTL at *lotl_url* down to each national TL and return the selected
    X.509 trust anchors.

    Trust is rooted in *lotl_signer_certs* (the caller-pinned Commission keys). Each
    TL's XML signature is verified via *verify_signature* (fail-closed). *select*
    filters the trust services (default: ``granted`` qualified-CA — pass ``None`` for
    all); *fetch* performs the SSRF-guarded GETs. A TL that cannot be fetched /
    verified / is expired — or is **closed** (a null ``NextUpdate``, clause 5.3.15:
    stage ``"expired"``; a ``NextUpdate`` that is not a UTC date-time of the
    ``YYYY-MM-DDThh:mm:ssZ`` form clause 5.1.3 mandates is a ``"parse"`` problem) —
    contributes no anchors and is recorded in the result's
    ``problems`` — as is a list whose ``NextUpdate`` is more than six calendar months
    after its ``ListIssueDateTime`` (clause 5.3.15), or whose ``ListIssueDateTime`` is
    absent or not a UTC date-time (stage ``"expired"``, #432) — never silently
    trusted (ADR-0003 D6). A closed or expired LOTL stops the walk with that one problem.
    A *select* with *statuses* (the default has one) also leaves out a service whose
    ``StatusStartingTime`` is after *now* — the listed status is not in effect yet; no
    ``problems`` entry, as for any other service not selected. With ``select=None`` or
    ``statuses=None`` it is returned, so check ``status_starting_time`` (or use
    :meth:`Select.matches`). A malformed ``StatusStartingTime`` is a ``"parse"`` problem.
    Pass *now* to pin the instant for both the expiry and the status-start checks."""
    instant = utc_instant(now, error=TrustListError)   # naive is UTC; a bad pin is typed
    problems: list[TrustListProblem] = []

    try:
        lotl_bytes = fetch(lotl_url)
    except Exception as exc:                    # LOTL unreachable -> no anchors at all
        return TrustAnchorSet(
            anchors=(), problems=(TrustListProblem(lotl_url, "fetch", str(exc)),))
    try:
        lotl = consume_trust_list(
            lotl_bytes, verify_signature=verify_signature,
            expected_signer_certs=lotl_signer_certs, max_bytes=max_bytes)
    except TrustListError as exc:
        return TrustAnchorSet(
            anchors=(), problems=(TrustListProblem(lotl_url, _stage(exc), str(exc)),))
    stale = _staleness(lotl, instant)
    if stale:
        return TrustAnchorSet(
            anchors=(), problems=(TrustListProblem(lotl_url, "expired", f"LOTL: {stale}"),))

    anchors: list[TrustServiceAnchor] = []
    for pointer in lotl.pointers:
        # a pointer to another LOTL (a pivot) yields no service anchors — skip it
        if pointer.tsl_type and pointer.tsl_type.endswith("EUlistofthelists"):
            continue
        if (select is not None and select.territories is not None
                and (pointer.territory or "") not in select.territories):
            continue
        try:
            tl_bytes = fetch(pointer.location)
        except Exception as exc:
            problems.append(TrustListProblem(pointer.location, "fetch", str(exc)))
            continue
        try:
            tl = consume_trust_list(
                tl_bytes, verify_signature=verify_signature,
                expected_signer_certs=pointer.signer_certs, max_bytes=max_bytes)
        except TrustListError as exc:
            problems.append(TrustListProblem(pointer.location, _stage(exc), str(exc)))
            continue
        stale = _staleness(tl, instant)
        if stale:
            problems.append(TrustListProblem(pointer.location, "expired", stale))
            continue
        for provider in tl.providers:
            for svc in provider.services:
                if select is None or select.matches(svc, now=instant):
                    anchors.append(svc)

    return TrustAnchorSet(anchors=tuple(anchors), problems=tuple(problems))


def _plus_months(dt: datetime, months: int) -> datetime:
    """*dt* shifted by *months* calendar months (the day clamps to the month's end).
    Shared with :mod:`openvc.trustlist.lote`, which imports this module."""
    month = dt.month - 1 + months
    year = dt.year + month // 12
    month = month % 12 + 1
    return dt.replace(year=year, month=month,
                      day=min(dt.day, calendar.monthrange(year, month)[1]))


# ETSI TS 119 612 clause 5.3.15: NextUpdate - ListIssueDateTime <= 6 months.
_MAX_UPDATE_MONTHS = 6


def _stage(exc: TrustListError) -> str:
    if isinstance(exc, (TrustListSignatureError, TrustListSignatureUnavailable)):
        return "signature"
    if isinstance(exc, TrustListParseError):
        return "parse"
    return "consume"


def _staleness(tl: TrustList, now: datetime) -> str | None:
    """Why *tl* must contribute no anchors at *now* — or ``None`` when it is current.

    ETSI TS 119 612 clause 5.3.15: a TL "with a Next update occurring in the past
    shall be discarded as expired" (substitution with an old TL), and a **null**
    ``NextUpdate`` marks a **closed** TL — it anchors nothing either (it used to read
    as unbounded validity; #389). Mirrors ``lote._staleness``. ``next_update`` is
    aware by construction (:func:`~openvc.trustlist.parse.parse_trust_list` refuses a
    naive one) and *now* is :func:`utc_instant`'s, so the comparison cannot raise
    (#407). The list's own ``ListIssueDateTime`` bounds the window (#432); every
    failure here is reported under stage ``"expired"``."""
    if tl.next_update is None:
        return ("closed TL (null NextUpdate): ETSI TS 119 612 clause 5.3.15 — "
                "a closed list contributes no anchors")
    if tl.next_update < now:
        return f"NextUpdate {tl.next_update.isoformat()} is in the past"
    # The same clause bounds the window: a list whose NextUpdate is more than six
    # months after its ListIssueDateTime never expires in practice (#432). The issue
    # instant is read as strictly as NextUpdate (UTC, clause 5.1.3); absent or
    # malformed -> the window cannot be evaluated -> fail closed, as a problem.
    try:
        issued = _parse_datetime(tl.issue_datetime, "ListIssueDateTime")
    except TrustListParseError as exc:
        return f"ListIssueDateTime is unusable, the update window cannot be checked: {exc}"
    if issued is None:
        return ("ListIssueDateTime is absent, the six-month update window "
                "(clause 5.3.15) cannot be checked")
    try:
        ceiling = _plus_months(issued, _MAX_UPDATE_MONTHS)
    except ValueError:                  # year overflow: cannot evaluate -> fail closed
        return (f"ListIssueDateTime {issued.isoformat()} is too far in the future "
                f"to evaluate the {_MAX_UPDATE_MONTHS}-month update window")
    if tl.next_update > ceiling:
        return (f"NextUpdate {tl.next_update.isoformat()} is more than "
                f"{_MAX_UPDATE_MONTHS} months after ListIssueDateTime "
                f"{issued.isoformat()} (ETSI TS 119 612 clause 5.3.15)")
    return None


__all__ = [
    "DEFAULT_SELECT",
    "FetchTrustList",
    "Select",
    "ServiceStatus",
    "ServiceType",
    "VerifySignature",
    "consume_trust_list",
    "default_trust_list_fetch",
    "walk_lotl",
]
