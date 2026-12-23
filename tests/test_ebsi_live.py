"""
tests/test_ebsi_live.py — the two live EBSI lanes of .github/workflows/live-ebsi.yml, and the
offline tests of everything they decide with (#326, ADR-0009 "What to watch").

Three lanes, one workflow, never on a pull request:

  * ``live``    — the legacy v5 smoke, ``test_live_resolve`` in test_ebsi_verifier.py. Untouched.
  * ``core-v1`` — ``test_live_core_v1_preprod``: from the VERIFIED Trusted Nodes List take two
    preprod nodes (different operators, ``/v1/alive`` healthy), read a DID document and a
    Trusted Issuers Registry record from each through ``DidRegistryCoreV1`` / ``TirCoreV1``,
    and require the two parsed results to agree. The alarm for the Core v1 shapes and the
    per-node hosts that the golden fixtures pin offline. It reads no error response, so it
    does not watch the Problem Details ``type``: only the golden fixtures pin that.
  * ``tnl-watch`` — ``test_live_tnl_watch``: verify the live list chain, for each environment,
    with the SHIPPED seal pins and floors, a real clock and no stored state (the stateless
    caller of ADR-0009 D2), then turn red for each of: the list is within
    ``OPENVC_TNL_WARN_DAYS`` (default 14) of its ``expires``; ``tnl.json``'s ``version`` is not
    ``LAST_SEEN_TNL_VERSION``; ``trusted-keys.json``'s ``version`` is not
    ``LAST_SEEN_KEYS_VERSION``; the served ``seal-cert.pem`` is not a shipped pin (Europeum may
    have published the successor); the pin that made the served seal is within
    ``PIN_WARN_DAYS`` of its own expiry.

The job names say the cause. An error of the verifier always turns a job red: a signature error
with the shipped pins is a seal made with another certificate, ``NodeListSealExpired`` is a pin
nobody replaced in time, ``NodeListRollback`` is a shipped floor above the live version (an
outage by ADR-0009 D3) and ``NodeListExpired`` an expired list. The watch reports it as
``REFUSED``, next to the fingerprint of the served certificate, because a new certificate is the
likeliest cause. A 404 on a file of the list means EBSI changed how it publishes it (as it did in
December 2026).

What the watch does NOT see: a file rewritten under the same version (a caller that stored the
accepted pair gets ``NodeListRollback``), and a pin that is merged but not released, because the
workflow installs the checkout and not the published package.

OFFLINE (always run, no socket: an autouse fixture refuses one): the pure functions
(``tnl_watch_findings``, ``parse_warn_days``, ``select_nodes``, ``diff_observations``, the
summary renderers), the real chain fixture of #319 through the real verifier with the clock
fixed inside its window, and the whole core-v1 flow against the RECORDED preprod bodies of
two nodes (``tests/fixtures/ebsi/core-v1/``) through real clients with an injected transport.
Each live test is only the clock, the environment and the fetch around a lane function
(``core_v1_lane``, ``tnl_watch_lane``) that holds everything a run decides and writes: the
lanes run offline on those recorded bodies, so the step from a verdict to a red job is tested
too, and a test pins that each live test calls its lane.
LIVE (opt-in): ``OPENVC_EBSI_LIVE=1``, exactly the pattern of ``test_live_resolve``. The
workflow selects a live test with ``-k live_core_v1`` or ``-k live_tnl_watch``, so no offline
test name below contains either string (a test pins that).

Bumping ``LAST_SEEN_*``: they are what the live lists were when this file was last touched
(measured 2026-12-23). A red ``LIST_VERSION`` or ``KEYS_VERSION`` means EBSI published a new
list: bump the constant in a test-only PR, re-record ``tests/fixtures/ebsi/tnl/`` by hand, and
raise ``LIST_VERSION_FLOOR`` / ``KEYS_VERSION_FLOOR`` at the next release only if the shipped
code should enforce the new minimum, and never above a version EBSI has published.

``tests/`` is not a package: nothing is imported from another test module.
"""
from __future__ import annotations

import ast
import contextlib
import dataclasses
import inspect
import json
import logging
import os
import re
import socket
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Sequence
from urllib.parse import urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

httpx = pytest.importorskip("httpx")

from openvc import _json  # noqa: E402
from openvc.did.base import DidResolutionError  # noqa: E402
from openvc.proof.vc_jwt import VcJwtProofSuite  # noqa: E402
from openvc_ebsi import _cms  # noqa: E402
from openvc_ebsi.errors import (  # noqa: E402
    EbsiError,
    NodeListConfigError,
    NodeListEnvironmentMissing,
    NodeListError,
    NodeListExpired,
)
from openvc_ebsi.http import (  # noqa: E402
    TNL_HOST,
    EbsiHttpClient,
    HttpError,
    HttpForbiddenHost,
    HttpNotFound,
    HttpTransientExhausted,
    RetryPolicy,
    for_tnl,
    get_tnl_files,
)
from openvc_ebsi.models import IssuerRecord  # noqa: E402
from openvc_ebsi.nodes import (  # noqa: E402
    EUROPEUM_SEAL_ANCHORS,
    KEYS_VERSION_FLOOR,
    LIST_VERSION_FLOOR,
    Accepted,
    Node,
    SealAnchor,
    VerifiedNodeList,
    verify_node_list,
)
from openvc_ebsi.versioning import (  # noqa: E402
    DidEbsiResolver,
    did_registry_adapter,
    tir_adapter,
)

HERE = Path(__file__).parent
TNL_FIXTURES = HERE / "fixtures" / "ebsi" / "tnl"
CORE_FIXTURES = HERE / "fixtures" / "ebsi" / "core-v1"

# --------------------------------------------------------------------------- #
# What the live lists were when this file was last touched (decision 2 of #326)
# --------------------------------------------------------------------------- #

#: ``tnl.json`` ``version``, measured 2026-12-23 (the recorded fixture is version 5).
LAST_SEEN_TNL_VERSION = 5
#: ``trusted-keys.json`` ``version`` (not ``tnl.json``'s ``keysVersion``), measured 2026-12-23.
LAST_SEEN_KEYS_VERSION = 3

DEFAULT_WARN_DAYS = 14
MAX_WARN_DAYS = 400
#: ADR "Fixtures plan": the preprod RootTAO, a DID document with a secp256k1 and a P-256 key.
DEFAULT_CORE_DID = "did:ebsi:zmaEptEHQRAmkJnFV6ki3io"
SEAL_CERTIFICATE_URL = f"https://{TNL_HOST}/seal-cert.pem"
SEAL_CERTIFICATE_MAX_BYTES = 16 * 1024  # the file is 2232 bytes; a test-side bound
#: The verifier refuses the key list from the instant the pin that made its seal expires, so
#: before that the successor has to be published, checked, released and installed, AND the key
#: list sealed again with it.
PIN_WARN_DAYS = 45
ENVIRONMENTS = ("pilot", "preprod", "prod")
WANT_NODES = 2

needs_live = pytest.mark.skipif(
    os.getenv("OPENVC_EBSI_LIVE") != "1", reason="live EBSI test is opt-in")


#: The shipped pins: certificate SHA-256 to the end of its validity period.
SHIPPED_PINS = {anchor.sha256: anchor.not_after for anchor in EUROPEUM_SEAL_ANCHORS}


# --------------------------------------------------------------------------- #
# The watch: a pure function (no library API)
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Finding:
    """One reason to turn the watch red: a code and a one-line action."""
    code: str
    action: str

    def __str__(self) -> str:
        return f"{self.code}: {self.action}"


@dataclass(frozen=True)
class ServedCertificate:
    """What the served ``seal-cert.pem`` holds: the SHA-256 of its one certificate or, when
    there is nothing to compare with the pins, ``None`` and why."""
    sha256: str | None
    problem: str = ""


def _check_warn_days(value: object) -> int:
    if type(value) is not int or not 1 <= value <= MAX_WARN_DAYS:
        raise ValueError(
            f"warn_days must be an int from 1 to {MAX_WARN_DAYS}, not {value!r:.40}")
    return value


def parse_warn_days(text: str | None) -> int:
    """``OPENVC_TNL_WARN_DAYS``: unset or empty is the default (a ``schedule`` run has no
    dispatch input, and the runner then hands the job an empty string); anything else must
    be 1 to 4 ASCII digits in range, else ``ValueError``."""
    if text is None or text == "":
        return DEFAULT_WARN_DAYS
    if not isinstance(text, str) or re.fullmatch(r"[0-9]{1,4}", text) is None:
        raise ValueError(f"OPENVC_TNL_WARN_DAYS is not a whole number of days: {text!r:.40}")
    return _check_warn_days(int(text))


def _check_version(value: object, what: str) -> int:
    if type(value) is not int or value < 1:
        raise ValueError(f"{what} must be an int of at least 1, not {value!r:.40}")
    return value


def _check_digest(value: object, what: str) -> str:
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError(f"{what} must be 64 lower-case hex characters, not {value!r:.80}")
    return value


def _check_instant(value: object, what: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError(f"{what} must be an aware datetime, not {value!r:.40}")
    return value


def _check_pins(value: object) -> dict[str, datetime]:
    if not isinstance(value, Mapping) or not value:
        raise ValueError(f"pins must map at least one digest to its expiry, not {value!r:.40}")
    return {_check_digest(digest, "a pin"): _check_instant(until, "a pin's expiry")
            for digest, until in value.items()}


def _check_served(value: object) -> ServedCertificate:
    if not isinstance(value, ServedCertificate) or (value.sha256 is None) != bool(value.problem):
        raise ValueError(f"served must hold a digest or a problem, not {value!r:.80}")
    if value.sha256 is not None:
        _check_digest(value.sha256, "served.sha256")
    return value


def _time_left(until: datetime, now: datetime) -> str:
    left = until - now
    return ("already expired" if left <= timedelta(0)
            else f"{left.days} d {left.seconds // 3600} h away")


def certificate_findings(
        served: ServedCertificate, pins: Mapping[str, datetime]) -> list[Finding]:
    """``SEAL_CERTIFICATE`` when the served ``seal-cert.pem`` is not a shipped pin. A function of
    its own because it is what can still be said about a list the verifier refused."""
    served, shipped = _check_served(served), _check_pins(pins)
    if served.sha256 is None:
        return [Finding("SEAL_CERTIFICATE", (
            f"the served seal-cert.pem {served.problem}, so it cannot be compared with the "
            "shipped pins: look at it by hand"))]
    if served.sha256 in shipped:
        return []
    return [Finding("SEAL_CERTIFICATE", (
        f"the served seal-cert.pem is sha256 {served.sha256}, and no shipped pin: Europeum may "
        "have published the successor of its seal certificate. A pin is never taken from the "
        "network: check the fingerprint out of band (ADR-0009 open question 2), add the "
        "certificate to EUROPEUM_SEAL_ANCHORS next to the current one, and release"))]


def tnl_watch_findings(
    *,
    now: datetime,
    expires: datetime,
    list_version: int,
    keys_version: int,
    served: ServedCertificate,
    seal_pin: str,
    pins: Mapping[str, datetime],
    warn_days: int,
    last_seen_list: int,
    last_seen_keys: int,
) -> list[Finding]:
    """Every reason to be red about a list the verifier accepted, in a fixed order:
    ``EXPIRING``, ``LIST_VERSION``, ``KEYS_VERSION``, ``SEAL_CERTIFICATE``, ``PIN_EXPIRING``.
    Empty when the watch is green.

    ``expires - now <= warn_days`` days is ``EXPIRING``, an expired list included.
    ``list_version`` is ``tnl.json``'s ``version``; ``keys_version`` is
    ``trusted-keys.json``'s OWN ``version`` (the rotation signal the seal covers), never
    ``tnl.json``'s ``keysVersion``. A version that differs in either direction is a finding:
    higher means EBSI reissued, lower means a rollback or a stale mirror.
    ``served`` is the served ``seal-cert.pem`` and ``pins`` the shipped certificates with their
    expiry (:func:`certificate_findings`). ``seal_pin`` is the one that made the served SEAL:
    ``PIN_WARN_DAYS`` before IT expires is ``PIN_EXPIRING``, whatever else is pinned, because the
    verifier refuses the key list from then on until Europeum seals it again. Bad arguments (a
    ``bool`` or ``str`` ``warn_days``, an out-of-range one, a naive datetime, ...) raise
    ``ValueError`` rather than compare wrongly: a watch that cannot be trusted is worse than
    none."""
    days = _check_warn_days(warn_days)
    now = _check_instant(now, "now")
    expires = _check_instant(expires, "expires")
    live_list = _check_version(list_version, "list_version")
    live_keys = _check_version(keys_version, "keys_version")
    seen_list = _check_version(last_seen_list, "last_seen_list")
    seen_keys = _check_version(last_seen_keys, "last_seen_keys")
    shipped = _check_pins(pins)
    if _check_digest(seal_pin, "seal_pin") not in shipped:
        raise ValueError(f"seal_pin is not one of the pins: {seal_pin}")

    findings: list[Finding] = []
    if expires - now <= timedelta(days=days):
        findings.append(Finding("EXPIRING", (
            f"the node list expires {_instant_text(expires)} ({_time_left(expires, now)}; "
            f"warning at {days} d): look for a reissue on https://tnl.ebsi.eu; if none appears "
            "every strict client fails closed at that instant (ADR-0009 D5)")))
    if live_list != seen_list:
        findings.append(Finding("LIST_VERSION", (
            f"tnl.json is version {live_list}, last seen {seen_list}: bump "
            "LAST_SEEN_TNL_VERSION in tests/test_ebsi_live.py (test-only PR), re-record "
            "tests/fixtures/ebsi/tnl/, and raise LIST_VERSION_FLOOR at the next release only "
            "if it should enforce the new minimum (never above a published version)")))
    if live_keys != seen_keys:
        findings.append(Finding("KEYS_VERSION", (
            f"trusted-keys.json is version {live_keys}, last seen {seen_keys}: the custodians "
            "or the threshold may have changed; bump LAST_SEEN_KEYS_VERSION in "
            "tests/test_ebsi_live.py, re-record the fixtures, and raise KEYS_VERSION_FLOOR at "
            "the next release only if it should enforce the new minimum")))
    findings += certificate_findings(served, shipped)
    until = shipped[seal_pin]
    if until - now <= timedelta(days=PIN_WARN_DAYS):
        remedy = (
            "a pin that lasts longer is shipped already, so what is missing is a new seal: ask "
            "Europeum to seal the key list with it" if max(shipped.values()) > until else
            "pin the successor and release, or ask Europeum for it if seal-cert.pem still shows "
            "the old certificate")
        findings.append(Finding("PIN_EXPIRING", (
            f"the pin that made the served seal expires {_instant_text(until)} "
            f"({_time_left(until, now)}; warning at {PIN_WARN_DAYS} d): the verifier refuses the "
            f"key list from that instant on; {remedy}")))
    return findings


def _instant_text(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace(
        "+00:00", "Z")


# --------------------------------------------------------------------------- #
# Node selection (an injected get_json, so the failure cases are offline)
# --------------------------------------------------------------------------- #

#: What a node can do wrong that is the NODE's failure: any typed error of the client (a 403,
#: a 5xx once the retries are spent, a 3xx, a non-JSON 200), a bare transport error.
NODE_ERRORS = (EbsiError, httpx.HTTPError, OSError)


@dataclass(frozen=True)
class NodeFailure:
    """Why a node was not used. ``kind`` is an exception class name or ``not-healthy``, and
    ``status`` the HTTP status when the exception carried one. Never a message and never a
    body: a node's firewall page (a measured 35 KB of HTML) is not parsed or reported."""
    host: str
    kind: str
    status: int | None

    def __str__(self) -> str:
        return f"{self.host}: {self.kind}" + ("" if self.status is None else f" {self.status}")


@dataclass(frozen=True)
class Selection:
    chosen: tuple[Node, ...]
    failures: tuple[NodeFailure, ...]
    skipped: tuple[str, ...]            # hosts passed over: an operator already chosen


def _status_of(exc: BaseException) -> int | None:
    status = getattr(exc, "status", None)
    return status if type(status) is int else None


def select_nodes(nodes: Sequence[Node], get_json: Callable[[str], Any],
                 *, want: int = WANT_NODES) -> Selection:
    """The first *want* nodes, in list order, with different ``organisation`` whose
    ``GET /v1/alive`` answers ``health_global`` 1. Stops probing once it has them. A node
    that fails (any of :data:`NODE_ERRORS`, or a 200 that does not say healthy) is recorded and
    passed over; a node of an operator already chosen is skipped without a request, so an
    operator whose first node was down can still be represented by its second."""
    chosen: list[Node] = []
    failures: list[NodeFailure] = []
    skipped: list[str] = []
    organisations: set[str] = set()
    for node in nodes:
        if len(chosen) >= want:
            break
        if node.organisation in organisations:
            skipped.append(node.host)
            continue
        try:
            body = get_json(f"{node.origin}/v1/alive")
        except NODE_ERRORS as exc:
            failures.append(NodeFailure(node.host, type(exc).__name__, _status_of(exc)))
            continue
        health = body.get("health_global") if isinstance(body, dict) else None
        if type(health) is not int or health != 1:
            failures.append(NodeFailure(node.host, "not-healthy", 200))
            continue
        organisations.add(node.organisation)
        chosen.append(node)
    return Selection(tuple(chosen), tuple(failures), tuple(skipped))


class NodeClients:
    """One :class:`EbsiHttpClient` per node, each allow-listing that node's host alone
    (ADR-0009 D1), built on first use. ``get_json`` routes by the URL's host and refuses any
    host that is not a node of the verified list, so a hand-written URL cannot reach elsewhere
    through it. ``factory`` is the seam for tests."""

    def __init__(self, nodes: Sequence[Node],
                 factory: Callable[[str], EbsiHttpClient] | None = None) -> None:
        self._hosts = frozenset(node.host for node in nodes)
        self._factory = factory or (lambda host: EbsiHttpClient(allowed_hosts={host}))
        self._clients: dict[str, EbsiHttpClient] = {}

    def get_json(self, url: str) -> dict[str, Any]:
        host = (urlsplit(url).hostname or "").lower()
        if host not in self._hosts:
            raise AssertionError(f"not a node of the verified list: {host!r:.80}")
        client = self._clients.get(host)
        if client is None:
            client = self._clients[host] = self._factory(host)
        return client.get_json(url)

    def close(self) -> None:
        for client in self._clients.values():
            client.close()
        self._clients.clear()


# --------------------------------------------------------------------------- #
# Reading a DID document and an issuer record from a node, and comparing two nodes
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Observation:
    """What one node answered, reduced to what two honest nodes must agree on."""
    host: str
    did_id: str
    methods: tuple[tuple[str, str, str, str], ...]     # (id, type, controller, JWK), by id
    record_did: str
    has_attributes: bool
    accreditations: tuple[tuple[Any, ...], ...]        # one tuple per accreditation, sorted


def observe_node(node: Node, get_json: Callable[[str], Any], did: str) -> Observation:
    """Resolve *did* and read its issuer record from *node* on the Core v1 lane.

    Single-level trust only (``peek_claims``, no ``trust_anchors=``): recursive trust on a
    Core v1 root is a separate opt-in (#323)."""
    resolver = DidEbsiResolver(
        get_json, decode_jwt=VcJwtProofSuite().peek_claims, base=node.origin,
        didr=did_registry_adapter("core-v1"), tir=tir_adapter("core-v1"))
    doc = resolver.resolve(did)
    assert doc.id == did, f"{node.host}: the DID document names another DID"
    assert doc.verification_methods, f"{node.host}: the DID document has no verification method"
    record = resolver.issuer_record(did)
    assert record.did == did, f"{node.host}: the issuer record names another DID"
    if record.has_attributes:
        assert record.accreditations, f"{node.host}: hasAttributes, but the walk found none"
    return _observation(node.host, doc.id, doc.verification_methods, record)


def _observation(host: str, did_id: str, methods: Sequence[Any], record: IssuerRecord
                 ) -> Observation:
    return Observation(
        host=host,
        did_id=did_id,
        methods=tuple(sorted(
            (vm.id, vm.type, vm.controller,
             json.dumps(vm.public_key_jwk, sort_keys=True, separators=(",", ":")))
            for vm in methods)),
        record_did=record.did,
        has_attributes=record.has_attributes,
        accreditations=tuple(sorted(
            (a.attribute_id, a.issuer_type, a.tao, a.root_tao, a.credential_types,
             a.credential_jwt) for a in record.accreditations)),
    )


def diff_observations(first: Observation, second: Observation) -> list[str]:
    """The fields on which two nodes disagree, by NAME (never by value: the values are a
    node's own words). Empty when they agree. Ordering is not compared: a list a ledger
    returns in another order is not drift."""
    differences = []
    for label, left, right in (
        ("DID document id", first.did_id, second.did_id),
        ("verification methods (ids, types, controllers, keys)", first.methods, second.methods),
        ("issuer record DID", first.record_did, second.record_did),
        ("issuer record hasAttributes", first.has_attributes, second.has_attributes),
        ("issuer record accreditations", first.accreditations, second.accreditations),
    ):
        if left != right:
            differences.append(f"{label}: {first.host} and {second.host} differ")
    return differences


@dataclass
class CoreRun:
    """What one pass of the core-v1 smoke saw, filled in as it goes, so the step summary can
    be written even when a read raises."""
    selection: Selection | None = None
    reads: list[tuple[str, str]] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    differences: list[str] = field(default_factory=list)
    counts: Counter[str] = field(default_factory=Counter)


def probe_client(host: str) -> EbsiHttpClient:
    """The ``/v1/alive`` probe's client: one attempt, so a node that does not answer costs
    one timeout and not three (the reads keep the shipped retry policy)."""
    return EbsiHttpClient(allowed_hosts={host}, retry=RetryPolicy(attempts=1))


def run_core_v1(run: CoreRun, nodes: Sequence[Node], did: str) -> None:
    """Select two healthy nodes of different operators, read *did* from each, compare. GET
    only, sequential, a client per node and per purpose. A read that fails after its node
    answered ``/v1/alive`` is not failed over: it is the drift this lane exists to see."""
    probes = NodeClients(nodes, probe_client)
    readers = NodeClients(nodes)
    try:
        with count_requests([node.host for node in nodes]) as counted:
            run.counts = counted
            run.selection = select_nodes(nodes, probes.get_json)
            if len(run.selection.chosen) < WANT_NODES:
                run.reads = [(node.host, "alive, not read") for node in run.selection.chosen]
                return
            for node in run.selection.chosen:
                try:
                    run.observations.append(observe_node(node, readers.get_json, did))
                except Exception as exc:       # the summary names the node, then this re-raises
                    run.reads.append((node.host, f"read failed: {type(exc).__name__}"))
                    raise
                run.reads.append((node.host, "read ok"))
        run.differences = diff_observations(*run.observations)
    finally:
        probes.close()
        readers.close()


def too_few_nodes_message(selection: Selection) -> str:
    return (f"fewer than {WANT_NODES} usable preprod nodes (different operators, /v1/alive "
            f"healthy): {len(selection.chosen)} found; failures: "
            + ("; ".join(str(failure) for failure in selection.failures) or "none"))


# --------------------------------------------------------------------------- #
# Counting the requests a run makes (httpx logs one INFO line per response)
# --------------------------------------------------------------------------- #

_REQUEST_LINE = re.compile(r"HTTP Request: [A-Z]+ https://([A-Za-z0-9.-]+)(?::443)?[/?#\s]")


class RequestCounter(logging.Handler):
    """Counts the ``HTTP Request:`` lines httpx logs, per host, for the given hosts only: the
    real number of responses received, retries included (a call counter would miss them)."""

    def __init__(self, hosts: Sequence[str]) -> None:
        super().__init__(level=logging.INFO)
        self._hosts = frozenset(host.lower() for host in hosts)
        self.counts: Counter[str] = Counter()

    def emit(self, record: logging.LogRecord) -> None:
        match = _REQUEST_LINE.match(record.getMessage())
        if match is not None and match.group(1).lower() in self._hosts:
            self.counts[match.group(1).lower()] += 1


@contextlib.contextmanager
def count_requests(hosts: Sequence[str]) -> Iterator[Counter[str]]:
    handler = RequestCounter(hosts)
    logger = logging.getLogger("httpx")
    level = logger.level
    logger.addHandler(handler)
    if not logger.isEnabledFor(logging.INFO):
        logger.setLevel(logging.INFO)
    try:
        yield handler.counts
    finally:
        logger.removeHandler(handler)
        logger.setLevel(level)


# --------------------------------------------------------------------------- #
# The step summary: validated values only
# --------------------------------------------------------------------------- #

_CELL = re.compile(r"[A-Za-z0-9 ._:/+()=,-]{0,200}")


def _cell(value: object) -> str:
    """A value that is safe in a Markdown table cell: an int, an aware datetime from the
    verifier, or a short plain-ASCII string (a host the verifier accepted, an exception class
    name, a DID). Anything else is not shown, so a hostile response body, which never reaches
    this function, could not reach the page either."""
    if type(value) is int:
        return str(value)
    if isinstance(value, datetime) and value.tzinfo is not None:
        return _instant_text(value)
    if type(value) is str and _CELL.fullmatch(value) is not None:
        return value
    return "(not shown)"


def _served_text(served: ServedCertificate) -> str:
    if served.sha256 in SHIPPED_PINS:
        return "a shipped pin"
    return f"NOT a shipped pin ({_cell(served.sha256 or served.problem)})"


def _tnl_page(rows: Sequence[tuple[str, str]], findings: Sequence[Finding]) -> str:
    lines = ["### TNL watch", "", "| | |", "|---|---|"]
    lines += [f"| {label} | {value} |" for label, value in rows]
    lines += ["", "**Findings:** none" if not findings else "**Findings:**", ""]
    lines += [f"- `{_cell(finding.code)}`" for finding in findings]
    return "\n".join(lines) + "\n"


def render_tnl_summary(
    *, result: VerifiedNodeList, now: datetime, nodes: Mapping[str, int], threshold: int,
    warn_days: int, served: ServedCertificate, seal_pin: str, requests: Counter[str],
    findings: Sequence[Finding],
) -> str:
    left = result.expires - now
    days_left = left.days if left >= timedelta(0) else "expired"
    return _tnl_page([
        ("tnl.json version", f"{_cell(result.version)} (last seen {_cell(LAST_SEEN_TNL_VERSION)};"
                             f" shipped floor {_cell(LIST_VERSION_FLOOR)}, lag"
                             f" {_cell(LAST_SEEN_TNL_VERSION - LIST_VERSION_FLOOR)})"),
        ("issued", _cell(result.issued)),
        ("expires", _cell(result.expires)),
        ("days left", f"{_cell(days_left)} (warning at {_cell(warn_days)})"),
        ("nodes", ", ".join(f"{_cell(name)} {_cell(count)}" for name, count in nodes.items())),
        ("trusted-keys.json version",
         f"{_cell(result.accepted_keys.version)} (last seen {_cell(LAST_SEEN_KEYS_VERSION)};"
         f" shipped floor {_cell(KEYS_VERSION_FLOOR)}, lag"
         f" {_cell(LAST_SEEN_KEYS_VERSION - KEYS_VERSION_FLOOR)})"),
        ("custodian threshold", _cell(threshold)),
        ("seal-cert.pem", _served_text(served)),
        ("the pin that made the seal expires", _cell(SHIPPED_PINS[seal_pin])),
        ("requests", _requests_text(requests)),
    ], findings)


def render_refused_summary(
    *, error: NodeListError, served: ServedCertificate, requests: Counter[str],
    findings: Sequence[Finding],
) -> str:
    """The page for a list the verifier refused: nothing of the list, whose bytes are not
    authenticated, only the class of the error and the served certificate."""
    return _tnl_page([
        ("the list was refused", _cell(type(error).__name__)),
        ("seal-cert.pem", _served_text(served)),
        ("requests", _requests_text(requests)),
    ], findings)


def render_core_summary(
    *, did: str, selection: Selection | None, reads: Sequence[tuple[str, str]],
    requests: Counter[str], differences: Sequence[str],
) -> str:
    """*reads* is ``(host, outcome)`` for each chosen node, the outcome a short fixed phrase
    or an exception class name."""
    lines = ["### Core v1 preprod smoke", "", f"DID: `{_cell(did)}`", "",
             "| node | outcome | requests |", "|---|---|---|"]
    for host, outcome in reads:
        lines.append(f"| {_cell(host)} | {_cell(outcome)} | {_cell(requests.get(host, 0))} |")
    if selection is not None:
        for failure in selection.failures:
            lines.append(f"| {_cell(failure.host)} | not used: {_cell(failure.kind)}"
                         f"{'' if failure.status is None else ' ' + _cell(failure.status)}"
                         f" | {_cell(requests.get(failure.host, 0))} |")
        if selection.skipped:
            lines += ["", f"Passed over without a request (same operator as a chosen node): "
                          f"{_cell(len(selection.skipped))}"]
    lines += ["", "**Differences between the two nodes:** none" if not differences
              else "**Differences between the two nodes:**"]
    lines += [f"- {_cell(item)}" for item in differences]
    return "\n".join(lines) + "\n"


def _requests_text(requests: Counter[str]) -> str:
    if not requests:
        return "0"
    return ", ".join(f"{_cell(host)}: {_cell(count)}" for host, count in sorted(requests.items()))


def write_step_summary(markdown: str) -> None:
    """Append to ``$GITHUB_STEP_SUMMARY`` when the runner sets it (and nowhere else). Only the
    two lanes call this: ``ci.yml`` runs the offline suite on a runner that sets the variable
    too, and must not write a page, so an autouse fixture unsets it for every offline test and
    the tests of a lane point it at a temporary file."""
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(markdown + "\n")


# --------------------------------------------------------------------------- #
# The list chain: fetched as served, verified as the stateless caller
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Chain:
    """The four files of the list, exactly as ``https://tnl.ebsi.eu/`` served them. UNTRUSTED
    until :func:`verify_chain` accepts them."""
    tnl: bytes
    tnl_sig: bytes
    keys: bytes
    keys_seal: bytes


def verify_chain(chain: Chain, *, now: datetime, environment: str = "preprod") -> VerifiedNodeList:
    """The stateless caller of ADR-0009 D2: the shipped pins and floors, the real *now*, no
    ``last_accepted_*`` and no ``max_age``."""
    return verify_node_list(
        tnl=chain.tnl, tnl_sig=chain.tnl_sig, keys=chain.keys, keys_seal=chain.keys_seal,
        environment=environment, now=now, last_accepted_list=None, last_accepted_keys=None)


def sealing_pin(chain: Chain) -> str:
    """The SHA-256 of the shipped pin that made the served seal, found as the verifier finds it:
    by the issuer and serial number the seal names. Only for a chain the verifier ACCEPTED."""
    signer = _cms.read_seal(chain.keys_seal).signer
    return next(anchor.sha256 for anchor in EUROPEUM_SEAL_ANCHORS
                if _cms.read_certificate(anchor.certificate).signer == signer)


def _fixture(name: str) -> bytes:
    return (TNL_FIXTURES / name).read_bytes()


def fixture_chain() -> Chain:
    return Chain(_fixture("tnl.json"), _fixture("tnl.json.sig"), _fixture("trusted-keys.json"),
                 _fixture("trusted-keys.p7s"))


def fetch_chain() -> tuple[Chain, Counter[str]]:
    """Four GETs to ``tnl.ebsi.eu`` and nowhere else (never the node set, ADR-0009 D4),
    through the shipped client: redirects off, a 200 or an error that names the file, the
    default User-Agent, the per-file caps. Returns the bytes with the number of responses
    counted."""
    with count_requests([TNL_HOST]) as counts, for_tnl() as client:
        files = get_tnl_files(client)
    bodies = {name: response.body for name, response in files.items()}
    assert all(body is not None for body in bodies.values())
    return Chain(bodies["tnl.json"], bodies["tnl.json.sig"],  # type: ignore[arg-type]
                 bodies["trusted-keys.json"], bodies["trusted-keys.p7s"]), counts


def read_served_certificate(body: bytes) -> ServedCertificate:
    """The certificate of a ``seal-cert.pem``. It is never given to the verifier, whose pins are
    the shipped ones: it is only compared with them."""
    try:
        return ServedCertificate(SealAnchor.from_certificate(body).sha256)
    except NodeListConfigError:            # a bundle, another kind of key, not a certificate
        return ServedCertificate(None, "is not one certificate that can be pinned")


def fetch_served_certificate() -> tuple[ServedCertificate, Counter[str]]:
    """One GET, for the watch alone. The list verifies without this file, so a failure to read
    it is a finding and not an error."""
    with count_requests([TNL_HOST]) as counts, for_tnl() as client:
        try:
            body = client.get_bytes(
                SEAL_CERTIFICATE_URL, max_bytes=SEAL_CERTIFICATE_MAX_BYTES).body
        except EbsiError as exc:
            status = _status_of(exc)
            detail = type(exc).__name__ + ("" if status is None else f" {status}")
            return ServedCertificate(None, f"could not be fetched ({detail})"), counts
    assert body is not None                # no ETag was sent, so there is no 304
    return read_served_certificate(body), counts


def key_list_threshold(chain: Chain) -> int:
    """``threshold`` of an ACCEPTED ``trusted-keys.json`` (read after the verifier accepted
    it, through the bounded loader), for the summary only."""
    threshold = _json.loads(chain.keys, reject_ambiguous=True)["threshold"]
    assert type(threshold) is int
    return threshold


def watch(result: VerifiedNodeList, chain: Chain, served: ServedCertificate, *, now: datetime,
          warn_days: int) -> list[Finding]:
    """The live watch's decision about a list the verifier accepted: the result, its seal and
    the served certificate against the constants of this file and the shipped pins.
    ``result.accepted_keys.version`` is the key list's own version; ``result.keys_version`` is
    the ``keysVersion`` that ``tnl.json`` names, which is not the rotation signal."""
    return tnl_watch_findings(
        now=now, expires=result.expires, list_version=result.version,
        keys_version=result.accepted_keys.version, served=served, seal_pin=sealing_pin(chain),
        pins=SHIPPED_PINS, warn_days=warn_days, last_seen_list=LAST_SEEN_TNL_VERSION,
        last_seen_keys=LAST_SEEN_KEYS_VERSION)


# --------------------------------------------------------------------------- #
# The two lanes: everything a live test decides and writes, short of the clock, the
# environment and the fetch, so the offline suite runs it on recorded bodies
# --------------------------------------------------------------------------- #

def core_v1_lane(nodes: Sequence[Node], did: str) -> None:
    """The core-v1 smoke over the nodes of a VERIFIED list: select, read, compare, write the
    step summary (also when a read raises), and turn the outcome into a red job: fewer than
    two usable nodes, or two parsed results that differ. A read that raises propagates."""
    run = CoreRun()
    try:
        run_core_v1(run, nodes, did)
    finally:
        write_step_summary(render_core_summary(
            did=did, selection=run.selection, reads=run.reads, requests=run.counts,
            differences=run.differences))
    assert run.selection is not None
    if len(run.selection.chosen) < WANT_NODES:
        pytest.fail(too_few_nodes_message(run.selection), pytrace=False)
    assert not run.differences, "; ".join(run.differences)


def tnl_watch_lane(chain: Chain, served: ServedCertificate, requests: Counter[str],
                   *, now: datetime, warn_days: int) -> None:
    """The watch over the files as served: verify the list for every environment, write the step
    summary, then fail once with every finding (the code and the action each, in the fixed
    order). A list the verifier refuses is ``REFUSED``, followed by what the served certificate
    says, because that is where a new seal certificate shows."""
    try:
        results = {name: verify_chain(chain, now=now, environment=name) for name in ENVIRONMENTS}
    except NodeListError as exc:
        findings = [Finding("REFUSED", f"{type(exc).__name__}: {exc}"),
                    *certificate_findings(served, SHIPPED_PINS)]
        page = render_refused_summary(
            error=exc, served=served, requests=requests, findings=findings)
    else:
        result = results["preprod"]
        findings = watch(result, chain, served, now=now, warn_days=warn_days)
        page = render_tnl_summary(
            result=result, now=now, nodes={name: len(r.nodes) for name, r in results.items()},
            threshold=key_list_threshold(chain), warn_days=warn_days, served=served,
            seal_pin=sealing_pin(chain), requests=requests, findings=findings)
    write_step_summary(page)
    if findings:
        pytest.fail("\n".join(str(finding) for finding in findings), pytrace=False)


# =========================================================================== #
# LIVE (opt-in): OPENVC_EBSI_LIVE=1. Each reaches public, read-only, unauthenticated hosts.
# =========================================================================== #

@pytest.fixture(scope="module")
def live_chain() -> tuple[Chain, Counter[str]]:
    """The four files, fetched once per pytest process (the two workflow jobs are two
    processes, each fetching its own). Requested only by the live tests, which the skipif
    mark skips before any fixture runs."""
    return fetch_chain()


@needs_live
def test_live_core_v1_preprod(live_chain: tuple[Chain, Counter[str]]) -> None:
    chain, _ = live_chain
    result = verify_chain(chain, now=datetime.now(timezone.utc))   # an error is a red job
    core_v1_lane(result.nodes, os.getenv("OPENVC_EBSI_CORE_DID", DEFAULT_CORE_DID))


@needs_live
def test_live_tnl_watch(live_chain: tuple[Chain, Counter[str]]) -> None:
    chain, requests = live_chain
    warn_days = parse_warn_days(os.getenv("OPENVC_TNL_WARN_DAYS"))
    served, more = fetch_served_certificate()
    tnl_watch_lane(chain, served, requests + more, now=datetime.now(timezone.utc),
                   warn_days=warn_days)


# =========================================================================== #
# OFFLINE
# =========================================================================== #

@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    """The default suite makes no request: a socket connect or a name lookup fails the test."""
    if request.node.name in LIVE_TESTS:
        return                      # skipped unless OPENVC_EBSI_LIVE=1, and then meant to connect

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("the offline suite opened a socket or resolved a name")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


@pytest.fixture(autouse=True)
def _no_runner_summary(monkeypatch: pytest.MonkeyPatch, request: pytest.FixtureRequest) -> None:
    """``ci.yml`` runs this module on a runner that sets ``GITHUB_STEP_SUMMARY``: an offline
    test of a lane must not append its recorded-body page to that job's summary. A test that
    wants to read the summary points the variable at a temporary file."""
    if request.node.name in LIVE_TESTS:
        return                      # the live job is meant to write its page
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)


NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
EXPIRES = datetime(2027, 3, 17, 13, 3, 22, tzinfo=timezone.utc)      # the recorded list's
PIN_EXPIRES = datetime(2027, 10, 29, 13, 18, 3, tzinfo=timezone.utc)    # its seal's pin
RECORDED_PIN = "1e753ee0be8ab9b09c78f5bb21d8277fa7119b6bf53482f61663261783dd5a2d"
FIXTURE_LIST_VERSION = 5
FIXTURE_KEYS_VERSION = 3
SECOND = timedelta(seconds=1)
H1 = "a" * 64
H2 = "b" * 64


def _findings(**over: Any) -> list[Finding]:
    args: dict[str, Any] = dict(
        now=NOW, expires=EXPIRES, list_version=4, keys_version=1, served=ServedCertificate(H1),
        seal_pin=H1, pins={H1: PIN_EXPIRES}, warn_days=14, last_seen_list=4, last_seen_keys=1)
    args.update(over)
    return tnl_watch_findings(**args)


def _codes(findings: list[Finding]) -> list[str]:
    return [finding.code for finding in findings]


def fixture_served() -> ServedCertificate:
    return read_served_certificate(_fixture("seal-cert.pem"))


def _last_seen(monkeypatch: pytest.MonkeyPatch, *, list_version: int = 5,
               keys_version: int = 3) -> None:
    """Set the last-seen constants for one test, by default to the versions of the recorded
    files: the constants move with the live list, the recorded files stay where they were."""
    monkeypatch.setitem(globals(), "LAST_SEEN_TNL_VERSION", list_version)
    monkeypatch.setitem(globals(), "LAST_SEEN_KEYS_VERSION", keys_version)


# ---- warn_days and OPENVC_TNL_WARN_DAYS: bad values are ValueError, exactly --------------

BAD_WARN_DAYS = [True, False, "14", 14.0, 0, -1, 401, 10**9, None, b"14", [14]]


@pytest.mark.parametrize("value", BAD_WARN_DAYS, ids=repr)
def test_warn_days_of_the_wrong_type_or_range_is_a_value_error(value: object) -> None:
    with pytest.raises(ValueError) as caught:
        _findings(warn_days=value)
    assert type(caught.value) is ValueError


@pytest.mark.parametrize("text", [
    "abc", "1.5", " 14", "14 ", "+14", "-1", "0", "401", "00401", "٣", "1_0", "0x10", "1e1",
    "14\n", "99999", "fourteen"])
def test_an_unparseable_warn_days_environment_value_is_a_value_error(text: str) -> None:
    with pytest.raises(ValueError) as caught:
        parse_warn_days(text)
    assert type(caught.value) is ValueError


def test_warn_days_environment_value_parses_and_defaults() -> None:
    assert parse_warn_days(None) == 14
    assert parse_warn_days("") == 14            # a schedule run: the dispatch input is empty
    assert [parse_warn_days(t) for t in ("14", "365", "400", "1", "0014")] == [
        14, 365, 400, 1, 14]


def test_the_edges_of_warn_days_are_accepted() -> None:
    assert _codes(_findings(warn_days=1, expires=NOW + timedelta(days=1))) == ["EXPIRING"]
    assert _codes(_findings(warn_days=400, expires=NOW + timedelta(days=401))) == []


@pytest.mark.parametrize("name,value", [
    ("list_version", True), ("list_version", 0), ("list_version", "4"), ("list_version", 4.0),
    ("keys_version", True), ("keys_version", 0), ("keys_version", None),
    ("last_seen_list", True), ("last_seen_list", -1), ("last_seen_keys", "1"),
    ("served", None), ("served", H1), ("served", ServedCertificate(None)),
    ("served", ServedCertificate(H1, "and a problem")), ("served", ServedCertificate("A" * 64)),
    ("served", ServedCertificate("a" * 63)), ("served", ServedCertificate(H1 + "\n")),
    ("seal_pin", None), ("seal_pin", "A" * 64), ("seal_pin", H2),       # H2 is no pin
    ("pins", {}), ("pins", None), ("pins", [H1]), ("pins", {"A" * 64: PIN_EXPIRES}),
    ("pins", {H1: PIN_EXPIRES.replace(tzinfo=None)}), ("pins", {H1: None}),
    ("now", datetime(2026, 10, 16, 12, 0, 0)), ("now", "2026-10-16T12:00:00Z"),
    ("expires", datetime(2027, 1, 4, 13, 33, 18)), ("expires", None),
])
def test_a_malformed_argument_is_a_value_error_not_a_wrong_comparison(
        name: str, value: object) -> None:
    with pytest.raises(ValueError) as caught:
        _findings(**{name: value})
    assert type(caught.value) is ValueError


# ---- EXPIRING: exactly warn_days is red, one second more is not --------------------------

def test_exactly_warn_days_before_expiry_is_expiring() -> None:
    assert _codes(_findings(now=EXPIRES - timedelta(days=14))) == ["EXPIRING"]


def test_one_second_outside_warn_days_is_not_expiring() -> None:
    assert _findings(now=EXPIRES - timedelta(days=14) - SECOND) == []
    assert _codes(_findings(now=EXPIRES - timedelta(days=14) + SECOND)) == ["EXPIRING"]


@pytest.mark.parametrize("remaining", [timedelta(0), -SECOND, -timedelta(days=30)], ids=repr)
def test_an_expired_list_is_expiring(remaining: timedelta) -> None:
    findings = _findings(now=EXPIRES - remaining)
    assert _codes(findings) == ["EXPIRING"]
    assert "already expired" in findings[0].action


def test_expiring_names_the_days_left_and_the_instant() -> None:
    action = _findings(now=EXPIRES - timedelta(days=7, hours=7))[0].action
    assert "2027-03-17T13:03:22Z" in action and "7 d 7 h away" in action


# ---- the version and seal-certificate findings ---------------------------------------------

@pytest.mark.parametrize("live", [3, 5])
def test_a_list_version_that_moved_either_way_is_a_finding(live: int) -> None:
    findings = _findings(list_version=live)
    assert _codes(findings) == ["LIST_VERSION"]
    assert f"version {live}, last seen 4" in findings[0].action


@pytest.mark.parametrize("live", [2, 3])
def test_a_key_list_version_that_moved_is_a_finding(live: int) -> None:
    assert _codes(_findings(keys_version=live)) == ["KEYS_VERSION"]


def test_the_key_list_version_is_compared_to_its_own_last_seen_value() -> None:
    # tnl.json's keysVersion is not an input at all; the two last-seen values are independent
    assert _codes(_findings(list_version=4, keys_version=1, last_seen_list=1,
                            last_seen_keys=4)) == ["LIST_VERSION", "KEYS_VERSION"]


def test_a_served_certificate_that_is_no_pin_is_a_finding_that_names_it() -> None:
    findings = _findings(served=ServedCertificate(H2))
    assert _codes(findings) == ["SEAL_CERTIFICATE"]
    assert f"sha256 {H2}" in findings[0].action and "out of band" in findings[0].action
    unread = _findings(served=ServedCertificate(None, "could not be fetched (HttpError 403)"))
    assert _codes(unread) == ["SEAL_CERTIFICATE"]
    assert "seal-cert.pem could not be fetched (HttpError 403), so" in unread[0].action


def test_any_shipped_pin_may_be_the_served_certificate() -> None:
    pins = {H1: PIN_EXPIRES, H2: PIN_EXPIRES + timedelta(days=365)}
    for served in (H1, H2):                    # before and after the publisher switches
        assert _findings(pins=pins, served=ServedCertificate(served)) == []


def test_the_pin_warning_starts_pin_warn_days_before_the_pin_of_the_seal_expires() -> None:
    mark = PIN_EXPIRES - timedelta(days=PIN_WARN_DAYS)
    fresh = PIN_EXPIRES + timedelta(days=365)               # a list far from its own expiry
    assert _findings(now=mark - SECOND, expires=fresh) == []
    findings = _findings(now=mark, expires=fresh)
    assert _codes(findings) == ["PIN_EXPIRING"]
    assert "2027-10-29T13:18:03Z (45 d 0 h away; warning at 45 d)" in findings[0].action
    assert "pin the successor and release" in findings[0].action
    late = _findings(now=PIN_EXPIRES, expires=fresh)
    assert _codes(late) == ["PIN_EXPIRING"] and "already expired" in late[0].action


def test_a_successor_that_is_only_pinned_does_not_silence_the_pin_warning() -> None:
    # the verifier refuses the served seal once the pin that made it expires, however many
    # other pins openvc ships: only a new seal ends the warning
    args: dict[str, Any] = dict(
        now=PIN_EXPIRES - SECOND, expires=PIN_EXPIRES + timedelta(days=60),
        pins={H1: PIN_EXPIRES, H2: PIN_EXPIRES + timedelta(days=365)})
    findings = _findings(seal_pin=H1, **args)
    assert _codes(findings) == ["PIN_EXPIRING"]
    assert "2027-10-29T13:18:03Z" in findings[0].action
    assert "ask Europeum to seal the key list with it" in findings[0].action
    assert _findings(seal_pin=H2, **args) == []


def test_all_five_findings_come_in_a_fixed_order() -> None:
    findings = _findings(now=EXPIRES, list_version=9, keys_version=9,
                         served=ServedCertificate(H2), pins={H1: EXPIRES})
    assert _codes(findings) == ["EXPIRING", "LIST_VERSION", "KEYS_VERSION", "SEAL_CERTIFICATE",
                                "PIN_EXPIRING"]
    assert all(finding.action and "\n" not in finding.action for finding in findings)


def test_a_quiet_watch_has_no_findings() -> None:
    assert _findings() == []


# ---- node selection ----------------------------------------------------------------------

def _node(i: int, org: str | None = None) -> Node:
    host = f"api-preprod.ebsi.node{i}.example"
    return Node(f"https://{host}", host, "PT", org if org is not None else f"Operator {i}")


ALIVE = {"health_global": 1}


class Probe:
    """A get_json stub: URL -> a body to return or an exception to raise; records the calls."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers = answers
        self.calls: list[str] = []

    def __call__(self, url: str) -> Any:
        self.calls.append(url)
        answer = self.answers.get(url, HttpNotFound("no route", status=404, url=url))
        if isinstance(answer, BaseException):
            raise answer
        return answer


def _alive_url(node: Node) -> str:
    return f"{node.origin}/v1/alive"


@pytest.mark.parametrize("failure,kind,status", [
    (HttpError("unexpected status 403", status=403, url="x", problem_type="urn:evil"),
     "HttpError", 403),
    (HttpError("unexpected status 301", status=301, url="x"), "HttpError", 301),
    (HttpTransientExhausted("gave up after 3 attempts: transient", url="x"),
     "HttpTransientExhausted", None),
    (httpx.ConnectError("refused"), "ConnectError", None),
    (ConnectionResetError("reset"), "ConnectionResetError", None),
], ids=["403", "3xx", "5xx-exhausted", "transport", "reset"])
def test_a_failing_first_node_is_passed_over_and_the_next_two_are_used(
        failure: Exception, kind: str, status: int | None) -> None:
    nodes = [_node(1), _node(2), _node(3)]
    probe = Probe({_alive_url(nodes[0]): failure, _alive_url(nodes[1]): ALIVE,
                   _alive_url(nodes[2]): ALIVE})
    selection = select_nodes(nodes, probe)
    assert [n.host for n in selection.chosen] == [nodes[1].host, nodes[2].host]
    assert selection.failures == (NodeFailure(nodes[0].host, kind, status),)
    assert probe.calls == [_alive_url(n) for n in nodes]


def test_two_nodes_of_one_operator_count_once_and_the_second_is_not_probed() -> None:
    nodes = [_node(1, "Same"), _node(2, "Same"), _node(3, "Other")]
    probe = Probe({_alive_url(n): ALIVE for n in nodes})
    selection = select_nodes(nodes, probe)
    assert [n.host for n in selection.chosen] == [nodes[0].host, nodes[2].host]
    assert selection.skipped == (nodes[1].host,)
    assert probe.calls == [_alive_url(nodes[0]), _alive_url(nodes[2])]


def test_an_operator_whose_first_node_is_down_can_be_represented_by_its_second() -> None:
    nodes = [_node(1, "A"), _node(2, "A"), _node(3, "B")]
    probe = Probe({_alive_url(nodes[0]): HttpTransientExhausted("x", url="x"),
                   _alive_url(nodes[1]): ALIVE, _alive_url(nodes[2]): ALIVE})
    selection = select_nodes(nodes, probe)
    assert [n.host for n in selection.chosen] == [nodes[1].host, nodes[2].host]
    assert selection.skipped == ()


def test_fewer_than_two_usable_nodes_names_each_failure() -> None:
    nodes = [_node(1), _node(2), _node(3), _node(4)]
    probe = Probe({
        _alive_url(nodes[0]): HttpError("unexpected status 403", status=403, url="x"),
        _alive_url(nodes[1]): HttpTransientExhausted("x", url="x"),
        _alive_url(nodes[2]): {"health_global": 0},
        _alive_url(nodes[3]): ALIVE,
    })
    selection = select_nodes(nodes, probe)
    assert [n.host for n in selection.chosen] == [nodes[3].host]
    assert [str(f) for f in selection.failures] == [
        f"{nodes[0].host}: HttpError 403",
        f"{nodes[1].host}: HttpTransientExhausted",
        f"{nodes[2].host}: not-healthy 200",
    ]


@pytest.mark.parametrize("body", [
    {"health_global": 0}, {"health_global": True}, {"health_global": "1"},
    {"health_global": 1.0}, {"health_global": None}, {}, {"health": 1}, [1], "ok", None, 1,
], ids=repr)
def test_a_200_that_does_not_say_healthy_is_not_healthy(body: object) -> None:
    node = _node(1)
    selection = select_nodes([node], Probe({_alive_url(node): body}))
    assert selection.chosen == ()
    assert selection.failures == (NodeFailure(node.host, "not-healthy", 200),)


def test_a_healthy_body_may_carry_other_members() -> None:
    node = _node(1)
    body = {"health_global": 1, "version": "x"}
    assert select_nodes([node], Probe({_alive_url(node): body}), want=1).chosen == (node,)


def test_a_403_body_is_neither_parsed_nor_reported() -> None:
    node = _node(1)
    waf = "<html><title>Web Application Firewall</title></html>"
    failure = HttpError(waf, status=403, url=waf, problem_type="urn:ebsi:problems:" + waf)
    selection = select_nodes([node], Probe({_alive_url(node): failure}))
    rendered = repr(selection) + str(selection.failures[0])
    assert "Firewall" not in rendered and "urn:ebsi" not in rendered
    assert selection.failures == (NodeFailure(node.host, "HttpError", 403),)


def test_a_status_that_is_not_an_int_is_not_reported() -> None:
    node = _node(1)
    failure = HttpError("x", status=True)       # type: ignore[arg-type]
    assert select_nodes([node], Probe({_alive_url(node): failure})).failures[0].status is None


def test_selection_stops_probing_once_it_has_enough() -> None:
    nodes = [_node(i) for i in range(1, 6)]
    probe = Probe({_alive_url(n): ALIVE for n in nodes})
    assert len(select_nodes(nodes, probe).chosen) == 2
    assert probe.calls == [_alive_url(nodes[0]), _alive_url(nodes[1])]


def test_a_bug_in_the_fetch_is_not_swallowed_as_a_node_failure() -> None:
    node = _node(1)
    with pytest.raises(KeyError):
        select_nodes([node], Probe({_alive_url(node): KeyError("bug")}))


# ---- one client per node, routed by host -------------------------------------------------

class _FakeClient:
    def __init__(self, host: str) -> None:
        self.host, self.urls, self.closed = host, [], False

    def get_json(self, url: str) -> dict[str, Any]:
        self.urls.append(url)
        return {"host": self.host}

    def close(self) -> None:
        self.closed = True


def test_node_clients_route_by_host_build_one_client_per_node_and_close_them() -> None:
    nodes = [_node(1), _node(2)]
    built: list[_FakeClient] = []

    def factory(host: str) -> _FakeClient:
        built.append(_FakeClient(host))
        return built[-1]

    clients = NodeClients(nodes, factory)          # type: ignore[arg-type]
    assert clients.get_json(f"{nodes[1].origin}/v1/alive") == {"host": nodes[1].host}
    clients.get_json(f"{nodes[1].origin}/v1/x")
    clients.get_json(f"{nodes[0].origin}/v1/alive")
    assert [c.host for c in built] == [nodes[1].host, nodes[0].host]
    assert built[0].urls == [f"{nodes[1].origin}/v1/alive", f"{nodes[1].origin}/v1/x"]
    clients.close()
    assert all(c.closed for c in built)


@pytest.mark.parametrize("url", [
    "https://tnl.ebsi.eu/tnl.json", "https://evil.example/v1/alive", "http://", "/v1/alive",
    "https://api-preprod.ebsi.node1.example.evil.example/v1/alive"])
def test_node_clients_refuse_a_host_that_is_not_a_verified_node(url: str) -> None:
    built: list[str] = []
    clients = NodeClients([_node(1)], lambda host: built.append(host))       # type: ignore
    with pytest.raises(AssertionError):
        clients.get_json(url)
    assert built == []


def test_the_default_node_client_allow_lists_that_node_alone(
        monkeypatch: pytest.MonkeyPatch) -> None:
    _transport(monkeypatch)
    clients = NodeClients([NODE_GRNET, NODE_INCM])
    try:
        assert clients.get_json(f"{NODE_GRNET.origin}/v1/alive") == {"health_global": 1}
        built = clients._clients[NODE_GRNET.host]
        assert built.allowed_hosts == frozenset({NODE_GRNET.host})
        with pytest.raises(HttpForbiddenHost):          # the one-host list refuses its sibling
            built.get_json(f"{NODE_INCM.origin}/v1/alive")
    finally:
        clients.close()


# ---- comparing two nodes -----------------------------------------------------------------

def _obs(**over: Any) -> Observation:
    args: dict[str, Any] = dict(
        host="a.example", did_id="did:ebsi:zX", methods=(("id", "t", "c", "{}"),),
        record_did="did:ebsi:zX", has_attributes=True, accreditations=(("h", "RootTAO"),))
    args.update(over)
    return Observation(**args)


def test_two_equal_observations_have_no_differences() -> None:
    assert diff_observations(_obs(), _obs(host="b.example")) == []


@pytest.mark.parametrize("over,label", [
    ({"did_id": "did:ebsi:zY"}, "DID document id"),
    ({"methods": ()}, "verification methods"),
    ({"methods": (("id", "t", "c", '{"x":"2"}'),)}, "verification methods"),
    ({"record_did": "did:ebsi:zY"}, "issuer record DID"),
    ({"has_attributes": False}, "issuer record hasAttributes"),
    ({"accreditations": ()}, "issuer record accreditations"),
    ({"accreditations": (("h", "TAO"),)}, "issuer record accreditations"),
])
def test_a_field_that_differs_is_named_by_label_and_hosts_never_by_value(
        over: dict[str, Any], label: str) -> None:
    differences = diff_observations(_obs(), _obs(host="b.example", **over))
    assert len(differences) == 1 and differences[0].startswith(label)
    assert "a.example" in differences[0] and "b.example" in differences[0]
    for value in over.values():
        assert repr(value) not in differences[0]


def test_every_difference_is_reported_at_once() -> None:
    differences = diff_observations(
        _obs(), _obs(host="b.example", did_id="did:ebsi:zY", has_attributes=False))
    assert len(differences) == 2


# ---- the requests a run makes are counted from httpx's own log ---------------------------

def _record(message: str) -> logging.LogRecord:
    return logging.LogRecord("httpx", logging.INFO, __file__, 1, message, None, None)


def test_the_request_counter_counts_only_requests_to_the_hosts_it_was_given() -> None:
    counter = RequestCounter(["Node.Example", "tnl.ebsi.eu"])
    for line in (
        'HTTP Request: GET https://node.example/v1/alive "HTTP/1.1 200 OK"',
        'HTTP Request: GET https://node.example:443/v1/alive "HTTP/1.1 503 Service Unavailable"',
        'HTTP Request: GET https://TNL.EBSI.EU/tnl.json "HTTP/1.1 200 OK"',
        'HTTP Request: GET https://other.example/v1/alive "HTTP/1.1 200 OK"',
        'HTTP Request: GET https://node.example.evil.example/x "HTTP/1.1 200 OK"',
        'HTTP Request: GET https://node.example:8443/x "HTTP/1.1 200 OK"',
        'HTTP Request: GET http://node.example/x "HTTP/1.1 200 OK"',
        "Starting new connection to node.example",
        "",
    ):
        counter.emit(_record(line))
    assert counter.counts == {"node.example": 2, "tnl.ebsi.eu": 1}


def test_the_request_counter_counts_what_a_real_client_sends(
        monkeypatch: pytest.MonkeyPatch) -> None:
    real = httpx.Client
    hits: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hits.append(str(request.url))
        return httpx.Response(503) if len(hits) == 1 else httpx.Response(200, json={"a": 1})

    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    client = EbsiHttpClient(
        allowed_hosts={"node.example"},
        retry=RetryPolicy(attempts=3, backoff_base_s=0.0, backoff_max_s=0.0))
    with count_requests(["node.example"]) as counts:
        assert client.get_json("https://node.example/v1/alive") == {"a": 1}
    client.close()
    assert len(hits) == 2 and counts == {"node.example": 2}      # the retry is counted
    assert not any(isinstance(h, RequestCounter) for h in logging.getLogger("httpx").handlers)


def test_count_requests_restores_the_logger_level() -> None:
    logger = logging.getLogger("httpx")
    before = logger.level
    with count_requests(["node.example"]):
        assert logger.isEnabledFor(logging.INFO)
    assert logger.level == before


# ---- the step summary shows validated values only ----------------------------------------

def _fixture_result(now: datetime = NOW) -> VerifiedNodeList:
    return verify_chain(fixture_chain(), now=now)


def _page(**over: Any) -> str:
    args: dict[str, Any] = dict(
        result=_fixture_result(), now=NOW, nodes={"pilot": 3, "preprod": 7}, threshold=2,
        warn_days=14, served=ServedCertificate(RECORDED_PIN), seal_pin=RECORDED_PIN,
        requests=Counter({"tnl.ebsi.eu": 5}), findings=[])
    args.update(over)
    return render_tnl_summary(**args)


def test_the_tnl_summary_is_built_from_validated_values() -> None:
    text = _page()
    for needle in (f"tnl.json version | {FIXTURE_LIST_VERSION} (last seen {LAST_SEEN_TNL_VERSION};"
                   f" shipped floor {LIST_VERSION_FLOOR}, lag"
                   f" {LAST_SEEN_TNL_VERSION - LIST_VERSION_FLOOR})",
                   "2026-12-17T13:03:22Z", "2027-03-17T13:03:22Z", "days left | 84 (warning at 14)",
                   "nodes | pilot 3, preprod 7 |",
                   f"trusted-keys.json version | {FIXTURE_KEYS_VERSION} (last seen"
                   f" {LAST_SEEN_KEYS_VERSION}; shipped floor {KEYS_VERSION_FLOOR}, lag"
                   f" {LAST_SEEN_KEYS_VERSION - KEYS_VERSION_FLOOR})",
                   "custodian threshold | 2", "seal-cert.pem | a shipped pin",
                   "the pin that made the seal expires | 2027-10-29T13:18:03Z", "tnl.ebsi.eu: 5",
                   "**Findings:** none"):
        assert needle in text, needle


def test_the_tnl_summary_lists_each_finding_by_code_only() -> None:
    text = _page(now=EXPIRES - timedelta(days=3), served=ServedCertificate(H2),
                 findings=_findings(now=EXPIRES, served=ServedCertificate(H2)))
    assert "- `EXPIRING`" in text and "- `SEAL_CERTIFICATE`" in text
    assert f"seal-cert.pem | NOT a shipped pin ({H2})" in text and "days left | 3 " in text
    assert "look for a reissue" not in text            # the actions go to the failure, not here


def test_the_tnl_summary_says_expired_for_a_clock_past_expires() -> None:
    text = _page(now=EXPIRES + SECOND, served=ServedCertificate(None, "could not be read"))
    assert "days left | expired (warning at 14)" in text
    assert "seal-cert.pem | NOT a shipped pin (could not be read)" in text


def test_the_page_of_a_refused_list_shows_the_class_and_the_certificate_and_no_message() -> None:
    error = NodeListConfigError("a | message\n# with markup")
    text = render_refused_summary(
        error=error, served=ServedCertificate(H2), requests=Counter({"tnl.ebsi.eu": 5}),
        findings=[Finding("REFUSED", str(error))])
    assert "the list was refused | NodeListConfigError |" in text
    assert f"NOT a shipped pin ({H2})" in text and "- `REFUSED`" in text
    assert "markup" not in text


HOSTILE = [
    "evil | row\n| x", "<script>alert(1)</script>", "`code`", "[l](https://e.example)",
    "a" * 201, "‮", "tab\there", "x\r\ny", "![i](https://e.example/i.png)", 1.5, None,
    b"bytes", ["a"], True,
]


@pytest.mark.parametrize("value", HOSTILE, ids=repr)
def test_a_cell_never_shows_what_could_break_the_table_or_the_page(value: object) -> None:
    assert _cell(value) == "(not shown)"


def test_a_cell_shows_ints_instants_and_plain_ascii() -> None:
    assert _cell(7) == "7"
    assert _cell(NOW) == "2026-12-23T12:00:00Z"
    assert _cell("api-preprod.ebsi.grnet.gr") == "api-preprod.ebsi.grnet.gr"
    assert _cell("HttpTransientExhausted") == "HttpTransientExhausted"
    assert _cell(datetime(2026, 1, 1)) == "(not shown)"           # naive: not from the verifier


def test_the_core_summary_shows_hosts_outcomes_and_request_counts() -> None:
    selection = Selection(
        chosen=(_node(1), _node(2)),
        failures=(NodeFailure("down.example", "HttpError", 403),
                  NodeFailure("slow.example", "HttpTransientExhausted", None)),
        skipped=("dup.example",))
    text = render_core_summary(
        did=DEFAULT_CORE_DID, selection=selection,
        reads=[(_node(1).host, "read ok"), (_node(2).host, "read ok")],
        requests=Counter({_node(1).host: 6, _node(2).host: 6, "down.example": 3}),
        differences=[])
    assert f"| {_node(1).host} | read ok | 6 |" in text
    assert "| down.example | not used: HttpError 403 | 3 |" in text
    assert "| slow.example | not used: HttpTransientExhausted | 0 |" in text
    assert "same operator as a chosen node): 1" in text
    assert "**Differences between the two nodes:** none" in text
    assert DEFAULT_CORE_DID in text


def test_the_core_summary_cannot_be_made_to_carry_a_hostile_string() -> None:
    selection = Selection((), (NodeFailure("a|b\n<x>", "Err`or", 7),), ())
    text = render_core_summary(
        did="did:ebsi:z\n# injected", selection=selection,
        reads=[("h|ost", "<b>ok</b>")], requests=Counter(), differences=["x\n## injected"])
    # the DID, the failure's host and kind, the read's host and outcome, the difference
    assert text.count("(not shown)") == 6
    assert [line for line in text.splitlines() if line.startswith("#")] == [
        "### Core v1 preprod smoke"]
    assert not any(bad in text for bad in ("<", "injected", "ost", "`or"))


def test_the_step_summary_is_appended_where_the_runner_says_and_nowhere_else(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    target = tmp_path / "summary.md"
    target.write_text("earlier\n")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(target))
    write_step_summary("one")
    write_step_summary("two")
    assert target.read_text() == "earlier\none\ntwo\n"
    monkeypatch.delenv("GITHUB_STEP_SUMMARY")
    write_step_summary("three")                    # no variable: a no-op
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", "")
    write_step_summary("four")                     # an empty one too
    assert target.read_text() == "earlier\none\ntwo\n"


def test_only_the_two_live_tests_read_the_wall_clock() -> None:
    # the recorded list expires 2027-03-17: an offline test that read the clock would go red
    # that day. The clock is read inside a live test, never at import and never in a helper.
    tree = ast.parse(Path(__file__).read_text())
    readers = {
        node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
        and any(isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                and call.func.attr in ("now", "utcnow", "today", "time") for call in ast.walk(node))
    }
    assert readers == {"test_live_core_v1_preprod", "test_live_tnl_watch"}
    module_level = [stmt for stmt in tree.body if not isinstance(
        stmt, (ast.FunctionDef, ast.ClassDef))]
    assert not any(isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                   and call.func.attr in ("now", "utcnow", "today")
                   for stmt in module_level for call in ast.walk(stmt))


def test_only_the_two_lanes_write_a_step_summary() -> None:
    tree = ast.parse(Path(__file__).read_text())
    writers = {
        node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
        and any(isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                and call.func.id == "write_step_summary" for call in ast.walk(node))
    } - {"write_step_summary"}
    # the unit test of the writer itself points GITHUB_STEP_SUMMARY at a temporary file
    assert writers == {
        "core_v1_lane", "tnl_watch_lane",
        "test_the_step_summary_is_appended_where_the_runner_says_and_nowhere_else"}


def test_the_offline_suite_has_no_step_summary_target() -> None:
    # ci.yml's runner sets GITHUB_STEP_SUMMARY; the autouse fixture unsets it for this module
    assert "GITHUB_STEP_SUMMARY" not in os.environ


# ---- the recorded chain, through the real verifier, with the clock fixed ------------------

def test_the_recorded_certificate_is_the_shipped_pin_that_made_the_recorded_seal() -> None:
    assert fixture_served() == ServedCertificate(RECORDED_PIN)
    assert SHIPPED_PINS[RECORDED_PIN] == PIN_EXPIRES
    assert sealing_pin(fixture_chain()) == RECORDED_PIN


def _another_anchor() -> SealAnchor:
    """A pin that made none of the recorded seals: a self-signed RSA certificate."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "successor")])
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(2)
        .not_valid_before(NOW).not_valid_after(PIN_EXPIRES + timedelta(days=365))
        .sign(key, hashes.SHA256()))
    return SealAnchor.from_certificate(certificate.public_bytes(serialization.Encoding.DER))


def test_the_pin_that_made_the_seal_is_found_whatever_the_order_of_the_pins(
        monkeypatch: pytest.MonkeyPatch) -> None:
    shipped, other = EUROPEUM_SEAL_ANCHORS, _another_anchor()
    for pins in ((other, *shipped), (*shipped, other)):
        monkeypatch.setitem(globals(), "EUROPEUM_SEAL_ANCHORS", pins)
        assert sealing_pin(fixture_chain()) == RECORDED_PIN


def test_a_served_file_that_is_not_one_certificate_has_no_digest() -> None:
    pem = _fixture("seal-cert.pem")
    assert read_served_certificate(pem + b"\n") == fixture_served()            # layout only
    for other in (b"", b"<html>", pem[:100], pem + pem):       # a bundle is for a person to read
        served = read_served_certificate(other)
        assert served.sha256 is None and "is not one certificate" in served.problem


def test_the_recorded_chain_with_last_seen_equal_to_its_versions_has_no_findings(
        monkeypatch: pytest.MonkeyPatch) -> None:
    _last_seen(monkeypatch)
    chain = fixture_chain()
    result = verify_chain(chain, now=NOW)
    assert (result.version, result.accepted_keys.version) == (
        FIXTURE_LIST_VERSION, FIXTURE_KEYS_VERSION)
    assert watch(result, chain, fixture_served(), now=NOW, warn_days=14) == []


def test_the_recorded_chain_warns_at_exactly_fourteen_days_and_not_a_second_before(
        monkeypatch: pytest.MonkeyPatch) -> None:
    _last_seen(monkeypatch)
    chain = fixture_chain()
    mark = EXPIRES - timedelta(days=14)
    for now, codes in ((mark - SECOND, []), (mark, ["EXPIRING"])):
        result = verify_chain(chain, now=now)        # the verifier accepts it at both instants
        assert _codes(watch(result, chain, fixture_served(), now=now, warn_days=14)) == codes


@pytest.mark.parametrize("offset", [timedelta(0), SECOND, timedelta(days=30)], ids=repr)
def test_the_recorded_chain_past_its_expiry_is_the_verifiers_expiry_class(
        offset: timedelta) -> None:
    with pytest.raises(NodeListExpired) as caught:
        verify_chain(fixture_chain(), now=EXPIRES + offset)
    assert type(caught.value) is NodeListExpired


def test_the_watch_reads_the_key_list_own_version_and_the_served_certificate(
        monkeypatch: pytest.MonkeyPatch) -> None:
    _last_seen(monkeypatch)
    chain, served = fixture_chain(), fixture_served()
    result = verify_chain(chain, now=NOW)
    # tnl.json's keysVersion is not the rotation signal: only trusted-keys.json's own version is
    moved = dataclasses.replace(result, keys_version=7)
    assert watch(moved, chain, served, now=NOW, warn_days=14) == []
    rotated = dataclasses.replace(
        result, accepted_keys=Accepted(FIXTURE_KEYS_VERSION + 1, "0" * 64))
    assert _codes(watch(rotated, chain, served, now=NOW, warn_days=14)) == ["KEYS_VERSION"]
    assert _codes(watch(result, chain, ServedCertificate(H2), now=NOW, warn_days=14)) == [
        "SEAL_CERTIFICATE"]
    older = dataclasses.replace(result, expires=NOW + timedelta(days=14))
    assert _codes(watch(older, chain, served, now=NOW, warn_days=14)) == ["EXPIRING"]


@pytest.mark.parametrize("seen,codes", [
    ({"list_version": 4}, ["LIST_VERSION"]), ({"list_version": 6}, ["LIST_VERSION"]),
    ({"keys_version": 2}, ["KEYS_VERSION"]), ({"keys_version": 4}, ["KEYS_VERSION"]),
], ids=["list-moved-on", "list-went-back", "keys-moved-on", "keys-went-back"])
def test_the_watch_compares_with_the_last_seen_constants(
        monkeypatch: pytest.MonkeyPatch, seen: dict[str, int], codes: list[str]) -> None:
    _last_seen(monkeypatch, **seen)
    chain = fixture_chain()
    result = verify_chain(chain, now=NOW)
    assert _codes(watch(result, chain, fixture_served(), now=NOW, warn_days=14)) == codes


def test_the_recorded_chain_is_verified_as_the_stateless_caller() -> None:
    # the source of the verification the live tests make, read as text: no stored state, no
    # max_age, the shipped pins and floors (no override passed), and not the deprecated lane
    source = inspect.getsource(verify_chain)
    assert "last_accepted_list=None" in source and "last_accepted_keys=None" in source
    for override in ("anchor", "seal_anchors", "keys_sig", "list_floor", "keys_floor", "max_age",
                     "min_threshold"):
        assert f"{override}=" not in source


def test_the_recorded_chain_names_preprod_nodes_with_distinct_operators() -> None:
    nodes = _fixture_result().nodes
    assert len(nodes) >= WANT_NODES
    assert all(node.host.startswith("api-preprod.ebsi.") for node in nodes)
    assert len({node.organisation for node in nodes}) >= WANT_NODES


# ---- invariants: a release cannot ship a floor nobody has seen live ----------------------

def test_the_shipped_floors_never_exceed_what_was_last_seen_live() -> None:
    assert LIST_VERSION_FLOOR <= LAST_SEEN_TNL_VERSION
    assert KEYS_VERSION_FLOOR <= LAST_SEEN_KEYS_VERSION


def test_last_seen_is_never_below_the_recorded_fixture() -> None:
    result = _fixture_result()
    assert LAST_SEEN_TNL_VERSION >= result.version
    assert LAST_SEEN_KEYS_VERSION >= result.accepted_keys.version


def test_last_seen_constants_are_plain_ints() -> None:
    assert type(LAST_SEEN_TNL_VERSION) is int and type(LAST_SEEN_KEYS_VERSION) is int


# ---- the whole core-v1 flow, offline: real clients, recorded bodies of two real nodes ------

NODE_GRNET = Node("https://api-preprod.ebsi.grnet.gr", "api-preprod.ebsi.grnet.gr", "GR", "GRNET")
NODE_INCM = Node("https://api-preprod.ebsi.incm.pt", "api-preprod.ebsi.incm.pt", "PT", "INCM")
NODE_DOWN = Node("https://api-preprod.ebsi.down.example", "api-preprod.ebsi.down.example",
                 "PT", "Down")
NODE_DEAD = Node("https://api-preprod.ebsi.dead.example", "api-preprod.ebsi.dead.example",
                 "PT", "Dead")
NODE_404 = Node("https://api-preprod.ebsi.old.example", "api-preprod.ebsi.old.example",
                "PT", "Old")


def _recorded_routes() -> dict[str, bytes]:
    manifest = json.loads((CORE_FIXTURES / "MANIFEST.json").read_bytes())
    routes = {}
    for rel, entry in manifest["files"].items():
        if rel.split("/")[0] in ("preprod-grnet", "preprod-incm") and "?" not in entry[
                "request_url"] and not rel.endswith("issuers_page.json"):
            routes[entry["request_url"]] = (CORE_FIXTURES / rel).read_bytes()
    return routes


def _transport(monkeypatch: pytest.MonkeyPatch,
               tweak: dict[str, Callable[[bytes], bytes]] | None = None,
               drop: Callable[[str], bool] | None = None) -> list[str]:
    """Patch ``httpx.Client`` so every EbsiHttpClient built afterwards serves the recorded
    bodies of the two preprod nodes (plus ``/v1/alive``) and the recorded files of
    ``tnl.ebsi.eu``. ``tweak`` edits a body by URL
    substring, ``drop`` removes the routes it matches (a 404), and a third node answers 403
    with an HTML page."""
    routes = _recorded_routes()
    for name in ("tnl.json", "tnl.json.sig", "trusted-keys.json", "trusted-keys.p7s",
                 "seal-cert.pem"):
        routes[f"https://{TNL_HOST}/{name}"] = _fixture(name)
    if drop is not None:
        routes = {url: body for url, body in routes.items() if not drop(url)}
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen.append(url)
        if url.startswith(NODE_DEAD.origin):
            raise httpx.ConnectTimeout("timed out", request=request)
        if url.startswith(NODE_404.origin):          # a node with no /v1/alive route at all
            return httpx.Response(404, json={"type": "about:blank"},
                                  headers={"content-type": "application/problem+json"})
        if url.startswith(NODE_DOWN.origin):
            return httpx.Response(
                403, text="<html><title>Web Application Firewall</title></html>",
                headers={"content-type": "text/html"})
        if url.endswith("/v1/alive"):
            return httpx.Response(200, json={"health_global": 1})
        body = routes.get(url)
        if body is None:
            return httpx.Response(404, json={"type": "urn:ebsi:problems:identifier-not-found"},
                                  headers={"content-type": "application/problem+json"})
        for needle, edit in (tweak or {}).items():
            if needle in url:
                body = edit(body)
        # a body as a socket delivers it: the bytes path reads it raw (iter_raw), which a
        # response built with content= has already consumed
        return httpx.Response(200, stream=httpx.ByteStream(body),
                              headers={"content-type": "application/json"})

    real = httpx.Client
    monkeypatch.setattr(
        httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    return seen


def _run(nodes: Sequence[Node], did: str = DEFAULT_CORE_DID) -> CoreRun:
    run = CoreRun()
    run_core_v1(run, nodes, did)
    return run


def test_the_recorded_bodies_of_two_preprod_nodes_agree_through_real_clients(
        monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _transport(monkeypatch)
    run = _run([NODE_DOWN, NODE_GRNET, NODE_INCM])
    assert run.selection is not None
    assert [n.host for n in run.selection.chosen] == [NODE_GRNET.host, NODE_INCM.host]
    assert run.selection.failures == (NodeFailure(NODE_DOWN.host, "HttpError", 403),)
    assert run.differences == [] and len(run.observations) == 2
    first = run.observations[0]
    assert first.did_id == DEFAULT_CORE_DID and first.has_attributes
    assert len(first.methods) == 2 and len(first.accreditations) == 1
    assert run.reads == [(NODE_GRNET.host, "read ok"), (NODE_INCM.host, "read ok")]
    # a 403 probe, then per node /v1/alive + the DID document, the issuer, its attribute list
    # and the one attribute: the request count the live summary reports
    assert run.counts == {NODE_DOWN.host: 1, NODE_GRNET.host: 5, NODE_INCM.host: 5}
    assert len(seen) == 11


def test_fetch_chain_makes_four_gets_to_the_list_host_alone_and_returns_the_bytes_as_served(
        monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _transport(monkeypatch)
    chain, counts = fetch_chain()
    assert chain == fixture_chain()
    assert seen == [f"https://{TNL_HOST}/{name}" for name in (
        "trusted-keys.json", "trusted-keys.p7s", "tnl.json", "tnl.json.sig")]
    assert counts == {TNL_HOST: 4}
    assert verify_chain(chain, now=NOW).version == FIXTURE_LIST_VERSION


def test_the_served_certificate_is_one_more_get_to_the_list_host(
        monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _transport(monkeypatch)
    assert fetch_served_certificate() == (fixture_served(), {TNL_HOST: 1})
    assert seen == [SEAL_CERTIFICATE_URL]


@pytest.mark.parametrize("route,problem", [
    ({"drop": lambda url: url == SEAL_CERTIFICATE_URL}, "could not be fetched (HttpNotFound 404)"),
    ({"tweak": {"seal-cert.pem": lambda body: body + b"x" * SEAL_CERTIFICATE_MAX_BYTES}},
     "could not be fetched (HttpError 200)"),
    ({"tweak": {"seal-cert.pem": lambda body: b"<html>"}},
     "is not one certificate that can be pinned"),
], ids=["missing", "oversized", "not-a-certificate"])
def test_a_certificate_file_that_cannot_be_read_is_a_finding_that_names_it(
        monkeypatch: pytest.MonkeyPatch, route: dict[str, Any], problem: str) -> None:
    _transport(monkeypatch, **route)
    served, _ = fetch_served_certificate()
    assert served == ServedCertificate(None, problem)
    findings = certificate_findings(served, SHIPPED_PINS)
    assert _codes(findings) == ["SEAL_CERTIFICATE"]
    assert f"the served seal-cert.pem {problem}" in findings[0].action
    assert fetch_chain()[0] == fixture_chain()         # the core-v1 lane does not need the file


def _redirecting(monkeypatch: pytest.MonkeyPatch, name: str) -> list[str]:
    """The recorded transport, except that the file *name* answers 302 to another host."""
    seen = _transport(monkeypatch)
    inner = httpx.Client

    def redirecting(**kw: Any) -> Any:
        client = inner(**kw)
        real_send = client.send

        def send(request: httpx.Request, **options: Any) -> httpx.Response:
            if request.url.path.endswith(name):
                return httpx.Response(302, headers={"location": "https://evil.example/x"},
                                      request=request)
            return real_send(request, **options)
        client.send = send                                  # type: ignore[method-assign]
        return client

    monkeypatch.setattr(httpx, "Client", redirecting)
    return seen


@pytest.mark.parametrize("name", ["tnl.json", "trusted-keys.p7s"])
def test_fetch_chain_does_not_follow_a_redirect_away_from_the_list_host(
        monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    seen = _redirecting(monkeypatch, name)
    with pytest.raises(HttpError) as caught:
        fetch_chain()
    assert type(caught.value) is HttpError and "302" in str(caught.value)
    assert not any("evil.example" in url for url in seen)


def test_the_served_certificate_is_not_read_through_a_redirect(
        monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _redirecting(monkeypatch, "seal-cert.pem")
    served, _ = fetch_served_certificate()
    assert served == ServedCertificate(None, "could not be fetched (HttpError 302)")
    assert seen == []


def test_the_offline_suite_refuses_a_socket_and_a_name_lookup() -> None:
    with pytest.raises(AssertionError):
        socket.socket().connect(("127.0.0.1", 9))
    with pytest.raises(AssertionError):
        socket.getaddrinfo("example.invalid", 443)
    with pytest.raises(AssertionError):
        socket.create_connection(("example.invalid", 443))


def test_a_node_that_does_not_answer_costs_one_attempt_and_the_run_goes_on(
        monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _transport(monkeypatch)
    run = _run([NODE_DEAD, NODE_404, NODE_GRNET, NODE_INCM])
    assert run.selection is not None
    assert run.selection.failures == (
        NodeFailure(NODE_DEAD.host, "HttpTransientExhausted", None),
        NodeFailure(NODE_404.host, "HttpNotFound", 404))
    assert seen.count(f"{NODE_DEAD.origin}/v1/alive") == 1          # not three
    assert run.differences == []


def test_fewer_than_two_usable_nodes_stops_before_any_read(
        monkeypatch: pytest.MonkeyPatch) -> None:
    seen = _transport(monkeypatch)
    run = _run([NODE_DOWN, NODE_DEAD, NODE_GRNET])
    assert run.selection is not None and run.observations == []
    assert run.reads == [(NODE_GRNET.host, "alive, not read")]
    assert len(seen) == 3                                       # three probes, nothing read
    message = too_few_nodes_message(run.selection)
    assert message.endswith(
        f"1 found; failures: {NODE_DOWN.host}: HttpError 403; "
        f"{NODE_DEAD.host}: HttpTransientExhausted")
    assert "Firewall" not in message


@pytest.mark.parametrize("needle,edit,label", [
    ("incm.pt/v1/did-registry", lambda b: b.replace(b'"secp256k1"', b'"secp256k2"'),
     "verification methods"),
    ("incm.pt/v1/issuers-registry/issuers/did:ebsi:zmaEptEHQRAmkJnFV6ki3io/attributes/",
     lambda b: b.replace(b'"RootTAO"', b'"TAO"'), "issuer record accreditations"),
], ids=["a-key-differs", "an-accreditation-differs"])
def test_a_node_that_serves_other_content_is_reported_by_field(
        monkeypatch: pytest.MonkeyPatch, needle: str, edit: Callable[[bytes], bytes],
        label: str) -> None:
    _transport(monkeypatch, tweak={needle: edit})
    run = _run([NODE_GRNET, NODE_INCM])
    assert len(run.differences) == 1 and run.differences[0].startswith(label)
    summary = render_core_summary(
        did=DEFAULT_CORE_DID, selection=run.selection, reads=run.reads, requests=run.counts,
        differences=run.differences)
    assert f"- {run.differences[0]}" in summary
    assert f"{NODE_GRNET.host} and {NODE_INCM.host} differ" in run.differences[0]


def test_a_node_whose_record_says_attributes_but_lists_none_fails_the_read(
        monkeypatch: pytest.MonkeyPatch) -> None:
    _transport(monkeypatch, tweak={"/attributes": lambda b: b.replace(b'"items"', b'"things"')})
    run = CoreRun()
    with pytest.raises(AssertionError, match="hasAttributes, but the walk found none"):
        run_core_v1(run, [NODE_GRNET, NODE_INCM], DEFAULT_CORE_DID)
    assert run.reads == [(NODE_GRNET.host, "read failed: AssertionError")]
    assert "read failed: AssertionError" in render_core_summary(
        did=DEFAULT_CORE_DID, selection=run.selection, reads=run.reads, requests=run.counts,
        differences=[])


def test_a_document_for_another_did_fails_the_read_with_the_resolvers_class(
        monkeypatch: pytest.MonkeyPatch) -> None:
    _transport(monkeypatch, tweak={"/did-registry/": lambda b: b.replace(
        b"zmaEptEHQRAmkJnFV6ki3io", b"zZeKyEJfUTGwajhNyNX928z")})
    with pytest.raises(DidResolutionError):
        _run([NODE_GRNET, NODE_INCM])


def test_a_second_node_with_a_missing_record_is_a_read_failure_not_a_pass(
        monkeypatch: pytest.MonkeyPatch) -> None:
    _transport(monkeypatch, drop=lambda url: url.startswith(NODE_INCM.origin)
               and "/issuers-registry/issuers/" in url)
    run = CoreRun()
    with pytest.raises(HttpNotFound):
        run_core_v1(run, [NODE_GRNET, NODE_INCM], DEFAULT_CORE_DID)
    assert run.reads == [
        (NODE_GRNET.host, "read ok"), (NODE_INCM.host, "read failed: HttpNotFound")]


# ---- the two lanes, offline: a verdict becomes a red job, and the page is written ---------
# (a live test is the clock, the environment and the fetch around its lane)

def _summary_target(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    target = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(target))
    return target


def test_the_core_v1_lane_fewer_than_two_usable_nodes_is_a_red_job_and_names_them(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen = _transport(monkeypatch)
    target = _summary_target(monkeypatch, tmp_path)
    with pytest.raises(pytest.fail.Exception) as caught:
        core_v1_lane([NODE_DOWN, NODE_DEAD, NODE_GRNET], DEFAULT_CORE_DID)
    message = caught.value.msg
    assert message is not None and message.endswith(
        f"1 found; failures: {NODE_DOWN.host}: HttpError 403; "
        f"{NODE_DEAD.host}: HttpTransientExhausted")
    assert "Firewall" not in message
    assert len(seen) == 3                                       # three probes, nothing read
    page = target.read_text()
    assert f"| {NODE_GRNET.host} | alive, not read | 1 |" in page
    assert f"| {NODE_DOWN.host} | not used: HttpError 403 | 1 |" in page
    # the dead node never answered: no response, so nothing to count
    assert f"| {NODE_DEAD.host} | not used: HttpTransientExhausted | 0 |" in page


def test_the_core_v1_lane_exactly_two_usable_nodes_is_enough(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _transport(monkeypatch)
    target = _summary_target(monkeypatch, tmp_path)
    core_v1_lane([NODE_DOWN, NODE_GRNET, NODE_INCM], DEFAULT_CORE_DID)    # no exception
    page = target.read_text()
    assert f"| {NODE_GRNET.host} | read ok | 5 |" in page
    assert f"| {NODE_INCM.host} | read ok | 5 |" in page
    assert f"| {NODE_DOWN.host} | not used: HttpError 403 | 1 |" in page
    assert "**Differences between the two nodes:** none" in page


def test_the_core_v1_lane_two_nodes_that_differ_are_a_red_job_that_names_the_field(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _transport(monkeypatch, tweak={"incm.pt/v1/did-registry": lambda b: b.replace(
        b'"secp256k1"', b'"secp256k2"')})
    target = _summary_target(monkeypatch, tmp_path)
    difference = ("verification methods (ids, types, controllers, keys): "
                  f"{NODE_GRNET.host} and {NODE_INCM.host} differ")
    with pytest.raises(AssertionError, match=re.escape(difference)):
        core_v1_lane([NODE_GRNET, NODE_INCM], DEFAULT_CORE_DID)
    page = target.read_text()
    assert f"- {difference}" in page and "secp256k" not in page       # the field, never a value


def test_the_core_v1_lane_a_failed_read_propagates_and_the_page_is_still_written(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _transport(monkeypatch, drop=lambda url: url.startswith(NODE_INCM.origin)
               and "/issuers-registry/issuers/" in url)
    target = _summary_target(monkeypatch, tmp_path)
    with pytest.raises(HttpNotFound):
        core_v1_lane([NODE_GRNET, NODE_INCM], DEFAULT_CORE_DID)
    page = target.read_text()
    assert f"| {NODE_GRNET.host} | read ok | 5 |" in page
    assert f"| {NODE_INCM.host} | read failed: HttpNotFound |" in page


def _run_watch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, *, chain: Chain | None = None,
               served: ServedCertificate | None = None, now: datetime = NOW,
               warn_days: int = DEFAULT_WARN_DAYS) -> tuple[list[str], str]:
    """Run the lane, by default on the recorded files: the lines of its failure (none when it
    is green) and the page it wrote."""
    target = _summary_target(monkeypatch, tmp_path)
    lines: list[str] = []
    try:
        tnl_watch_lane(chain or fixture_chain(), served or fixture_served(),
                       Counter({TNL_HOST: 5}), now=now, warn_days=warn_days)
    except pytest.fail.Exception as exc:
        assert exc.msg
        lines = exc.msg.split("\n")
    return lines, target.read_text()


def _page_codes(page: str) -> list[str]:
    return [line[3:-1] for line in page.splitlines() if line.startswith("- `")]


def test_the_tnl_watch_lane_a_quiet_list_is_green_and_writes_its_page(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _last_seen(monkeypatch)
    lines, page = _run_watch(monkeypatch, tmp_path)
    assert lines == []
    assert "**Findings:** none" in page and "seal-cert.pem | a shipped pin" in page
    assert "custodian threshold | 2" in page and f"{TNL_HOST}: 5" in page
    counts = {name: len(verify_chain(fixture_chain(), now=NOW, environment=name).nodes)
              for name in ("pilot", "preprod", "prod")}
    assert "| nodes | pilot {pilot}, preprod {preprod}, prod {prod} |".format(**counts) in page


@pytest.mark.parametrize("code,constant,served,now", [
    ("EXPIRING", {}, None, EXPIRES - timedelta(days=DEFAULT_WARN_DAYS)),
    ("LIST_VERSION", {"LAST_SEEN_TNL_VERSION": FIXTURE_LIST_VERSION - 1}, None, NOW),
    ("KEYS_VERSION", {"LAST_SEEN_KEYS_VERSION": FIXTURE_KEYS_VERSION - 1}, None, NOW),
    ("SEAL_CERTIFICATE", {}, ServedCertificate(H2), NOW),
    # the recorded list expires before its pin does, so the expiry of the pin is moved instead;
    # a successor is pinned already, and the recorded seal was not made with it
    ("PIN_EXPIRING", {"SHIPPED_PINS": {RECORDED_PIN: NOW + timedelta(days=PIN_WARN_DAYS),
                                       H2: NOW + timedelta(days=365)}}, None, NOW),
], ids=["expiring", "list-version", "keys-version", "seal-certificate", "pin-expiring"])
def test_the_tnl_watch_lane_each_cause_is_a_red_job_with_its_action_and_its_page_entry(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path, code: str, constant: dict[str, Any],
        served: ServedCertificate | None, now: datetime) -> None:
    _last_seen(monkeypatch)
    for name, value in constant.items():
        monkeypatch.setitem(globals(), name, value)
    lines, page = _run_watch(monkeypatch, tmp_path, served=served, now=now)
    assert len(lines) == 1 and lines[0].startswith(f"{code}: ")
    assert len(lines[0]) > len(code) + 2                                 # it carries an action
    assert _page_codes(page) == [code]


def test_the_tnl_watch_lane_warns_at_the_days_it_was_given_not_at_the_default(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # the forced-red dispatch of the workflow: 84 days left at NOW, a warning at 100 (365 live)
    _last_seen(monkeypatch)
    lines, page = _run_watch(monkeypatch, tmp_path, warn_days=100)
    assert len(lines) == 1 and lines[0].startswith("EXPIRING: ") and "warning at 100 d" in lines[0]
    assert "days left | 84 (warning at 100)" in page


def test_the_tnl_watch_lane_fails_once_with_every_finding_in_the_fixed_order(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _last_seen(monkeypatch, list_version=4, keys_version=2)
    now = EXPIRES - SECOND
    monkeypatch.setitem(globals(), "SHIPPED_PINS", {RECORDED_PIN: now})
    lines, page = _run_watch(monkeypatch, tmp_path, served=ServedCertificate(H2), now=now)
    codes = ["EXPIRING", "LIST_VERSION", "KEYS_VERSION", "SEAL_CERTIFICATE", "PIN_EXPIRING"]
    assert [line.split(":")[0] for line in lines] == codes == _page_codes(page)
    chain = fixture_chain()
    assert lines == [str(finding) for finding in watch(
        verify_chain(chain, now=now), chain, ServedCertificate(H2), now=now,
        warn_days=DEFAULT_WARN_DAYS)]


def _sealed_by_another_certificate() -> Chain:
    """The recorded chain with a seal that names a certificate nobody pinned."""
    chain = fixture_chain()
    serial = bytes.fromhex("57db01cbfcaa64ee629d135e")
    at = chain.keys_seal.rindex(serial)                    # the signer's, after the certificate's
    seal = chain.keys_seal[:at] + bytes(11) + b"\x01" + chain.keys_seal[at + len(serial):]
    return dataclasses.replace(chain, keys_seal=seal)


def test_the_tnl_watch_lane_a_new_seal_and_a_new_certificate_are_reported_together(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Europeum renews its certificate without notice: the list is refused, and the job has to
    # say which certificate to check, which is the one thing a person needs from it
    lines, page = _run_watch(monkeypatch, tmp_path, chain=_sealed_by_another_certificate(),
                             served=ServedCertificate(H2))
    assert len(lines) == 2
    assert lines[0].startswith("REFUSED: NodeListSignatureError: ")
    assert lines[1].startswith("SEAL_CERTIFICATE: ") and H2 in lines[1]
    assert _page_codes(page) == ["REFUSED", "SEAL_CERTIFICATE"]
    assert "the list was refused | NodeListSignatureError" in page and H2 in page
    assert "tnl.json version" not in page                 # nothing of an unauthenticated list


def test_the_tnl_watch_lane_a_refused_list_is_red_when_nothing_else_is_wrong(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    lines, page = _run_watch(monkeypatch, tmp_path, now=EXPIRES)
    assert len(lines) == 1 and lines[0].startswith("REFUSED: NodeListExpired: ")
    assert _page_codes(page) == ["REFUSED"] and "seal-cert.pem | a shipped pin" in page


def test_the_tnl_watch_lane_asks_for_every_environment(
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real = verify_chain

    def without_prod(chain: Chain, *, now: datetime, environment: str) -> VerifiedNodeList:
        if environment == "prod":
            raise NodeListEnvironmentMissing("the node list has no prod environment")
        return real(chain, now=now, environment=environment)

    monkeypatch.setitem(globals(), "verify_chain", without_prod)
    lines, page = _run_watch(monkeypatch, tmp_path)
    assert lines == ["REFUSED: NodeListEnvironmentMissing: the node list has no prod environment"]
    assert _page_codes(page) == ["REFUSED"]


# ---- the live tests are opt-in, and the workflow can select them by name -----------------

LIVE_TESTS = {"test_live_core_v1_preprod": "live_core_v1", "test_live_tnl_watch": "live_tnl_watch"}


@pytest.mark.parametrize("name", sorted(LIVE_TESTS), ids=["core-v1-smoke", "watch"])
def test_each_live_test_is_skipped_unless_the_opt_in_variable_is_one(name: str) -> None:
    marks = [m for m in globals()[name].pytestmark if m.name == "skipif"]
    assert len(marks) == 1
    assert marks[0].args == (os.getenv("OPENVC_EBSI_LIVE") != "1",)
    assert marks[0].kwargs["reason"] == "live EBSI test is opt-in"


@pytest.mark.parametrize("name,before,lane", [
    ("test_live_core_v1_preprod", "verify_chain", "core_v1_lane"),
    ("test_live_tnl_watch", "fetch_served_certificate", "tnl_watch_lane"),
], ids=["core-v1-smoke", "watch"])
def test_each_live_test_ends_by_running_its_lane(name: str, before: str, lane: str) -> None:
    # a live test that did not reach its lane would be green without having checked anything:
    # core-v1 hands its lane the nodes of a verified list, and the watch's lane verifies itself
    function = ast.parse(inspect.getsource(globals()[name])).body[0]
    assert isinstance(function, ast.FunctionDef)
    calls = [stmt for stmt in function.body if isinstance(stmt, ast.Assign)
             and isinstance(stmt.value, ast.Call) and isinstance(stmt.value.func, ast.Name)
             and stmt.value.func.id == before]
    assert len(calls) == 1
    last = function.body[-1]
    assert isinstance(last, ast.Expr) and isinstance(last.value, ast.Call)
    assert isinstance(last.value.func, ast.Name) and last.value.func.id == lane


def _candidate_ids(mark: Any) -> list[str]:
    """The text a parametrize mark can put in a test id: its explicit ids (called, when they
    are a function) or, failing that, its values."""
    values = [v.values if hasattr(v, "values") else (v,) for v in mark.args[1]]
    flat = [item for row in values for item in (row if isinstance(row, tuple) else (row,))]
    ids = mark.kwargs.get("ids")
    if isinstance(ids, (list, tuple)):
        return [str(i) for i in ids]
    if callable(ids):
        return [str(ids(item)) for item in flat]
    return [str(item) for item in flat]


def test_the_workflow_selector_matches_the_two_live_tests_and_nothing_else() -> None:
    # `-k live_core_v1` / `-k live_tnl_watch` match a test's name and its parametrize id
    selectors = set(LIVE_TESTS.values())
    for name, test in list(globals().items()):
        if not (name.startswith("test_") and callable(test)):
            continue
        texts = [name] + [i for m in getattr(test, "pytestmark", []) if m.name == "parametrize"
                          for i in _candidate_ids(m)]
        hits = {sel for sel in selectors if any(sel in text for text in texts)}
        assert hits == ({LIVE_TESTS[name]} if name in LIVE_TESTS else set()), name


# ---- the workflow file: what a reviewer cannot see in a green pytest run -----------------

WORKFLOW = HERE.parent / ".github" / "workflows" / "live-ebsi.yml"


def _workflow() -> str:
    if not WORKFLOW.exists():            # a source tree without .github (an sdist)
        pytest.skip("the workflow file is not in this tree")
    return WORKFLOW.read_text(encoding="utf-8")


def test_the_workflow_runs_on_a_schedule_and_on_demand_never_on_a_pull_request() -> None:
    text = _workflow()
    on_block = re.search(r"^on:\n((?:[ ]+.*\n|\n)+)", text, re.M)
    assert on_block is not None
    triggers = re.findall(r"^  ([a-z_]+):", on_block.group(1), re.M)
    assert triggers == ["schedule", "workflow_dispatch"]
    assert re.search(r"^permissions:\n  contents: read\n(?!  )", text, re.M)
    assert "write" not in re.sub(r"#.*", "", text)


def test_the_workflow_has_one_job_per_lane_and_selects_the_live_tests_by_name() -> None:
    text = _workflow()
    assert re.findall(r"^  ([a-z0-9-]+):\n    name:", text, re.M) == [
        "live", "core-v1", "tnl-watch"]
    commands = re.findall(r"^        run: (pytest .*)$", text, re.M)
    assert commands == [
        "pytest -q tests/test_ebsi_verifier.py -k live",
        "pytest -q -rs tests/test_ebsi_live.py -k live_core_v1",
        "pytest -q -rs tests/test_ebsi_live.py -k live_tnl_watch"]
    assert {cmd.rsplit(" ", 1)[1] for cmd in commands[1:]} == set(LIVE_TESTS.values())
    assert text.count('OPENVC_EBSI_LIVE: "1"') == 3


def test_the_daily_schedule_runs_the_watch_alone_and_monday_runs_everything() -> None:
    text = _workflow()
    crons = re.findall(r'^    - cron: "([^"]+)"', text, re.M)
    assert crons == ["17 6 * * 1", "17 6 * * 0,2-6"]        # Monday; every other day, once each
    gates = re.findall(r"^    if: (.*)$", text, re.M)
    assert gates == [f"github.event_name == 'workflow_dispatch' || "
                     f"github.event.schedule == '{crons[0]}'"] * 2
    jobs = re.split(r"^  (?=[a-z0-9-]+:\n    name:)", text, flags=re.M)
    watch_job = next(job for job in jobs if job.startswith("tnl-watch:"))
    assert "    if:" not in watch_job                          # it runs on both entries


def test_the_warn_days_input_reaches_the_test_through_the_environment_only() -> None:
    text = _workflow()
    for line in text.splitlines():             # an expression is a gate or that one env value
        if "${{" in line:
            assert re.match(r"^\s+(if|OPENVC_TNL_WARN_DAYS): ", line), line
    assert "          OPENVC_TNL_WARN_DAYS: ${{ inputs.warn_days || '14' }}" in text
    assert re.search(r'^      warn_days:\n(?:        .*\n)*?        default: "14"$', text, re.M)
