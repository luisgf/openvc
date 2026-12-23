"""
tests/test_trustlist_status_starting_time.py — a listed status that has not started yet
is not selected (#411).

ETSI TS 119 612 clause 5.5.5 / TS 119 602: ``StatusStartingTime`` is when the current
status of a service takes effect. A selection that judges the status (``Select.statuses``)
must not select a service whose status starts after ``now``. Both lanes: the XML one
through ``walk_lotl`` and the JSON one through ``walk_lote`` (no profile — the EU
profiles forbid ``ServiceStatus``).

The dates are far from any real clock (lists valid until 2099), so a walk that lost its
pinned ``now`` gives a different answer. Self-contained (tests/ is not a package).
"""
from __future__ import annotations

import base64
import json
import pathlib
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from openvc.keys import P256SigningKey
from openvc.trustlist import (
    Select,
    ServiceStatus,
    TrustListError,
    TrustServiceAnchor,
    consume_lote,
    consume_trust_list,
    walk_lote,
    walk_lotl,
)

_FIX = pathlib.Path(__file__).parent / "fixtures" / "trustlist"
LOTL = (_FIX / "eu-lotl.xml").read_bytes()
DE_TL = (_FIX / "de-tl.xml").read_bytes()
LOTL_URL = "https://ec.example/eu-lotl.xml"
DE_URL = "https://tl.example.de/de-tl.xml"
ROOT_URL = "https://root.example/lote.jwt"
POINTED_URL = "https://second.example/lote.jwt"

UTC = timezone.utc
NOW = datetime(2030, 1, 1, tzinfo=UTC)
LATER = datetime(2095, 1, 1, tzinfo=UTC)
FUTURE = "2090-01-01T00:00:00Z"
FUTURE_DT = datetime(2090, 1, 1, tzinfo=UTC)
PAST = "2026-01-01T00:00:00Z"
GRANTED = Select(statuses=frozenset({ServiceStatus.GRANTED}))
DE_SERVICE = "QC CA (granted)"
_DE_START = b"<StatusStartingTime>2026-01-01T00:00:00Z</StatusStartingTime>"


def _ok_sig(_xml, _certs):
    return None


# --------------------------------------------------------------------------- #
# XML lane
# --------------------------------------------------------------------------- #

def _de_tl(start: str | None) -> bytes:
    """The DE list with the start of the granted QC CA replaced (``None``: removed)."""
    assert DE_TL.count(_DE_START) == 1
    new = (b"" if start is None
           else b"<StatusStartingTime>" + start.encode() + b"</StatusStartingTime>")
    return DE_TL.replace(_DE_START, new)


def _walk_xml(start, *, now=NOW, **kw):
    store = {LOTL_URL: LOTL, DE_URL: _de_tl(start)}
    return walk_lotl(LOTL_URL, lotl_signer_certs=["c"], verify_signature=_ok_sig,
                     fetch=lambda url: store[url], now=now, **kw)


def _names(result) -> list[str]:
    return [a.service_name for a in result.anchors]


def test_xml_future_start_is_not_selected():
    res = _walk_xml(FUTURE)
    assert _names(res) == []
    assert res.problems == ()          # not selected is not a problem, as with withdrawn


@pytest.mark.parametrize("start,now", [
    (FUTURE, LATER),
    (FUTURE, FUTURE_DT),               # a start equal to now is in effect
    (PAST, NOW),
    (None, NOW),                       # absent: no bound
])
def test_xml_status_in_effect_is_selected(start, now):
    res = _walk_xml(start, now=now)
    assert _names(res) == [DE_SERVICE] and res.problems == ()


def test_xml_one_second_before_the_start_is_not_selected():
    assert _names(_walk_xml(FUTURE, now=FUTURE_DT - timedelta(seconds=1))) == []


@pytest.mark.parametrize("select", [None, Select(), Select(statuses=None)])
def test_xml_status_not_judged_returns_the_service_with_its_start(select):
    res = _walk_xml(FUTURE, select=select)
    found = [a for a in res.anchors if a.service_name == DE_SERVICE]
    assert [a.status_starting_time for a in found] == [FUTURE_DT]


def test_consume_trust_list_returns_the_start():
    tl = consume_trust_list(_de_tl(FUTURE), verify_signature=_ok_sig,
                            expected_signer_certs=["c"])
    services = {s.service_name: s for p in tl.providers for s in p.services}
    assert services[DE_SERVICE].status_starting_time == FUTURE_DT
    assert services["QC CA (withdrawn)"].status_starting_time == datetime(
        2026, 6, 1, tzinfo=UTC)


def test_consume_trust_list_absent_start_is_none():
    tl = consume_trust_list(_de_tl(None), verify_signature=_ok_sig,
                            expected_signer_certs=["c"])
    assert tl.providers[0].services[0].status_starting_time is None


MALFORMED = {
    "no zone": "2090-01-01T00:00:00",
    "another layout": "20900101T000000Z",
    "impossible date": "2090-02-30T00:00:00Z",
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_xml_malformed_start_fails_the_list(name):
    res = _walk_xml(MALFORMED[name])
    assert res.anchors == ()
    assert [(p.stage, p.location) for p in res.problems] == [("parse", DE_URL)]
    assert "StatusStartingTime" in res.problems[0].detail


# --------------------------------------------------------------------------- #
# JSON (LoTE) lane
# --------------------------------------------------------------------------- #

def _cert(common_name, *, ca=False):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "EU"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "European Commission"),
        x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(datetime(2020, 1, 1, tzinfo=UTC))
            .not_valid_after(datetime(2101, 1, 1, tzinfo=UTC))
            .add_extension(x509.BasicConstraints(ca, None), critical=True)
            .sign(key, hashes.SHA256()))
    return cert, key


def _b64(cert) -> str:
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


def _b64url(value) -> str:
    data = json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _lote(name, start, anchor, signer, *, pointer=None) -> str:
    """A signed, unprofiled LoTE with one ``granted`` service called *name*."""
    cert, key = signer
    info = {"ServiceName": [{"lang": "en", "value": name}],
            "ServiceStatus": ServiceStatus.GRANTED,
            "ServiceDigitalIdentity": {"X509Certificates": [{"val": _b64(anchor)}]}}
    if start is not None:
        info["StatusStartingTime"] = start
    scheme = {
        "LoTEVersionIdentifier": 1,
        "LoTESequenceNumber": 1,
        "SchemeOperatorName": [{"lang": "en", "value": "European Commission"}],
        "SchemeTerritory": "EU",
        "ListIssueDateTime": "2098-10-01T00:00:00Z",
        "NextUpdate": "2099-01-01T00:00:00Z",
    }
    if pointer is not None:
        scheme["PointersToOtherLoTE"] = [{
            "LoTELocation": POINTED_URL,
            "ServiceDigitalIdentities": [{"X509Certificates": [{"val": _b64(pointer)}]}],
            "LoTEQualifiers": [{
                "LoTEType": "https://lists.example/type",
                "SchemeOperatorName": [{"lang": "en", "value": "European Commission"}],
                "MimeType": "application/jose"}]}]
    doc = {"LoTE": {
        "ListAndSchemeInformation": scheme,
        "TrustedEntitiesList": [{
            "TrustedEntityInformation": {
                "TEName": [{"lang": "en", "value": "Provider"}],
                "TEAddress": {},
                "TEInformationURI": [{"lang": "en", "uriValue": "https://p.example/"}]},
            "TrustedEntityServices": [{"ServiceInformation": info}]}]}}
    header = {"alg": "ES256", "x5c": [_b64(cert)]}
    signing_input = f"{_b64url(header)}.{_b64url(doc)}"
    sig = P256SigningKey(key, "lote-signer").sign(signing_input.encode())
    return f"{signing_input}.{base64.urlsafe_b64encode(sig).rstrip(b'=').decode('ascii')}"


@pytest.fixture(scope="module")
def pki():
    return _cert("root signer"), _cert("pointed signer"), _cert("anchor CA", ca=True)[0]


def _walk_json(pki, root_start, *, pointed_start=PAST, now=NOW, select=GRANTED):
    signer, second, anchor = pki
    store = {
        ROOT_URL: _lote("root", root_start, anchor, signer, pointer=second[0]),
        POINTED_URL: _lote("pointed", pointed_start, anchor, second),
    }
    return walk_lote(ROOT_URL, lote_signer_certs=[signer[0]], select=select, now=now,
                     fetch=lambda url: store[url].encode())


@pytest.mark.parametrize("root,pointed,selected", [
    (FUTURE, PAST, ["pointed"]),
    (PAST, FUTURE, ["root"]),
])
def test_json_future_start_is_not_selected(pki, root, pointed, selected):
    res = _walk_json(pki, root, pointed_start=pointed)
    assert _names(res) == selected and res.problems == ()


@pytest.mark.parametrize("start,now", [
    (FUTURE, LATER),
    (FUTURE, FUTURE_DT),
    (PAST, NOW),
    (None, NOW),
])
def test_json_status_in_effect_is_selected(pki, start, now):
    res = _walk_json(pki, start, pointed_start=start, now=now)
    assert _names(res) == ["root", "pointed"] and res.problems == ()


@pytest.mark.parametrize("select", [None, Select(), Select(statuses=None)])
def test_json_status_not_judged_returns_the_service_with_its_start(pki, select):
    res = _walk_json(pki, FUTURE, pointed_start=FUTURE, select=select)
    assert [a.status_starting_time for a in res.anchors] == [FUTURE_DT, FUTURE_DT]


def test_consume_lote_returns_the_start(pki):
    signer, _, anchor = pki
    tl = consume_lote(_lote("root", FUTURE, anchor, signer),
                      expected_signer_certs=[signer[0]], now=NOW)
    assert tl.providers[0].services[0].status_starting_time == FUTURE_DT


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_json_malformed_start_fails_the_list(pki, name):
    res = _walk_json(pki, MALFORMED[name])
    assert res.anchors == ()
    assert [(p.stage, p.location) for p in res.problems] == [("parse", ROOT_URL)]
    assert "StatusStartingTime" in res.problems[0].detail


# --------------------------------------------------------------------------- #
# Select.matches called by the caller
# --------------------------------------------------------------------------- #

def _anchor(start):
    return TrustServiceAnchor(
        certificate=None, service_type="t", service_status=ServiceStatus.GRANTED,
        status_starting_time=start)


def test_matches_without_now_uses_the_current_time():
    day = timedelta(days=1)
    current = datetime.now(UTC)
    assert GRANTED.matches(_anchor(current - day))
    assert not GRANTED.matches(_anchor(current + day))


def test_matches_reads_a_naive_now_as_utc():
    assert GRANTED.matches(_anchor(FUTURE_DT), now=datetime(2090, 1, 1))
    assert not GRANTED.matches(_anchor(FUTURE_DT), now=datetime(2089, 12, 31, 23, 59, 59))


def test_matches_refuses_a_now_that_is_not_a_datetime():
    with pytest.raises(TrustListError, match="now must be a datetime"):
        GRANTED.matches(_anchor(None), now=1893456000)
