"""
tests/test_vp_jwt_pinned_now.py — the VP-JWT's own ``exp`` / ``nbf`` / ``iat`` are judged at
the instant the caller pinned, not at the wall clock, issue #402.

``verify_vp_token(now=...)`` re-verifies an archived response at the recorded receipt time:
the KB-JWT window and every embedded credential already honoured the pin; the VP-JWT itself
did not. Offline: every DID is a ``did:key``, and the embedded credential carries no date,
so only the presentation's own window decides.

Helpers are self-contained (tests/ is not a package, no cross-import).
"""
from __future__ import annotations

import time
from datetime import date, datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from openvc import VerificationPolicy
from openvc.keys import P256SigningKey
from openvc.multibase import encode_multibase
from openvc.openid4vp import verify_vp_token
from openvc.proof._jws import sign_compact
from openvc.proof.errors import ClaimsInvalid, CredentialExpired
from openvc.proof.vc_jwt import ALLOWED_ALGS, VcJwtProofSuite
from openvc.proof.vp_jwt import VpJwtProofSuite

VC2 = "https://www.w3.org/ns/credentials/v2"
AUD, NONCE = "x509_san_dns:verifier.example", "chal-402"
_MC_P256 = bytes([0x80, 0x24])                     # multicodec p256-pub (0x1200) varint
LEEWAY = 60
ROUTES = ("suite", "verify_vp_token")


def _did_key_p256():
    priv = ec.generate_private_key(ec.SECP256R1())
    raw = P256SigningKey(priv, kid="_").public_key_raw(compressed=True)
    mb = encode_multibase(_MC_P256 + raw)
    return P256SigningKey(priv, kid=f"did:key:{mb}#{mb}"), f"did:key:{mb}"


def _vp(vc_extra=None, **dates):
    """A VP-JWT whose only date claims are *dates* (epoch seconds)."""
    issuer_key, issuer_did = _did_key_p256()
    holder_key, holder_did = _did_key_p256()
    vc = VcJwtProofSuite().sign(
        {"@context": [VC2], "type": ["VerifiableCredential"], "issuer": issuer_did,
         "credentialSubject": {"id": holder_did}, **(vc_extra or {})},
        signing_key=issuer_key)
    payload = {
        "iss": holder_did, "aud": AUD, "nonce": NONCE,
        "vp": {"@context": [VC2], "type": ["VerifiablePresentation"],
               "holder": holder_did, "verifiableCredential": [vc]},
        **dates,
    }
    header = {"alg": holder_key.alg, "typ": "JWT", "kid": holder_key.kid}
    return sign_compact(header, payload, signing_key=holder_key, allowed_algs=ALLOWED_ALGS)


def _at(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc)


def _run(route, vp, *, leeway_s=LEEWAY, **pin):
    """Verify *vp* by *route*; ``now=`` is passed only when the test gives one."""
    if route == "suite":
        return VpJwtProofSuite(leeway_s=leeway_s).verify(
            vp, audience=AUD, nonce=NONCE,
            policy=VerificationPolicy(require_status=False), **pin)
    result = verify_vp_token(
        {"q": [vp]}, dcql_query={"credentials": [{"id": "q", "format": "jwt_vc_json"}]},
        nonce=NONCE, client_id=AUD, leeway_s=leeway_s, **pin)
    return result.presentations[0]


# --------------------------------------------------------------------------- #
# refused at the pin, although the wall clock would accept
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("claim, offset, pin_offset, message", [
    ("nbf", -1800, -3600, "presentation is not yet valid"),
    ("exp", 1800, 3600, "presentation has expired"),
    ("iat", -1800, -3600, "presentation iat is in the future"),
])
def test_the_pinned_instant_refuses(route, claim, offset, pin_offset, message):
    t = int(time.time())
    vp = _vp(**{claim: t + offset})
    _run(route, vp)                                   # the wall clock accepts it
    with pytest.raises(ClaimsInvalid, match=message):
        _run(route, vp, now=_at(t + pin_offset))


# --------------------------------------------------------------------------- #
# accepted at the pin, although the wall clock refuses
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("route", ROUTES)
def test_an_expired_presentation_verifies_at_its_receipt_time(route):
    t = int(time.time())
    vp = _vp(nbf=t - 7200, iat=t - 7200, exp=t - 3600)
    with pytest.raises(ClaimsInvalid, match="presentation has expired"):
        _run(route, vp)
    result = _run(route, vp, now=_at(t - 5400))
    assert len(result.credentials) == 1


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("claim, offset, message", [
    ("exp", -30, "presentation has expired"),
    ("nbf", 30, "presentation is not yet valid"),
    ("iat", 30, "presentation iat is in the future"),
])
def test_the_leeway_applies_to_a_pinned_instant(route, claim, offset, message):
    pin = int(time.time()) - 86400
    vp = _vp(**{claim: pin + offset})
    _run(route, vp, now=_at(pin))                     # within the 60 s leeway
    with pytest.raises(ClaimsInvalid, match=message):
        _run(route, vp, leeway_s=0, now=_at(pin))


# --------------------------------------------------------------------------- #
# how the pin is read
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("route", ROUTES)
def test_a_naive_pin_is_utc(route, monkeypatch):
    pin = int(time.time()) - 86400
    vp = _vp(nbf=pin - 600, exp=pin + 600)
    naive = _at(pin).replace(tzinfo=None)
    monkeypatch.setenv("TZ", "Etc/GMT-12")            # a host 12 h away from UTC
    time.tzset()
    try:
        _run(route, vp, now=naive)
    finally:
        monkeypatch.undo()
        time.tzset()


@pytest.mark.parametrize("pin", [1_700_000_000, "2026-01-01T00:00:00Z", date(2026, 1, 1)])
def test_a_pin_that_is_no_datetime_is_typed(pin):
    with pytest.raises(ClaimsInvalid, match="now must be a datetime or None"):
        _run("suite", _vp(), now=pin)


@pytest.mark.parametrize("pin", [{}, {"now": None}])
def test_without_a_pin_the_clock_is_not_rounded(pin, monkeypatch):
    base = int(time.time())
    vp = _vp(exp=base + 0.5)
    monkeypatch.setattr(time, "time", lambda: base + 0.75)
    with pytest.raises(ClaimsInvalid, match="presentation has expired"):
        _run("suite", vp, leeway_s=0, **pin)


def test_the_pin_does_not_reach_the_embedded_credentials():
    # suite.verify(now=) is the presentation's own; the credential follows `policy`
    t = int(time.time())
    ended = (_at(t) - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    vp = _vp(vc_extra={"validUntil": ended})
    with pytest.raises(CredentialExpired, match="credential expired at"):
        _run("suite", vp, now=_at(t - 7200))
