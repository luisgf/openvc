"""
tests/test_ebsi_single_level_window.py — single-level EBSI trust reads the validity window and
the status of the accreditations that cover the credential's types; one in force is enough (#390).

Measured on v1.39.0: without ``trust_anchors`` the accreditation token in the TIR record was only
peeked for its types, so one whose ``exp`` had passed, whose ``nbf`` was in the future or whose
own status bit was set still gave ``trusted=True``; the recursive walk refused all three. The
signature of the accreditation is still not checked in this mode.

No cross-import: the scaffold is local to this file (``tests/`` is not a package).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import time
from typing import Any

import pytest

from openvc.did.base import DidResolutionError
from openvc.keys import P256SigningKey
from openvc.multibase import b58btc_encode
from openvc.proof._jws import sign_compact
from openvc.proof.errors import ProofError
from openvc.proof.vc_jwt import VcJwtProofSuite
from openvc.status import encode_bitstring, set_status_bit
from openvc_ebsi.http import HttpNotFound
from openvc_ebsi.models import ACCREDITATION_TO_ATTEST, Accreditation, IssuerRecord
from openvc_ebsi.trust import AccreditationInvalid, AccreditationRevoked
from openvc_ebsi.verify import verify_ebsi_badge
from openvc_ebsi.versioning import DidEbsiResolver, DidRegistryV5, TirV5

SUITE = VcJwtProofSuite()
BASE = "https://api-pilot.ebsi.eu"
STATUS_URL = "https://status.example/lists/1"
TYPES = ["OpenBadgeCredential"]
VC, VA = "VerifiableCredential", "VerifiableAttestation"
ATTEST = [VC, VA, "VerifiableAccreditation", ACCREDITATION_TO_ATTEST]
DAY = 86_400


def _did(seed: int) -> str:
    return "did:ebsi:z" + b58btc_encode(bytes([1]) + bytes([seed]) * 16)


LEAF, ROOT = _did(0xA1), _did(0xC3)
KEYS = {did: P256SigningKey.generate(kid=f"{did}#key-1") for did in (LEAF, ROOT)}


def _iso(offset_s: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_s)).isoformat()


def _vc(types: list[str] = TYPES, **extra: Any) -> dict[str, Any]:
    return {"id": "urn:uuid:acc-1", "type": ATTEST, "issuer": ROOT,
            "credentialSubject": {"id": LEAF, "accreditedFor": [{"types": types}]}, **extra}


def _token(claims: dict[str, Any] | None = None, *, vc: Any = None) -> str:
    """An accreditation really signed by ROOT for LEAF, with exactly the claims given."""
    sk = KEYS[ROOT]
    payload = {"iss": ROOT, "sub": LEAF, "vc": _vc() if vc is None else vc, **(claims or {})}
    return sign_compact({"alg": sk.alg, "typ": "JWT", "kid": sk.kid}, payload, signing_key=sk)


def _claims(**offsets: int) -> dict[str, Any]:
    now = int(time.time())
    return {name: now + offset for name, offset in offsets.items()}


def _status_entry(purpose: str = "revocation", *, index: int = 3) -> dict[str, Any]:
    return {"id": f"{STATUS_URL}#{index}", "type": "BitstringStatusListEntry",
            "statusPurpose": purpose, "statusListIndex": str(index),
            "statusListCredential": STATUS_URL}


class StatusLists:
    """A resolver for one list; records what it was asked for."""

    def __init__(self, *, purpose: str = "revocation", set_bit: bool = False) -> None:
        bits = bytearray(16 * 1024)
        if set_bit:
            set_status_bit(bits, 3, 1)
        self.document = {
            "type": [VC, "BitstringStatusListCredential"],
            "credentialSubject": {"type": "BitstringStatusList", "statusPurpose": purpose,
                                  "encodedList": encode_bitstring(bytes(bits))}}
        self.calls: list[str] = []

    def __call__(self, url: str) -> dict[str, Any]:
        self.calls.append(url)
        return self.document


def _resolver(*tokens: str, role: str = "TI") -> DidEbsiResolver:
    """v5 registry: LEAF holds one accreditation per token, in this order (``a0``, ``a1``...)."""
    didr, tir = DidRegistryV5(), TirV5()
    routes: dict[str, Any] = {}
    for did, sk in KEYS.items():
        routes[didr.identifiers_url(BASE, did)] = {"didDocument": {
            "id": did, "assertionMethod": [sk.kid], "verificationMethod": [{
                "id": sk.kid, "type": "JsonWebKey2020", "controller": did,
                "publicKeyJwk": sk.public_jwk()}]}}
    issuer_url = tir.issuer_url(BASE, LEAF)
    listing = f"{issuer_url}/attributes"
    routes[issuer_url] = {"did": LEAF, "hasAttributes": True, "attributes": listing}
    routes[listing] = {"items": [{"id": f"a{i}", "href": f"{listing}/a{i}"}
                                 for i in range(len(tokens))], "total": len(tokens)}
    for i, body in enumerate(tokens):
        routes[f"{listing}/a{i}"] = {"did": LEAF, "attribute": {
            "hash": f"a{i}", "issuerType": role, "tao": ROOT, "rootTao": ROOT, "body": body}}

    def fetch(url: str) -> Any:
        try:
            return routes[url]
        except KeyError:
            raise HttpNotFound("no stub route", url=url) from None

    return DidEbsiResolver(fetch, SUITE.peek_claims, base=BASE, didr=didr, tir=tir)


def _hand_built(body: str | None) -> DidEbsiResolver:
    """A resolver whose issuer record is built by hand: the adapters refuse a non-object ``vc``
    and give a body-less accreditation no types, so neither shape comes out of them."""
    resolver = _resolver()
    record = IssuerRecord(did=LEAF, has_attributes=True, accreditations=(Accreditation(
        attribute_id="a0", issuer_type="TI", tao=ROOT, root_tao=ROOT,
        credential_types=tuple(TYPES), accreditation_types=tuple(ATTEST), credential_jwt=body),))
    resolver.issuer_record = lambda did: record  # type: ignore[method-assign]
    return resolver


def _badge() -> str:
    return SUITE.sign({"@context": ["https://www.w3.org/2018/credentials/v1"],
                       "id": "urn:uuid:badge-1", "type": [VC, VA, *TYPES], "issuer": LEAF,
                       "credentialSubject": {"id": "did:key:z6MkSubject"}},
                      signing_key=KEYS[LEAF])


def _verify(resolver: DidEbsiResolver, **kwargs: Any) -> Any:
    kwargs.setdefault("proof_suite", SUITE)
    return verify_ebsi_badge(_badge(), resolver=resolver, **kwargs)


# --------------------------------------------------------------------------- #
# The window
# --------------------------------------------------------------------------- #

OUT_OF_WINDOW = [
    pytest.param({"exp": -DAY}, {}, "has expired", id="exp-past"),
    pytest.param({"nbf": DAY}, {}, "not yet valid", id="nbf-future"),
    pytest.param({"iat": DAY}, {}, "iat is in the future", id="iat-future"),
    pytest.param({}, {"expirationDate": -DAY}, "credential expired", id="expirationDate-past"),
    pytest.param({}, {"validUntil": -DAY}, "credential expired", id="validUntil-past"),
    pytest.param({}, {"validFrom": DAY}, "not valid before", id="validFrom-future"),
    pytest.param({}, {"issuanceDate": DAY}, "not valid before", id="issuanceDate-future"),
]


@pytest.mark.parametrize("jwt_offsets, vc_offsets, why", OUT_OF_WINDOW)
def test_accreditation_outside_its_window_is_refused(
        jwt_offsets: dict[str, int], vc_offsets: dict[str, int], why: str) -> None:
    vc = _vc(**{name: _iso(offset) for name, offset in vc_offsets.items()})
    resolver = _resolver(_token(_claims(**jwt_offsets), vc=vc))
    with pytest.raises(AccreditationInvalid, match=why) as info:
        _verify(resolver)
    assert isinstance(info.value.__cause__, ProofError)


def test_unparseable_body_date_is_refused() -> None:
    resolver = _resolver(_token(vc=_vc(validUntil="tomorrow")))
    with pytest.raises(AccreditationInvalid, match="not a valid dateTime"):
        _verify(resolver)


@pytest.mark.parametrize("jwt_offset, body_offset", [(-DAY, DAY), (DAY, -DAY)],
                         ids=["jwt-expired", "body-expired"])
def test_the_jwt_and_the_body_dates_are_both_read(jwt_offset: int, body_offset: int) -> None:
    body = _token(_claims(exp=jwt_offset), vc=_vc(validUntil=_iso(body_offset)))
    with pytest.raises(AccreditationInvalid, match="expired"):
        _verify(_resolver(body))


def test_a_root_tao_accreditation_is_held_to_its_window_too() -> None:
    # every accreditation in the recorded EBSI fixtures has this role
    assert _verify(_resolver(_token(_claims(exp=DAY)), role="RootTAO")).trusted
    with pytest.raises(AccreditationInvalid, match="expired"):
        _verify(_resolver(_token(_claims(exp=-DAY)), role="RootTAO"))


@pytest.mark.parametrize("vc", [["x"], "x", 7, None], ids=["list", "string", "number", "null"])
def test_hand_built_record_with_a_non_object_vc_is_refused(vc: Any) -> None:
    with pytest.raises(AccreditationInvalid, match="vc that is not an object"):
        _verify(_hand_built(_token({"vc": vc})))


def test_hand_built_record_with_an_unreadable_token_is_refused() -> None:
    with pytest.raises(AccreditationInvalid, match="compact JWS"):
        _verify(_hand_built("not-a-token"))


def test_hand_built_record_without_a_token_is_unchanged() -> None:
    assert _verify(_hand_built(None)).trusted


# --------------------------------------------------------------------------- #
# The status
# --------------------------------------------------------------------------- #

def test_revoked_accreditation_is_refused() -> None:
    resolver = _resolver(_token(vc=_vc(credentialStatus=_status_entry())))
    lists = StatusLists(set_bit=True)
    with pytest.raises(AccreditationRevoked, match="revoked via its status list"):
        _verify(resolver, resolve_status_list=lists)
    assert lists.calls == [STATUS_URL]


@pytest.mark.parametrize("entry", [
    {"type": "BitstringStatusListEntry"},
    {"type": "BitstringStatusListEntry", "statusPurpose": "revocation",
     "statusListIndex": "x", "statusListCredential": STATUS_URL},
    ["https://status.example/lists/1#3"],
], ids=["no-list", "bad-index", "reference"])
def test_accreditation_with_an_uncheckable_status_is_refused(entry: Any) -> None:
    resolver = _resolver(_token(vc=_vc(credentialStatus=entry)))
    with pytest.raises(AccreditationInvalid, match="cannot be checked"):
        _verify(resolver, resolve_status_list=StatusLists())


def test_every_status_entry_is_read() -> None:
    entries = [_status_entry(index=4), _status_entry(index=3)]     # only bit 3 is set
    with pytest.raises(AccreditationRevoked):
        _verify(_resolver(_token(vc=_vc(credentialStatus=entries))),
                resolve_status_list=StatusLists(set_bit=True))


@pytest.mark.parametrize("require_trust", [True, False])
@pytest.mark.parametrize("anchors", [None, {ROOT}], ids=["single-level", "recursive"])
@pytest.mark.parametrize("failure", [DidResolutionError("status 503"), RuntimeError("a bug")],
                         ids=["unreachable", "untyped"])
def test_an_error_of_the_status_resolver_is_not_a_verdict(
        failure: Exception, anchors: set[str] | None, require_trust: bool) -> None:
    def down(url: str) -> dict[str, Any]:
        raise failure

    resolver = _resolver(_token(vc=_vc(credentialStatus=_status_entry())))
    with pytest.raises(type(failure)) as info:
        _verify(resolver, resolve_status_list=down, trust_anchors=anchors,
                require_trust=require_trust)
    assert info.value is failure


def test_malformed_status_list_is_refused() -> None:
    resolver = _resolver(_token(vc=_vc(credentialStatus=_status_entry())))
    lists = StatusLists()
    del lists.document["credentialSubject"]["encodedList"]
    with pytest.raises(AccreditationInvalid, match="cannot be checked"):
        _verify(resolver, resolve_status_list=lists)


# --------------------------------------------------------------------------- #
# require_trust=False, and agreement with the recursive mode
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("claims, status", [({"exp": -DAY}, False), ({}, True)],
                         ids=["expired", "revoked"])
def test_without_require_trust_the_result_is_untrusted(
        claims: dict[str, int], status: bool) -> None:
    body = _token(_claims(**claims), vc=_vc(credentialStatus=_status_entry()))
    result = _verify(_resolver(body), require_trust=False,
                     resolve_status_list=StatusLists(set_bit=status))
    assert result.trusted is False
    assert result.accreditation is None
    assert result.issuer_record is not None


@pytest.mark.parametrize("anchors", [None, {ROOT}], ids=["single-level", "recursive"])
def test_both_modes_refuse_an_expired_accreditation(anchors: set[str] | None) -> None:
    with pytest.raises(AccreditationInvalid):
        _verify(_resolver(_token(_claims(exp=-DAY))), trust_anchors=anchors)


@pytest.mark.parametrize("anchors", [None, {ROOT}], ids=["single-level", "recursive"])
def test_neither_mode_reads_a_status_of_an_unknown_type(anchors: set[str] | None) -> None:
    entry = {"id": "urn:x", "type": "SomeOtherEntry"}
    lists = StatusLists(set_bit=True)
    result = _verify(_resolver(_token(vc=_vc(credentialStatus=entry))), trust_anchors=anchors,
                     resolve_status_list=lists)
    assert result.trusted and lists.calls == []


# --------------------------------------------------------------------------- #
# Several accreditations for the same types: one in force is enough
# --------------------------------------------------------------------------- #

def _expired() -> str:
    return _token(_claims(exp=-DAY))


def _revoked() -> str:
    return _token(vc=_vc(credentialStatus=_status_entry()))      # bit 3, set below


def _uncheckable() -> str:
    return _token(vc=_vc(credentialStatus={"type": "BitstringStatusListEntry"}))


def _in_force() -> str:
    return _token(_claims(exp=DAY), vc=_vc(credentialStatus=_status_entry(index=4)))


@pytest.mark.parametrize("tokens, picked", [
    pytest.param((_expired, _in_force), "a1", id="renewed"),
    pytest.param((_revoked, _in_force), "a1", id="revoked-first"),
    pytest.param((_uncheckable, _in_force), "a1", id="uncheckable-first"),
    pytest.param((_expired, _revoked, _in_force), "a2", id="third"),
    pytest.param((_in_force, _expired), "a0", id="expired-second"),
])
def test_one_accreditation_in_force_is_enough(tokens: Any, picked: str) -> None:
    result = _verify(_resolver(*(make() for make in tokens)),
                     resolve_status_list=StatusLists(set_bit=True))
    assert result.trusted and result.accreditation is not None
    assert result.accreditation.attribute_id == picked


@pytest.mark.parametrize("tokens, error", [
    pytest.param((_expired, _revoked), AccreditationInvalid, id="expired-first"),
    pytest.param((_revoked, _expired), AccreditationRevoked, id="revoked-first"),
])
def test_with_none_in_force_the_first_one_gives_the_error(tokens: Any, error: type) -> None:
    resolver = _resolver(*(make() for make in tokens))
    lists = StatusLists(set_bit=True)
    with pytest.raises(error):
        _verify(resolver, resolve_status_list=lists)
    result = _verify(resolver, resolve_status_list=lists, require_trust=False)
    assert (result.trusted, result.accreditation) == (False, None)


def test_an_accreditation_for_other_types_does_not_stand_in_for_an_expired_one() -> None:
    other = _token(_claims(exp=DAY), vc=_vc(["SomeOtherCredential"]))
    with pytest.raises(AccreditationInvalid, match="expired"):
        _verify(_resolver(other, _expired()))


# --------------------------------------------------------------------------- #
# Still accepted
# --------------------------------------------------------------------------- #

def test_valid_accreditation_with_every_date_and_a_clear_bit_is_accepted() -> None:
    vc = _vc(issuanceDate=_iso(-DAY), validFrom=_iso(-DAY), expirationDate=_iso(DAY),
             validUntil=_iso(DAY), credentialStatus=_status_entry())
    lists = StatusLists()
    result = _verify(_resolver(_token(_claims(iat=-DAY, nbf=-DAY, exp=DAY), vc=vc)),
                     resolve_status_list=lists)
    assert result.trusted and result.accreditation is not None
    assert lists.calls == [STATUS_URL]


def test_the_suite_leeway_applies_to_the_accreditation() -> None:
    body = _token(_claims(exp=-30), vc=_vc(validUntil=_iso(-30)))
    assert _verify(_resolver(body)).trusted
    with pytest.raises(AccreditationInvalid, match="expired"):
        _verify(_resolver(body), proof_suite=VcJwtProofSuite(leeway_s=0))


@pytest.mark.parametrize("jwt_offset, body_offset", [(-75, None), (None, -75)],
                         ids=["jwt", "body"])
def test_a_wide_suite_leeway_reaches_both_checks(
        jwt_offset: int | None, body_offset: int | None) -> None:
    claims = _claims(exp=jwt_offset) if jwt_offset is not None else {}
    vc = _vc(validUntil=_iso(body_offset)) if body_offset is not None else _vc()
    suite = VcJwtProofSuite(leeway_s=90)
    assert _verify(_resolver(_token(claims, vc=vc)), proof_suite=suite).trusted


class _WrappedSuite:
    """Forwards the public methods the verifier calls, and has no private attribute."""

    def __init__(self, suite: VcJwtProofSuite) -> None:
        self.peek_issuer, self.peek_claims = suite.peek_issuer, suite.peek_claims
        self.verify = suite.verify


def test_a_suite_without_a_leeway_attribute_gets_the_default() -> None:
    wrapped: Any = _WrappedSuite(SUITE)
    assert _verify(_resolver(_token(_claims(exp=-30))), proof_suite=wrapped).trusted
    with pytest.raises(AccreditationInvalid, match="expired"):
        _verify(_resolver(_expired()), proof_suite=wrapped)


def test_suspension_is_not_refused() -> None:
    body = _token(vc=_vc(credentialStatus=_status_entry("suspension")))
    lists = StatusLists(purpose="suspension", set_bit=True)
    assert _verify(_resolver(body), resolve_status_list=lists).trusted
    assert lists.calls == [STATUS_URL]


def test_without_a_status_resolver_nothing_is_fetched() -> None:
    body = _token(vc=_vc(credentialStatus=_status_entry()))
    assert _verify(_resolver(body)).trusted
