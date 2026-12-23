"""
tests/test_status_purpose_rule.py — a W3C status list must say what it is for (#405).

Bitstring Status List v1.0 §2.2: ``credentialSubject.statusPurpose`` is "one or more
strings"; §3.2: the entry's purpose must be equal to one of them. The check used to be
skipped for a list with no (or an empty) purpose, so one list answered revocation and
suspension entries alike, and it compared with ``!=``, so a list declaring several
purposes was refused.
"""
from __future__ import annotations

import asyncio
import base64
import json

import pytest

from openvc import VerificationPolicy, verify_credential
from openvc.aio import verify_credential_async
from openvc.keys import P256SigningKey
from openvc.resolvers import (
    default_status_list_resolver,
    default_status_list_resolver_async,
)
from openvc.status import (
    CredentialRevoked,
    CredentialSuspended,
    StatusListError,
    check_credential_status,
    check_credential_status_async,
    encode_bitstring,
    new_bitstring,
    set_status_bit,
)

V2 = "https://www.w3.org/ns/credentials/v2"
LIST_URL = "https://status.university.example/lists/1"
INDEX = 7

FAMILIES = {
    "bitstring": ("BitstringStatusListEntry", "BitstringStatusListCredential",
                  "BitstringStatusList"),
    "status-list-2021": ("StatusList2021Entry", "StatusList2021Credential", "StatusList2021"),
}
BOTH = ["revocation", "suspension"]
_ABSENT = object()


def _entry(family: str, purpose: str = "revocation") -> dict:
    return {"type": FAMILIES[family][0], "statusPurpose": purpose,
            "statusListIndex": str(INDEX), "statusListCredential": LIST_URL}


def _list(family: str, declared, *, bit: bool = True) -> dict:
    bits = new_bitstring(131072)
    if bit:
        set_status_bit(bits, INDEX, 1)
    subject = {"type": FAMILIES[family][2], "encodedList": encode_bitstring(bytes(bits))}
    if declared is not _ABSENT:
        subject["statusPurpose"] = declared
    return {"@context": [V2], "id": LIST_URL,
            "type": ["VerifiableCredential", FAMILIES[family][1]],
            "credentialSubject": subject}


def _check(entry: dict, status_vc: dict):
    return check_credential_status({"credentialStatus": entry},
                                   resolve_status_list=lambda url: status_vc)


def _check_async(entry: dict, status_vc: dict):
    async def resolve(url: str) -> dict:
        return status_vc
    return asyncio.run(check_credential_status_async(
        {"credentialStatus": entry}, resolve_status_list=resolve))


CHECKS = pytest.mark.parametrize("check", [_check, _check_async], ids=["sync", "async"])
EVERY_FAMILY = pytest.mark.parametrize("family", sorted(FAMILIES))


# --------------------------------------------------------------------------- #
# refused
# --------------------------------------------------------------------------- #

@CHECKS
@EVERY_FAMILY
@pytest.mark.parametrize("declared", [
    _ABSENT, None, "", [], {}, 0, False,
    [""], ["revocation", ""], ["revocation", 5], ["revocation", None], [["revocation"]],
    5, {"revocation": True}, "suspension", "Revocation", ["suspension", "message"],
], ids=["absent", "null", "empty-string", "empty-list", "empty-object", "zero", "false",
        "list-of-empty", "empty-member", "int-member", "null-member", "nested",
        "number", "object", "other-string", "other-case", "list-without-it"])
def test_a_list_that_does_not_declare_the_entry_purpose_is_refused(check, family, declared):
    with pytest.raises(StatusListError, match="status-list purpose .* != entry purpose"):
        check(_entry(family), _list(family, declared))


@pytest.mark.parametrize("declared", ["", [""], ["revocation", ""]],
                         ids=["string", "list", "member"])
def test_an_empty_entry_purpose_matches_no_empty_list_purpose(declared):
    with pytest.raises(StatusListError, match="!= entry purpose ''"):
        _check(_entry("bitstring", ""), _list("bitstring", declared))


@pytest.mark.parametrize("declared", ["x" * 100_000, ["x" * 100_000] * 1000],
                         ids=["long-string", "long-list"])
def test_the_message_is_bounded(declared):
    with pytest.raises(StatusListError) as excinfo:
        _check(_entry("bitstring"), _list("bitstring", declared))
    assert len(str(excinfo.value)) < 200


# --------------------------------------------------------------------------- #
# accepted
# --------------------------------------------------------------------------- #

@CHECKS
@EVERY_FAMILY
@pytest.mark.parametrize("bit", [True, False], ids=["set", "clear"])
@pytest.mark.parametrize("purpose", BOTH)
def test_a_multi_purpose_list_answers_each_of_its_purposes(check, family, bit, purpose):
    result = check(_entry(family, purpose), _list(family, BOTH, bit=bit))
    assert result.revoked is (bit and purpose == "revocation")
    assert result.suspended is (bit and purpose == "suspension")


@CHECKS
@EVERY_FAMILY
@pytest.mark.parametrize("declared", ["revocation", ["revocation"]],
                         ids=["string", "one-element-list"])
def test_a_single_purpose_is_accepted_in_both_spellings(check, family, declared):
    assert check(_entry(family), _list(family, declared)).revoked is True
    assert check(_entry(family), _list(family, declared, bit=False)).revoked is False


# --------------------------------------------------------------------------- #
# end to end: a signed list, the default resolvers, the pipeline
# --------------------------------------------------------------------------- #

def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _verify_signed(entry: dict, status_vc: dict, *, use_async: bool):
    key = P256SigningKey.generate(kid="issuer")
    did = "did:jwk:" + _b64(json.dumps(key.public_jwk()).encode())

    def jws(body: dict) -> str:
        head = {"alg": "ES256", "kid": f"{did}#0", "typ": "vc+jwt"}
        signing_input = f"{_b64(json.dumps(head).encode())}.{_b64(json.dumps(body).encode())}"
        return f"{signing_input}.{_b64(key.sign(signing_input.encode('ascii')))}"

    credential = jws({"iss": did, "vc": {
        "@context": [V2], "type": ["VerifiableCredential"], "issuer": did,
        "credentialSubject": {"id": "did:example:alice"}, "credentialStatus": entry}})
    served = jws({"iss": did, "vc": {**status_vc, "issuer": did}})
    policy = VerificationPolicy(require_status_issuer_binding=True)
    if not use_async:
        return verify_credential(
            credential, policy=policy,
            resolve_status_list=default_status_list_resolver(fetch=lambda url: served))

    async def fetch(url: str) -> str:
        return served
    return asyncio.run(verify_credential_async(
        credential, policy=policy,
        resolve_status_list=default_status_list_resolver_async(fetch=fetch)))


PIPELINES = pytest.mark.parametrize("use_async", [False, True], ids=["sync", "async"])


@PIPELINES
@pytest.mark.parametrize("purpose, error", [("revocation", CredentialRevoked),
                                            ("suspension", CredentialSuspended)])
def test_verify_credential_reads_a_signed_multi_purpose_list(use_async, purpose, error):
    entry = _entry("bitstring", purpose)
    with pytest.raises(error):
        _verify_signed(entry, _list("bitstring", BOTH), use_async=use_async)
    result = _verify_signed(entry, _list("bitstring", BOTH, bit=False), use_async=use_async)
    assert result.status.revoked is False and result.status.suspended is False


@PIPELINES
def test_verify_credential_refuses_a_signed_list_with_no_purpose(use_async):
    with pytest.raises(StatusListError, match="status-list purpose a NoneType != entry purpose"):
        _verify_signed(_entry("bitstring"), _list("bitstring", _ABSENT, bit=False),
                       use_async=use_async)
