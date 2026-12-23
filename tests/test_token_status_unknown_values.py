"""
tests/test_token_status_unknown_values.py — an IETF status value openvc does not know is
refused, unless the caller lists it (#406).

draft-ietf-oauth-status-list §7.1 gives a meaning to 0x00 (VALID), 0x01 (INVALID) and 0x02
(SUSPENDED), leaves 0x03 and 0x0C-0x0F to each application and reserves the rest. Until
1.40.0 the pipeline looked at `revoked` and `suspended` only, so a credential with any other
value verified and nothing said so.

Covered: every value, sync and async; the three credential formats; the four OpenID4VP lanes
and the encrypted entry point; what the opt-in does and does not accept; and the validation
of the knob, up front, on each entry point.

The new class and the new parameter are only named inside the tests, so that on a tree
without them the negatives fail as "DID NOT RAISE" and not at import.
"""
from __future__ import annotations

import asyncio
import base64
import enum
import json
from typing import Any, Callable

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

import openvc.verify
from openvc import (
    InvalidPolicy,
    VerificationError,
    VerificationPolicy,
    verify_credential,
    verify_vp_token,
)
from openvc.aio import verify_credential_async, verify_many_async
from openvc.keys import P256SigningKey
from openvc.multibase import encode_multibase
from openvc.openid4vp import OpenID4VPError, verify_encrypted_vp_response
from openvc.proof.di_jcs import EcdsaJcsProofSuite
from openvc.proof.sd_jwt import SdJwtVcProofSuite
from openvc.proof.vp_jwt import VpJwtProofSuite
from openvc.status import CredentialRevoked, CredentialSuspended, StatusResult
from openvc.status.bitstring import encode_bitstring
from openvc.status.token_status_list import (
    check_token_status,
    encode_status_list,
    new_status_list,
    set_status,
)
from openvc.verify import StatusUnavailable, verify_many

NONCE, CLIENT_ID = "n-0S6_WzA2Mj", "x509_san_dns:client.example.org"
VCT = "https://credentials.example.com/identity_credential"
V2 = "https://www.w3.org/ns/credentials/v2"
STATUS_URI = "https://status.example.com/tokens/1"
STATUS = {"status_list": {"idx": 5, "uri": STATUS_URI}}
APPLICATION_CODE = 0x03

Resolve = Callable[[str], dict]


def _did_key_p256() -> tuple[P256SigningKey, str]:
    priv = ec.generate_private_key(ec.SECP256R1())
    raw = P256SigningKey(priv, kid="_").public_key_raw(compressed=True)
    mb = encode_multibase(bytes([0x80, 0x24]) + raw)
    return P256SigningKey(priv, kid=f"did:key:{mb}#{mb}"), f"did:key:{mb}"


ISSUER, HOLDER = _did_key_p256(), _did_key_p256()


def _listed(value: int, *, bits: int = 8) -> Resolve:
    """A resolver serving a list in which the credential's entry holds *value*."""
    data = new_status_list(8, bits=bits)
    set_status(data, STATUS["status_list"]["idx"], value, bits=bits)
    claims = {"status_list": {"bits": bits, "lst": encode_status_list(bytes(data))}}
    return lambda uri: claims


def _awaitable(resolve: Any) -> Any:
    async def fetch(uri: str) -> Any:
        return resolve(uri)
    return fetch


def _accepting(*codes: int, **knobs: Any) -> VerificationPolicy:
    return VerificationPolicy(accepted_token_statuses=frozenset(codes), **knobs)


# --------------------------------------------------------------------------- #
# one credential per format, each with an IETF `status` reference
# --------------------------------------------------------------------------- #

def _w3c_body(**members: Any) -> dict:
    return {"@context": [V2], "type": ["VerifiableCredential"], "issuer": ISSUER[1],
            "credentialSubject": {"id": HOLDER[1]}, **members}


def _sd_jwt(**claims: Any) -> str:
    return SdJwtVcProofSuite().issue(
        {"iss": ISSUER[1], "sub": HOLDER[1], "status": STATUS, **claims},
        signing_key=ISSUER[0], vct=VCT, holder_jwk=HOLDER[0].public_jwk())


def _vc_jwt() -> str:
    """By hand: `VcJwtProofSuite.sign` takes a credential, and `status` is a JWT claim."""
    claims = {"iss": ISSUER[1], "sub": HOLDER[1], "vc": _w3c_body(), "status": STATUS}
    parts = ({"alg": "ES256", "typ": "JWT", "kid": ISSUER[0].kid}, claims)
    signed = ".".join(_b64url(json.dumps(part).encode()) for part in parts)
    return f"{signed}.{_b64url(ISSUER[0].sign(signed.encode()))}"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _proved(body: dict, key: P256SigningKey, **kwargs: Any) -> dict:
    return EcdsaJcsProofSuite().add_proof(
        body, signing_key=key, verification_method=key.kid, **kwargs)


CREDENTIALS = {
    "sd-jwt-vc": _sd_jwt(),
    "vc-jwt": _vc_jwt(),
    "data-integrity": _proved(_w3c_body(status=STATUS), ISSUER[0]),
}


def _outcome(verify: Callable[[], Any]) -> str:
    try:
        return f"accepted 0x{verify().status.status:02x}"
    except VerificationError as exc:
        return type(exc).__name__
    except (CredentialRevoked, CredentialSuspended) as exc:
        return type(exc).__name__


def _both(credential: Any, resolve: Any, **kwargs: Any) -> str:
    """The outcome of the sync pipeline, after checking that the async one agrees."""
    sync = _outcome(lambda: verify_credential(
        credential, resolve_status_list_token=resolve, **kwargs))
    awaited = _outcome(lambda: asyncio.run(verify_credential_async(
        credential, resolve_status_list_token=_awaitable(resolve), **kwargs)))
    assert sync == awaited
    return sync


# --------------------------------------------------------------------------- #
# the pipeline refuses it
# --------------------------------------------------------------------------- #

# (bits, value): 3 is the one spare value of a 2-bit list, the size a SUSPENDED needs
UNKNOWN = [(2, 0x03), (4, 0x03), (4, 0x0B), (4, 0x0C), (4, 0x0F), (8, 0x04), (8, 0x10),
           (8, 0xFF)]
UNKNOWN_IDS = [f"{bits}bit-0x{value:02x}" for bits, value in UNKNOWN]


@pytest.mark.parametrize("bits,value", UNKNOWN, ids=UNKNOWN_IDS)
@pytest.mark.parametrize("fmt", sorted(CREDENTIALS))
def test_a_value_openvc_does_not_know_is_refused(fmt, bits, value):
    with pytest.raises(VerificationError, match=f"0x{value:02x}") as info:
        verify_credential(
            CREDENTIALS[fmt], resolve_status_list_token=_listed(value, bits=bits))
    assert type(info.value) is openvc.verify.TokenStatusNotAccepted


@pytest.mark.parametrize("bits,value", UNKNOWN, ids=UNKNOWN_IDS)
@pytest.mark.parametrize("fmt", sorted(CREDENTIALS))
def test_a_value_openvc_does_not_know_is_refused_async(fmt, bits, value):
    with pytest.raises(VerificationError, match=f"0x{value:02x}") as info:
        asyncio.run(verify_credential_async(
            CREDENTIALS[fmt],
            resolve_status_list_token=_awaitable(_listed(value, bits=bits))))
    assert type(info.value) is openvc.verify.TokenStatusNotAccepted


def test_only_the_three_defined_values_keep_their_verdict():
    known = {0x00: "accepted 0x00", 0x01: "CredentialRevoked", 0x02: "CredentialSuspended"}
    for value in range(256):
        assert _both(CREDENTIALS["sd-jwt-vc"], _listed(value)) == known.get(
            value, "TokenStatusNotAccepted"), hex(value)


def test_the_error_is_a_pipeline_error_of_its_own():
    cls = openvc.verify.TokenStatusNotAccepted
    assert "TokenStatusNotAccepted" in openvc.verify.__all__
    assert issubclass(cls, VerificationError)
    # not "no resolver" (the list was read), and nobody said "revoked" or "suspended"
    assert not issubclass(cls, (StatusUnavailable, CredentialRevoked, CredentialSuspended))


def test_the_message_names_the_value_and_the_knob():
    with pytest.raises(VerificationError) as info:
        verify_credential(CREDENTIALS["sd-jwt-vc"], resolve_status_list_token=_listed(0x0D))
    assert "0x0d" in str(info.value) and "accepted_token_statuses" in str(info.value)


def test_a_valid_w3c_status_does_not_cover_for_it():
    """A credential may declare both conventions, and the result carries the W3C one."""
    entry = {"id": "https://status.example.com/1#5", "type": "BitstringStatusListEntry",
             "statusPurpose": "revocation", "statusListIndex": "5",
             "statusListCredential": "https://status.example.com/1"}
    credential = _proved(_w3c_body(status=STATUS, credentialStatus=entry), ISSUER[0])
    w3c_list = {
        "id": "https://status.example.com/1", "issuer": ISSUER[1],
        "type": ["VerifiableCredential", "BitstringStatusListCredential"],
        "credentialSubject": {"type": "BitstringStatusList", "statusPurpose": "revocation",
                              "encodedList": encode_bitstring(bytes(32))}}

    def sync(value: int, **kwargs: Any) -> Any:
        return verify_credential(credential, resolve_status_list=lambda uri: w3c_list,
                                 resolve_status_list_token=_listed(value), **kwargs)

    def awaited(value: int, **kwargs: Any) -> Any:
        return asyncio.run(verify_credential_async(
            credential, resolve_status_list=_awaitable(lambda uri: w3c_list),
            resolve_status_list_token=_awaitable(_listed(value)), **kwargs))

    for verify in (sync, awaited):
        assert verify(0x00).status.revoked is False
        with pytest.raises(VerificationError, match="0x03"):
            verify(APPLICATION_CODE)
        # ... which is also why a listed value does not show on the result here, as documented
        listed = verify(APPLICATION_CODE, policy=_accepting(APPLICATION_CODE))
        assert type(listed.status) is StatusResult


def test_in_a_batch_only_that_credential_fails():
    other = SdJwtVcProofSuite().issue(
        {"iss": ISSUER[1]}, signing_key=ISSUER[0], vct=VCT)          # declares no status
    batch = [other, CREDENTIALS["sd-jwt-vc"], other]
    resolve = _listed(APPLICATION_CODE)
    outcomes = [
        verify_many(batch, resolve_status_list_token=resolve),
        asyncio.run(verify_many_async(batch, resolve_status_list_token=_awaitable(resolve)))]
    for results in outcomes:
        assert [r.ok for r in results] == [True, False, True]
        assert type(results[1].error) is openvc.verify.TokenStatusNotAccepted


# --------------------------------------------------------------------------- #
# the opt-in, and what it does not accept
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("fmt", sorted(CREDENTIALS))
def test_a_listed_value_verifies_and_the_result_reports_it(fmt):
    policy = _accepting(APPLICATION_CODE)
    resolve = _listed(APPLICATION_CODE)
    result = verify_credential(
        CREDENTIALS[fmt], policy=policy, resolve_status_list_token=resolve)
    assert result.status.status == APPLICATION_CODE
    assert result.status.revoked is False and result.status.suspended is False
    assert _both(CREDENTIALS[fmt], resolve, policy=policy) == "accepted 0x03"


def test_only_the_listed_values_are_accepted():
    policy = _accepting(0x03, 0x0F, 0xFF)
    known = {0x00: "accepted 0x00", 0x01: "CredentialRevoked", 0x02: "CredentialSuspended",
             0x03: "accepted 0x03", 0x0F: "accepted 0x0f", 0xFF: "accepted 0xff"}
    for value in range(256):
        assert _both(CREDENTIALS["sd-jwt-vc"], _listed(value), policy=policy) == known.get(
            value, "TokenStatusNotAccepted"), hex(value)


def test_waiving_a_revocation_waives_that_value_only():
    policy = VerificationPolicy(require_not_revoked=False)
    outcomes = {value: _both(CREDENTIALS["sd-jwt-vc"], _listed(value), policy=policy)
                for value in (0x00, 0x01, 0x02, 0x03)}
    assert outcomes == {0x00: "accepted 0x00", 0x01: "accepted 0x01",
                        0x02: "CredentialSuspended", 0x03: "TokenStatusNotAccepted"}


def test_a_resolver_is_what_switches_the_check_on():
    """`require_status=False` skips a status nobody can resolve. One that was resolved is
    held to the same rule, as a revocation is."""
    policy = VerificationPolicy(require_status=False)
    assert verify_credential(CREDENTIALS["sd-jwt-vc"], policy=policy).status is None
    assert _both(CREDENTIALS["sd-jwt-vc"], _listed(APPLICATION_CODE),
                 policy=policy) == "TokenStatusNotAccepted"


def test_the_low_level_check_still_reports_and_refuses_nothing():
    result = check_token_status(
        {"status": STATUS}, resolve_status_list_token=_listed(APPLICATION_CODE))
    assert (result.status, result.revoked, result.suspended) == (APPLICATION_CODE, False, False)


def test_a_schema_credential_does_not_inherit_the_listed_values():
    """The codes belong to the issuer of the credential, not to whoever signed its schema."""
    pytest.importorskip("jsonschema")
    from openvc.aio import verify_credential_async
    from openvc.schema import SchemaResolutionError

    url = "https://schemas.example.com/any.json"
    schema_vc = _proved({
        **_w3c_body(id=url, status=STATUS),
        "type": ["VerifiableCredential", "JsonSchemaCredential"],
        "credentialSubject": {"id": url, "type": "JsonSchema", "jsonSchema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object"}},
    }, ISSUER[0])
    outer = _proved(
        _w3c_body(credentialSchema={"id": url, "type": "JsonSchemaCredential"}), ISSUER[0])

    def fetch(_url: str) -> bytes:
        return json.dumps(schema_vc).encode()

    def sync(value: int) -> Any:
        return verify_credential(
            outer, policy=_accepting(APPLICATION_CODE), resolve_credential_schema=fetch,
            resolve_status_list_token=_listed(value))

    def awaited(value: int) -> Any:
        return asyncio.run(verify_credential_async(
            outer, policy=_accepting(APPLICATION_CODE),
            resolve_credential_schema=_awaitable(fetch),
            resolve_status_list_token=_awaitable(_listed(value))))

    for verify in (sync, awaited):
        assert verify(0x00).schema.validated is True
        with pytest.raises(SchemaResolutionError) as info:
            verify(APPLICATION_CODE)
        assert type(info.value.__cause__) is openvc.verify.TokenStatusNotAccepted


# --------------------------------------------------------------------------- #
# OpenID4VP: each lane builds its own policy, so each is checked on its own
# --------------------------------------------------------------------------- #

def _ldp_vp(credential: Any) -> dict:
    return _proved(
        {"@context": [V2], "type": ["VerifiablePresentation"],
         "verifiableCredential": [credential]},
        HOLDER[0], proof_purpose="authentication", challenge=NONCE, domain=CLIENT_ID)


def _vp_jwt(credential: Any) -> str:
    return VpJwtProofSuite().sign(
        [credential], holder_key=HOLDER[0], audience=CLIENT_ID, nonce=NONCE)


def _sd_jwt_kb(credential: Any) -> str:
    return SdJwtVcProofSuite().create_presentation(
        credential, holder_key=HOLDER[0], audience=CLIENT_ID, nonce=NONCE)


def _bare(credential: Any) -> Any:
    return credential


BARE = {"require_cryptographic_holder_binding": False}
# lane -> (DCQL format, its credential, who presents it, what its query adds). A presentation is
# built when a test uses it: its KB-JWT is good for 300 s, less than a slow run of the suite.
LANES: dict[str, tuple[str, str, Callable[[Any], Any], dict]] = {
    "dc+sd-jwt": ("dc+sd-jwt", "sd-jwt-vc", _sd_jwt_kb, {}),
    "jwt_vc_json": ("jwt_vc_json", "vc-jwt", _vp_jwt, {}),
    "ldp_vc": ("ldp_vc", "data-integrity", _ldp_vp, {}),
    "jwt_vc_json, bare": ("jwt_vc_json", "vc-jwt", _bare, BARE),
    "ldp_vc, bare": ("ldp_vc", "data-integrity", _bare, BARE),
}


def _present(lane: str, value: int, *, encrypted: bool = False, **kwargs: Any) -> Any:
    """The credential result of *lane*, whose status list holds *value*."""
    fmt, credential, present, extra = LANES[lane]
    presentation = present(CREDENTIALS[credential])
    common = dict(
        dcql_query={"credentials": [{"id": "q", "format": fmt, **extra}]},
        nonce=NONCE, client_id=CLIENT_ID, resolve_status_list_token=_listed(value), **kwargs)
    if encrypted:                                # the test replaces the decryption
        result = verify_encrypted_vp_response(
            json.dumps({"vp_token": {"q": [presentation]}}), key=None, **common)
    else:
        result = verify_vp_token({"q": [presentation]}, **common)
    return result.for_query("q")[0].credentials[0]


@pytest.fixture
def no_jwe(monkeypatch):
    """`verify_encrypted_vp_response` with the decryption out of the way: what is tested is
    the arguments it hands over. Returns the responses it was asked to decrypt."""
    asked: list[str] = []

    def decrypt(response: str, *, key: Any) -> bytes:
        asked.append(response)
        return response.encode()

    monkeypatch.setattr("openvc.jwe.decrypt_compact", decrypt)
    return asked


@pytest.mark.parametrize("encrypted", [False, True], ids=["plain", "encrypted"])
@pytest.mark.parametrize("lane", sorted(LANES))
def test_a_presentation_with_such_a_credential_is_refused(lane, encrypted, no_jwe):
    assert _present(lane, 0x00, encrypted=encrypted).status.status == 0x00
    with pytest.raises(VerificationError, match="0x03") as info:
        _present(lane, APPLICATION_CODE, encrypted=encrypted)
    assert type(info.value) is openvc.verify.TokenStatusNotAccepted


@pytest.mark.parametrize("encrypted", [False, True], ids=["plain", "encrypted"])
@pytest.mark.parametrize("lane", sorted(LANES))
def test_the_listed_values_reach_every_lane(lane, encrypted, no_jwe):
    listed = {"accepted_token_statuses": frozenset({APPLICATION_CODE})}
    credential = _present(lane, APPLICATION_CODE, encrypted=encrypted, **listed)
    assert credential.status.status == APPLICATION_CODE
    with pytest.raises(VerificationError, match="0x0c"):
        _present(lane, 0x0C, encrypted=encrypted, **listed)


# --------------------------------------------------------------------------- #
# the knob is validated once, up front
# --------------------------------------------------------------------------- #

class Code(enum.IntEnum):
    RENEWAL_DUE = 0x0C


BAD = [None, True, 3, "3", "\x03", b"\x03", {3}, [3], (3,), {3: "due"},
       frozenset({None}), frozenset({"3"}), frozenset({3.0}), frozenset({True}),
       frozenset({-1}), frozenset({0x00}), frozenset({0x01}), frozenset({0x02}),
       frozenset({0x03, 0x01}), frozenset({0x100}), frozenset({10 ** 5000})]
BAD_IDS = [f"{n}-{type(value).__name__}" for n, value in enumerate(BAD)]


@pytest.mark.parametrize("bad", BAD, ids=BAD_IDS)
def test_the_policy_refuses_anything_else(bad):
    with pytest.raises(InvalidPolicy, match="accepted_token_statuses"):
        VerificationPolicy(accepted_token_statuses=bad)


@pytest.mark.parametrize("bad", BAD, ids=BAD_IDS)
def test_the_presentation_entry_points_refuse_it_before_reading_the_response(bad, no_jwe):
    query = {"credentials": [{"id": "q", "format": "dc+sd-jwt"}]}
    for verify in (lambda **kw: verify_vp_token("not JSON", **kw),
                   lambda **kw: verify_encrypted_vp_response("not a JWE", key=None, **kw)):
        with pytest.raises(OpenID4VPError, match="accepted_token_statuses"):
            verify(dcql_query=query, nonce=NONCE, client_id=CLIENT_ID,
                   accepted_token_statuses=bad)
    assert no_jwe == []


def test_every_value_past_suspended_can_be_listed():
    policy = _accepting(*range(0x03, 0x100))
    for value in (0x03, 0x04, 0x0B, 0x0C, 0x0F, 0x10, 0xFF):
        assert _both(CREDENTIALS["sd-jwt-vc"], _listed(value),
                     policy=policy) == f"accepted 0x{value:02x}"


def test_an_enum_of_application_codes_works():
    policy = VerificationPolicy(accepted_token_statuses=frozenset({Code.RENEWAL_DUE}))
    assert _both(CREDENTIALS["sd-jwt-vc"], _listed(0x0C), policy=policy) == "accepted 0x0c"
    assert _both(CREDENTIALS["sd-jwt-vc"], _listed(0x0D),
                 policy=policy) == "TokenStatusNotAccepted"
    hash(policy)                                          # still usable as a dict key


def test_an_int_subclass_counts_as_the_number_it_holds():
    class Misleading(int):
        """0x0C to a reader, equal to anything and hashed as 0x0D."""
        def __eq__(self, other: object) -> bool:
            return True

        def __hash__(self) -> int:
            return 0x0D

    policy = VerificationPolicy(accepted_token_statuses=frozenset({Misleading(0x0C)}))
    assert _both(CREDENTIALS["sd-jwt-vc"], _listed(0x0C), policy=policy) == "accepted 0x0c"
    assert _both(CREDENTIALS["sd-jwt-vc"], _listed(0x0D),
                 policy=policy) == "TokenStatusNotAccepted"
