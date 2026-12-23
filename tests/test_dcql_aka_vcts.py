"""
tests/test_dcql_aka_vcts.py — DCQL ``meta.vct_values`` matches the types in ``aka_vcts`` (#127).

draft-ietf-oauth-sd-jwt-vc-28 §2.2.2.2: a credential is of the type its ``vct`` names and of
every type its issuer lists in ``aka_vcts``, and a Verifier treats it as each of them.
OpenID4VP 1.0 §B.3.5 lets a wallet answer a query for a type with a credential of a type that
inherits from it. ``verify_vp_token`` compared the requested ``vct_values`` with ``vct`` alone,
so a regional PID that lists the general PID type was refused.

What has to stay as it was, each with a test here:

* a type the token does not list is refused, also when Type Metadata would reach it through
  ``extends`` (§2.2.2.2: such a type is not to be assumed);
* an ``aka_vcts`` that arrives in a Disclosure, whole or by element, never counts;
* ``expected_vct`` is an exact pin of ``vct``;
* a W3C credential secured as SD-JWT does not answer a ``dc+sd-jwt`` query by carrying one;
* ``raw.vct`` is the credential's own type, not the one that was asked for.

``test_control_*`` pass before the change and after it. Tokens are signed by hand, because
``SdJwtVcProofSuite.issue`` refuses to make ``aka_vcts`` disclosable; the issuer is a
``did:jwk``, resolved offline.
"""
from __future__ import annotations

import base64
import json
import secrets

import pytest

from openvc import VerificationPolicy, verify_credential, verify_vp_token
from openvc.keys import P256SigningKey
from openvc.openid4vp import VpTokenMalformed
from openvc.proof.errors import ClaimsInvalid
from openvc.proof.sd_jwt import (
    SdJwtError,
    SdJwtVcProofSuite,
    disclosure_digest,
    make_array_disclosure,
    make_object_disclosure,
)
from openvc.type_metadata import validate_type_metadata

NONCE = "n-0S6_WzA2Mj"
CLIENT_ID = "x509_san_dns:verifier.example"
GENERAL = "urn:example:pid"
REGIONAL = "urn:example:pid:regional:1"
OTHER = "urn:example:diploma"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


KEY = P256SigningKey.generate(kid="k")
DID = "did:jwk:" + _b64(json.dumps(KEY.public_jwk()).encode())
HOLDER = P256SigningKey.generate(kid="holder")


def _salt() -> str:
    return _b64(secrets.token_bytes(16))


def _present(claims, *, typ="dc+sd-jwt", disclosures=()):
    """A presentation bound to this exchange, over exactly *claims* and *disclosures*."""
    header = {"alg": "ES256", "typ": typ, "kid": f"{DID}#0"}
    body = {"iss": DID, "cnf": {"jwk": HOLDER.public_jwk()}, "_sd_alg": "sha-256", **claims}
    signed = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(body).encode())}"
    jws = f"{signed}.{_b64(KEY.sign(signed.encode('ascii')))}"
    return SdJwtVcProofSuite().create_presentation(
        jws + "~" + "".join(d + "~" for d in disclosures),
        holder_key=HOLDER, audience=CLIENT_ID, nonce=NONCE)


def _answer(presentation, *vct_values):
    query = {"credentials": [{"id": "pid", "format": "dc+sd-jwt",
                              "meta": {"vct_values": list(vct_values)}}]}
    result = verify_vp_token({"pid": [presentation]}, dcql_query=query,
                             nonce=NONCE, client_id=CLIENT_ID)
    (answer,) = result.for_query("pid")
    return answer


def _regional(*aka):
    return {"vct": REGIONAL, "aka_vcts": list(aka)}


# --------------------------------------------------------------------------- #
# a type listed in aka_vcts answers the query
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("aka, requested", [
    ([GENERAL], [GENERAL]),
    ([OTHER, GENERAL], [GENERAL]),
    ([GENERAL, OTHER], [GENERAL]),
    ([GENERAL], [OTHER, GENERAL]),
], ids=["only", "listed-last", "listed-first", "second-alternative"])
def test_a_type_in_aka_vcts_answers_the_query(aka, requested):
    answer = _answer(_present(_regional(*aka)), *requested)
    assert answer.credentials[0].key_bound is True


def test_the_result_names_the_credential_s_own_type():
    # raw.vct may be a type the query did not name: a caller that looks the issuer up by type
    # has to use the type it asked for, which is in aka_vcts.
    raw = _answer(_present(_regional(GENERAL)), GENERAL).raw
    assert raw.vct == REGIONAL
    assert raw.claims["aka_vcts"] == [GENERAL]


def test_control_vct_itself_still_answers():
    assert _answer(_present(_regional(GENERAL)), REGIONAL).raw.vct == REGIONAL
    assert _answer(_present({"vct": REGIONAL}), REGIONAL).raw.vct == REGIONAL


# --------------------------------------------------------------------------- #
# what does not
# --------------------------------------------------------------------------- #

def test_control_neither_vct_nor_aka_vcts_is_requested():
    with pytest.raises(ClaimsInvalid, match=r"Credential Query 'pid'.*vct") as info:
        _answer(_present(_regional(GENERAL)), OTHER)
    assert type(info.value) is ClaimsInvalid


@pytest.mark.parametrize("near", [
    GENERAL.upper(), GENERAL + "/", GENERAL + " ", GENERAL[:-1], GENERAL + ":1",
], ids=["case", "slash", "space", "prefix", "longer"])
def test_control_types_are_compared_exactly(near):
    # §2.2.2.2: aka_vcts holds case-sensitive strings. No prefix or normalised match.
    with pytest.raises(ClaimsInvalid):
        _answer(_present(_regional(near)), GENERAL)


def test_control_a_type_the_token_does_not_list_is_refused_whatever_extends_says():
    documents = {
        REGIONAL: {"vct": REGIONAL, "extends": GENERAL},
        GENERAL: {"vct": GENERAL},
    }
    chain = validate_type_metadata(
        {"vct": REGIONAL}, vct=REGIONAL,
        resolve=lambda url: json.dumps(documents[url]).encode()).documents
    assert [d["vct"] for d in chain] == [REGIONAL, GENERAL]     # reached through extends …
    with pytest.raises(ClaimsInvalid, match="vct"):             # … and still not listed
        _answer(_present({"vct": REGIONAL}), GENERAL)
    with pytest.raises(ClaimsInvalid, match="vct"):
        _answer(_present(_regional(OTHER)), GENERAL)


def test_control_only_the_top_level_claim_is_read():
    nested = {"vct": REGIONAL, "address": {"aka_vcts": [GENERAL]}, "aka_vcts": None}
    with pytest.raises(ClaimsInvalid, match="vct"):
        _answer(_present(nested), GENERAL)


# --------------------------------------------------------------------------- #
# an aka_vcts that arrives in a Disclosure never counts
# --------------------------------------------------------------------------- #

def _whole_claim_disclosable():
    disclosure = make_object_disclosure(_salt(), "aka_vcts", [GENERAL])
    return {"vct": REGIONAL, "_sd": [disclosure_digest(disclosure)]}, disclosure


def _element_disclosable():
    disclosure = make_array_disclosure(_salt(), GENERAL)
    return {"vct": REGIONAL,
            "aka_vcts": [OTHER, {"...": disclosure_digest(disclosure)}]}, disclosure


SHAPES = pytest.mark.parametrize("mint", [_whole_claim_disclosable, _element_disclosable],
                                 ids=["whole-claim", "one-element"])


@SHAPES
def test_control_a_disclosed_aka_vcts_is_refused(mint):
    claims, disclosure = mint()
    with pytest.raises(SdJwtError, match="'aka_vcts' is selectively disclosed") as info:
        _answer(_present(claims, disclosures=[disclosure]), GENERAL)
    assert type(info.value) is SdJwtError


@SHAPES
def test_control_a_withheld_aka_vcts_does_not_count(mint):
    claims, _ = mint()
    with pytest.raises(ClaimsInvalid, match="vct_values") as info:
        _answer(_present(claims), GENERAL)
    assert type(info.value) is ClaimsInvalid


# --------------------------------------------------------------------------- #
# the neighbours of the check
# --------------------------------------------------------------------------- #

def test_control_expected_vct_stays_an_exact_pin():
    policy = VerificationPolicy(expected_vct=GENERAL, audience=CLIENT_ID, nonce=NONCE)
    with pytest.raises(ClaimsInvalid, match="!= expected"):
        verify_credential(_present(_regional(GENERAL)), policy=policy)


def test_control_a_w3c_credential_does_not_answer_by_carrying_aka_vcts():
    vcdm = {"@context": ["https://www.w3.org/ns/credentials/v2"],
            "type": ["VerifiableCredential"], "issuer": DID,
            "credentialSubject": {"id": "did:example:alice"}, "aka_vcts": [GENERAL]}
    with pytest.raises(VpTokenMalformed, match="must be an IETF SD-JWT VC"):
        _answer(_present(vcdm, typ="vc+sd-jwt"), GENERAL)


@pytest.mark.parametrize("aka", [[], [GENERAL, 1], [GENERAL, ""], GENERAL, {GENERAL: 1},
                                 [REGIONAL, GENERAL]],
                         ids=["empty", "non-string", "empty-string", "string", "object",
                              "repeats-vct"])
def test_control_a_malformed_aka_vcts_is_refused_before_it_can_match(aka):
    with pytest.raises(ClaimsInvalid, match="aka_vcts must"):
        _answer(_present({"vct": REGIONAL, "aka_vcts": aka}), GENERAL)
