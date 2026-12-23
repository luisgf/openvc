"""
tests/test_dcql_claims_not_matched.py — `verify_vp_token` does not match the claims a DCQL
query asks for, and the docs say so (#404).

OpenID4VP 1.0 §8.6 has the Verifier check that a credential meets the query. openvc leaves
that check to the caller for `claims`, its `values`, `claim_sets` and `trusted_authorities`,
which until 1.39.1 no page or docstring mentioned. Two halves, so they cannot drift apart:

- the behaviour the docs describe, on the three JSON formats (`mso_mdoc`, whose builder
  lives there, is in ``test_mdoc.py``);
- the docs that describe it: the docstring of ``verify_vp_token``, ``Presentations.md``
  and the out-of-scope lists.

Matching the claims is #485. Whoever does it will see the first half fail, and has to change
the second.
"""
from __future__ import annotations

import base64
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from openvc import verify_vp_token
from openvc.keys import P256SigningKey
from openvc.multibase import encode_multibase
from openvc.openid4vp import verify_encrypted_vp_response
from openvc.proof.di_jcs import EcdsaJcsProofSuite
from openvc.proof.sd_jwt import SdJwtVcProofSuite
from openvc.proof.vc_jwt import VcJwtProofSuite
from openvc.proof.vp_jwt import VpJwtProofSuite

NONCE, CLIENT_ID = "n-0S6_WzA2Mj", "x509_san_dns:client.example.org"
VCT = "https://credentials.example.com/identity_credential"
V2 = "https://www.w3.org/ns/credentials/v2"
ROOT = Path(__file__).parent.parent

UNREAD = ("claims", "values", "claim_sets", "trusted_authorities")


def _did_key_p256() -> tuple[P256SigningKey, str]:
    priv = ec.generate_private_key(ec.SECP256R1())
    raw = P256SigningKey(priv, kid="_").public_key_raw(compressed=True)
    mb = encode_multibase(bytes([0x80, 0x24]) + raw)
    return P256SigningKey(priv, kid=f"did:key:{mb}#{mb}"), f"did:key:{mb}"


ISSUER, HOLDER = _did_key_p256(), _did_key_p256()


# --------------------------------------------------------------------------- #
# one presentation per JSON format, all with age_over_18 = false and no family_name
# --------------------------------------------------------------------------- #

def _sd_jwt(*, withhold: bool = False) -> str:
    suite = SdJwtVcProofSuite()
    issued = suite.issue({"iss": ISSUER[1], "age_over_18": False}, signing_key=ISSUER[0],
                         vct=VCT, disclosable=["age_over_18"], holder_jwk=HOLDER[0].public_jwk())
    if withhold:                                           # the issuer JWT, no disclosure
        issued = issued.split("~")[0] + "~"
    return suite.create_presentation(
        issued, holder_key=HOLDER[0], audience=CLIENT_ID, nonce=NONCE)


def _w3c_credential() -> dict:
    return {"@context": [V2], "type": ["VerifiableCredential"], "issuer": ISSUER[1],
            "credentialSubject": {"id": HOLDER[1], "age_over_18": False}}


def _vp_jwt() -> str:
    vc = VcJwtProofSuite().sign(_w3c_credential(), signing_key=ISSUER[0])
    return VpJwtProofSuite().sign([vc], holder_key=HOLDER[0], audience=CLIENT_ID, nonce=NONCE)


def _ldp_vp() -> dict:
    suite = EcdsaJcsProofSuite()
    vc = suite.add_proof(
        _w3c_credential(), signing_key=ISSUER[0], verification_method=ISSUER[0].kid)
    return suite.add_proof(
        {"@context": [V2], "type": ["VerifiablePresentation"], "verifiableCredential": [vc]},
        signing_key=HOLDER[0], verification_method=HOLDER[0].kid,
        proof_purpose="authentication", challenge=NONCE, domain=CLIENT_ID)


# format -> (how to build the presentation, where its credential keeps the claims). Built when a
# test uses it: a KB-JWT is good for 300 s, less than a slow run of the suite.
LANES: dict[str, tuple[Callable[[], Any], list[str]]] = {
    "dc+sd-jwt": (_sd_jwt, []),
    "jwt_vc_json": (_vp_jwt, ["credentialSubject"]),
    "ldp_vc": (_ldp_vp, ["credentialSubject"]),
}


def _verify(fmt: str, presentation: Any, members: dict) -> Any:
    query = {"credentials": [{"id": "q", "format": fmt, **members}]}
    result = verify_vp_token(
        {"q": [presentation]}, dcql_query=query, nonce=NONCE, client_id=CLIENT_ID)
    (answer,) = result.for_query("q")
    return answer


def _unmet(root: list[str]) -> dict[str, dict]:
    age = {"id": "age", "path": [*root, "age_over_18"], "values": [True]}
    name = {"id": "name", "path": [*root, "family_name"]}
    return {
        "another value": {"claims": [age]},
        "a claim that is absent": {"claims": [name]},
        "no combination met": {"claims": [age, name], "claim_sets": [["age"], ["name"]]},
        "another authority": {"trusted_authorities": [
            {"type": "aki", "values": ["s9tIpPmhxdiuNkHMEWNpYim8S8Y"]}]},
    }


# --------------------------------------------------------------------------- #
# the behaviour the docs describe
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("case", sorted(_unmet([])))
@pytest.mark.parametrize("fmt", sorted(LANES))
def test_a_presentation_that_does_not_meet_the_query_verifies(fmt, case):
    build, root = LANES[fmt]
    answer = _verify(fmt, build(), _unmet(root)[case])
    # ... and the caller finds what it says where the docs send them
    claims = answer.credentials[0].credential
    for key in root:
        claims = claims[key]
    assert claims["age_over_18"] is False and "family_name" not in claims
    assert answer.credentials[0].issuer == ISSUER[1]


def test_a_requested_claim_the_wallet_withholds_verifies():
    answer = _verify("dc+sd-jwt", _sd_jwt(withhold=True), _unmet([])["another value"])
    assert "age_over_18" not in answer.credentials[0].credential


@pytest.mark.parametrize("junk", ["junk", 7, None, [], {}, [None], [[]]], ids=repr)
@pytest.mark.parametrize("member", ["claims", "claim_sets", "trusted_authorities"])
@pytest.mark.parametrize("fmt", sorted(LANES))
def test_the_members_are_not_checked_for_shape(fmt, member, junk):
    assert _verify(fmt, LANES[fmt][0](), {member: junk}).query_id == "q"


# --------------------------------------------------------------------------- #
# the docs that describe it
# --------------------------------------------------------------------------- #

def _section(page: str, heading: str) -> str:
    """The text under *heading*, up to the next heading of the same or a higher level."""
    text = (ROOT / page).read_text(encoding="utf-8")
    level = len(heading) - len(heading.lstrip("#"))
    start = text.index(f"\n{heading}\n") + len(heading) + 2
    end = re.search(rf"^#{{1,{level}}} ", text[start:], re.M)
    return text[start:start + end.start()] if end else text[start:]


def _paragraph(text: str, opening: str) -> str:
    """The docstring paragraph that starts with *opening*."""
    start = text.index(opening)
    return text[start:].split("\n\n", 1)[0]


@pytest.mark.parametrize("member", UNREAD)
def test_the_docstring_says_the_member_is_not_matched(member):
    paragraph = _paragraph(
        verify_vp_token.__doc__ or "", "**The claims and the issuer are not matched")
    assert f"``{member}``" in paragraph
    for where in ("credentials[i].credential", "elements(namespace)", "§8.6", "§14.9"):
        assert where in paragraph


@pytest.mark.parametrize("member", UNREAD)
def test_the_presentations_page_says_the_member_is_not_matched(member):
    section = _section("wiki/Presentations.md", "### Claims and issuer trust: yours to check")
    assert f"`{member}`" in section
    for where in ("credentials[i].credential", "elements(namespace)", "§8.6", "§14.9"):
        assert where in section


def test_the_out_of_scope_lists_name_it():
    for page, heading in (("wiki/Security-Model.md", "## Out of scope"),
                          ("docs/audit/threat-model.md", "## 10. Out of scope")):
        items = _section(page, heading).split("\n- ")
        (item,) = [text for text in items if "claims" in text and "DCQL" in text]
        assert "`verify_vp_token`" in item, page


def test_the_encrypted_entry_point_points_at_verify_vp_token():
    """HAIP callers read the other docstring: it has to send them to this one."""
    assert "verify_vp_token" in (verify_encrypted_vp_response.__doc__ or "")


def test_the_sd_jwt_builder_really_withholds():
    kept, withheld = (p.split("~") for p in (_sd_jwt(), _sd_jwt(withhold=True)))
    assert len(kept) == 3 and len(withheld) == 2           # issuer JWT, disclosure, KB-JWT
    disclosed = json.loads(base64.urlsafe_b64decode(kept[1] + "=" * (-len(kept[1]) % 4)))
    assert disclosed[1:] == ["age_over_18", False]
