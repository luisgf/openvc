"""
tests/test_type_metadata_presentation.py — the claim rules of Type Metadata on a presentation
(draft-ietf-oauth-sd-jwt-vc-28 §5.6, §5.6.1.2, §5.6.4).

A holder may leave a claim out, so the claims a verifier sees do not say whether the issuer
included it, whether it could be withheld, or where an array element was. ``verify()`` now
records that (``VerifiedSdJwt.provenance``) and ``validate_type_metadata`` uses it when it is
given the ``VerifiedSdJwt`` and not a dict of claims. Four verdicts change on that call:

* **E1.** A withheld mandatory claim was refused as missing. It is accepted, and reported in
  ``unconfirmed_mandatory``. With nothing undisclosed at that level it is still refused.
* **E2.** A mandatory claim missing from only some elements of an array was accepted.
* **E3.** ``sd`` was not checked.
* **E4.** An index was a position in the disclosed array, not in the one the issuer signed.

A dict of claims cannot support any of them, and its verdicts are pinned unchanged.

Helpers are self-contained (tests/ is not a package — no cross-import).
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import pickle
import secrets
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from hypothesis import HealthCheck, event, given, settings
from hypothesis import strategies as st

import openvc.proof.sd_jwt as sd_jwt_module
from openvc import VerificationPolicy, verify_credential
from openvc.keys import P256SigningKey
from openvc.proof.sd_jwt import (
    SdJwtError,
    SdJwtVcProofSuite,
    SdProvenance,
    VerifiedSdJwt,
    disclosure_digest,
    make_array_disclosure,
    make_object_disclosure,
)
from openvc.type_metadata import (
    TypeMetadataClaimsInvalid,
    TypeMetadataError,
    TypeMetadataMismatch,
    TypeMetadataResolutionError,
    TypeMetadataResult,
    validate_type_metadata,
)

VCT = "https://type.example/pid"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_PRIV = ec.generate_private_key(ec.SECP256R1())
DID = "did:jwk:" + _b64(json.dumps(P256SigningKey(_PRIV, kid="x").public_jwk()).encode())
KEY = P256SigningKey(_PRIV, kid=f"{DID}#0")
SUITE = SdJwtVcProofSuite()


# --------------------------------------------------------------------------- #
# a credential written down with its marks, issued and presented
# --------------------------------------------------------------------------- #

class SD:
    """A claim value or an array element that the issuer puts in a Disclosure of its own. The
    holder presents that Disclosure, unless *hidden*."""

    def __init__(self, value: Any, hidden: bool = False) -> None:
        self.value, self.hidden = value, hidden

    def __repr__(self) -> str:
        return f"{'hid' if self.hidden else 'SD'}({self.value!r})"


def hid(value: Any) -> SD:
    return SD(value, hidden=True)


class _Decoy:
    def __repr__(self) -> str:
        return "DECOY"


# A digest with no claim behind it (RFC 9901 §4.2.5): an array element, or a key of an object.
DECOY = _Decoy()


def _seal(node: Any, shown: list[str] | None) -> Any:
    """*node* as the issuer signs it, digests in place of the marks. The Disclosures the holder
    presents go to *shown*; it is None inside a withheld one, where nothing can be presented."""
    def disclose(encode, mark: SD, *name: str) -> str:
        mine = None if mark.hidden else shown
        disclosure = encode(secrets.token_hex(8), *name, _seal(mark.value, mine))
        if mine is not None:
            mine.append(disclosure)
        return disclosure_digest(disclosure)

    if isinstance(node, dict):
        body: dict[str, Any] = {}
        digests = []
        for name, value in node.items():
            if name is DECOY:
                digests.append(disclosure_digest(secrets.token_hex(8)))
            elif isinstance(value, SD):
                digests.append(disclose(make_object_disclosure, value, name))
            else:
                body[name] = _seal(value, shown)
        return {**body, "_sd": digests} if digests else body
    if isinstance(node, list):
        return [{"...": disclosure_digest(secrets.token_hex(8))} if element is DECOY
                else {"...": disclose(make_array_disclosure, element)} if isinstance(element, SD)
                else _seal(element, shown) for element in node]
    return node


def _token(claims: dict[Any, Any], *, typ: str = "dc+sd-jwt", vct: str | None = VCT) -> str:
    shown: list[str] = []
    body = _seal({"iss": DID, **({"vct": vct} if vct else {}), **claims}, shown)
    header = {"alg": KEY.alg, "typ": typ, "kid": KEY.kid}
    signed = f"{_b64(json.dumps(header).encode())}.{_b64(json.dumps(body).encode())}"
    return "~".join([f"{signed}.{_b64(KEY.sign(signed.encode('ascii')))}", *shown, ""])


def _present(claims: dict[Any, Any], **kwargs: Any) -> VerifiedSdJwt:
    return SUITE.verify(_token(claims, **kwargs), public_key_jwk=KEY.public_jwk())


def _validate(credential: Any, *claims: dict[str, Any], **kwargs: Any) -> TypeMetadataResult:
    document = json.dumps({"vct": VCT, "claims": list(claims)}).encode()
    return validate_type_metadata(credential, resolve={VCT: document}.__getitem__, **kwargs)


ACCEPTED, REPORTED, REFUSED = "accepted", "accepted, reported", "refused"


def _verdict(credential: Any, *claims: dict[str, Any], **kwargs: Any) -> str:
    try:
        reported = _validate(credential, *claims, **kwargs).unconfirmed_mandatory
    except TypeMetadataClaimsInvalid:
        return REFUSED
    if not reported:
        return ACCEPTED
    assert set(reported) <= {tuple(c["path"]) for c in claims if c.get("mandatory")}
    return REPORTED


# --------------------------------------------------------------------------- #
# §5.6: one row for each thing that can be true of a claim
# --------------------------------------------------------------------------- #

# What the claim's metadata asks, in the order of the columns below.
RULES = [
    {"mandatory": True},
    {"sd": "always"},
    {"sd": "never"},
    {"mandatory": True, "sd": "always"},
    {"mandatory": True, "sd": "never"},
]
A, R, X = ACCEPTED, REPORTED, REFUSED

TABLE = [
    #                                          mandatory  always  never  m+always  m+never
    # the claim is there
    ("in the clear", {"x": 1}, ["x"],                      (A, X, A, X, A)),
    ("a null in the clear", {"x": None}, ["x"],            (A, X, A, X, A)),
    ("a Disclosure", {"x": SD(1)}, ["x"],                  (A, A, X, A, X)),
    ("in the clear inside a Disclosure",
     {"o": SD({"x": 1})}, ["o", "x"],                      (A, X, A, X, A)),
    ("a Disclosure inside a Disclosure",
     {"o": SD({"x": SD(1)})}, ["o", "x"],                  (A, A, X, A, X)),
    # it is not there
    ("withheld", {"x": hid(1)}, ["x"],                     (R, A, A, R, X)),
    ("not issued, a decoy in that object",
     {DECOY: 1}, ["x"],                                    (R, A, A, R, X)),
    ("not issued, everything disclosed",
     {"y": SD(1)}, ["x"],                                  (X, A, A, X, X)),
    ("not issued, no digest anywhere", {}, ["x"],          (X, A, A, X, X)),
    ("not issued, something undisclosed further in",
     {"o": {"y": hid(1)}}, ["x"],                          (X, A, A, X, X)),
    ("not issued, something undisclosed further out",
     {"o": {}, "y": hid(1)}, ["o", "x"],                   (X, A, A, X, X)),
    # the object it would be in is not there
    ("inside something withheld",
     {"o": hid({"x": 1})}, ["o", "x"],                     (R, A, A, R, R)),
    ("inside something not issued", {}, ["o", "x"],        (X, A, A, X, X)),
    # one element of an array
    ("element in the clear", {"l": [1]}, ["l", 0],         (A, X, A, X, A)),
    ("element in a Disclosure", {"l": [SD(1)]}, ["l", 0],  (A, A, X, A, X)),
    ("element not disclosed", {"l": [hid(1)]}, ["l", 0],   (R, A, X, R, X)),
    ("element that is a decoy", {"l": [DECOY]}, ["l", 0],  (R, A, X, R, X)),
    ("past the end, counting the undisclosed",
     {"l": [hid(1)]}, ["l", 1],                            (X, A, A, X, X)),
    ("the array is in a Disclosure, not its element",
     {"l": SD([1])}, ["l", 0],                             (A, X, A, X, A)),
    # every element
    ("elements in the clear", {"l": [1, 2]}, ["l", None],  (A, X, A, X, A)),
    ("elements in Disclosures",
     {"l": [SD(1), hid(2)]}, ["l", None],                  (A, A, X, A, X)),
    ("elements of both kinds",
     {"l": [SD(1), 2]}, ["l", None],                       (A, X, X, X, X)),
    ("no elements", {"l": []}, ["l", None],                (A, A, A, A, A)),
    # a claim of every element
    ("in every element",
     {"l": [{"x": 1}, SD({"x": 2})]}, ["l", None, "x"],    (A, X, A, X, A)),
    ("of no elements", {"l": []}, ["l", None, "x"],        (A, A, A, A, A)),
    ("missing from one element",
     {"l": [{"x": 1}, {}]}, ["l", None, "x"],              (X, X, A, X, X)),
    ("withheld from one element",
     {"l": [{"x": SD(1)}, {"x": hid(2)}]}, ["l", None, "x"], (R, A, X, R, X)),
    ("in an element not disclosed",
     {"l": [hid({"x": 1})]}, ["l", None, "x"],             (R, A, A, R, R)),
    ("in an element not disclosed, by index",
     {"l": [hid({"x": 1})]}, ["l", 0, "x"],                (R, A, A, R, R)),
    ("missing from one element, another not disclosed",
     {"l": [{}, hid({"x": 1})]}, ["l", None, "x"],         (X, A, A, X, X)),
]


@pytest.mark.parametrize("rule, column", [
    pytest.param(rule, i, id="+".join(f"{k}={v}" for k, v in rule.items()))
    for i, rule in enumerate(RULES)])
@pytest.mark.parametrize("claims, path, expected", [
    pytest.param(claims, path, expected, id=name) for name, claims, path, expected in TABLE])
def test_the_verdict_for_each_state_of_a_claim(claims, path, expected, rule, column):
    assert _verdict(_present(claims), {"path": path, **rule}) == expected[column]


@pytest.mark.parametrize("claims, path", [
    pytest.param(claims, path, id=name) for name, claims, path, _ in TABLE])
def test_a_claim_that_the_type_only_describes_is_never_a_reason_to_refuse(claims, path):
    for rule in ({}, {"mandatory": False}, {"sd": "allowed"}):
        assert _verdict(_present(claims), {"path": path, **rule}) == ACCEPTED


def test_the_report_names_each_unconfirmed_path_once_in_the_order_of_the_type():
    claims = {"a": hid(1), "b": 1, "l": [hid({"x": 1}), {"x": 2}], "z": hid(1)}
    paths = [["z"], ["b"], ["l", None, "x"], ["l", 0], ["a"], ["z"]]
    result = _validate(_present(claims), *({"path": p, "mandatory": True} for p in paths))
    assert result.unconfirmed_mandatory == (("z",), ("l", None, "x"), ("l", 0), ("a",))


def test_nothing_is_reported_when_every_mandatory_claim_is_in_sight():
    # Two claims are withheld. The type marks neither as mandatory.
    result = _validate(_present({"a": 1, "b": SD(2), "c": hid(3), DECOY: 1}),
                       {"path": ["a"], "mandatory": True}, {"path": ["b"], "mandatory": True},
                       {"path": ["c"], "sd": "always"})
    assert result.unconfirmed_mandatory == ()


def test_a_violation_is_refused_whatever_else_is_unconfirmed():
    withheld = {"path": ["a"], "mandatory": True}
    missing = {"path": ["l", 5], "mandatory": True}
    credential = _present({"a": hid(1), "l": [1]})
    for claims in ([withheld, missing], [missing, withheld]):
        with pytest.raises(TypeMetadataClaimsInvalid, match=r"mandatory claim at path \['l', 5\]"):
            _validate(credential, *claims)


def test_each_refusal_says_which_rule_and_which_path():
    for claims, rule, message in [
        ({}, {"mandatory": True}, r"mandatory claim at path \['x'\] is not in the credential"),
        ({"x": 1}, {"sd": "always"}, r"claim at path \['x'\] is not selectively disclosable"),
        ({"x": SD(1)}, {"sd": "never"}, r"claim at path \['x'\] is selectively disclosable"),
    ]:
        with pytest.raises(TypeMetadataClaimsInvalid, match=message):
            _validate(_present(claims), {"path": ["x"], **rule})


def test_the_rules_of_the_type_it_extends_apply_too():
    documents = {
        VCT: {"vct": VCT, "extends": "https://type.example/base", "claims": [
            {"path": ["a"], "display": [{"locale": "en", "label": "A"}]}]},
        "https://type.example/base": {"vct": "https://type.example/base", "claims": [
            {"path": ["a"], "mandatory": True}, {"path": ["b"], "sd": "always"}]}}

    def validate(claims):
        return validate_type_metadata(
            _present(claims), resolve=lambda url: json.dumps(documents[url]).encode())

    assert validate({"a": hid(1), "b": SD(2)}).unconfirmed_mandatory == (("a",),)
    with pytest.raises(TypeMetadataClaimsInvalid, match=r"mandatory claim at path \['a'\]"):
        validate({"b": SD(2)})
    with pytest.raises(TypeMetadataClaimsInvalid, match=r"\['b'\] is not selectively disclosable"):
        validate({"a": 1, "b": 2})


# --------------------------------------------------------------------------- #
# §5.6: an index is a position in the array as issued
# --------------------------------------------------------------------------- #

def _is_disclosable(credential: VerifiedSdJwt, path: list[Any]) -> bool:
    verdicts = {sd: _verdict(credential, {"path": path, "sd": sd}) for sd in ("always", "never")}
    assert sorted(verdicts.values()) == [ACCEPTED, REFUSED]
    return verdicts["always"] == ACCEPTED


def test_an_index_counts_the_elements_that_are_not_disclosed():
    credential = _present({"l": [hid("U"), "A", SD("B")]})
    assert credential.claims["l"] == ["A", "B"]
    assert [_is_disclosable(credential, ["l", i]) for i in range(3)] == [True, False, True]
    assert [_verdict(credential, {"path": ["l", i], "mandatory": True}) for i in range(4)] == [
        REPORTED, ACCEPTED, ACCEPTED, REFUSED]


def test_the_claims_of_an_element_are_looked_up_in_that_element():
    # In the disclosed array ["l", 1] is the last element, with `b`. The issuer wrote `a` there.
    credential = _present({"l": [hid({"c": 1}), {"a": 1}, {"b": SD(1)}, DECOY]})
    has = {(i, name): _verdict(credential, {"path": ["l", i, name], "mandatory": True})
           for i in range(5) for name in "ab"}
    assert has == {(0, "a"): REPORTED, (0, "b"): REPORTED, (1, "a"): ACCEPTED, (1, "b"): REFUSED,
                   (2, "a"): REFUSED, (2, "b"): ACCEPTED, (3, "a"): REPORTED, (3, "b"): REPORTED,
                   (4, "a"): REFUSED, (4, "b"): REFUSED}
    assert _is_disclosable(credential, ["l", 2, "b"])


@pytest.mark.parametrize("marks", range(3 ** 4))
def test_every_layout_of_a_short_array(marks):
    kinds = [(marks // 3 ** i) % 3 for i in range(4)]               # plain, shown, undisclosed
    credential = _present({"l": [[i, SD(i), hid(i)][kind] for i, kind in enumerate(kinds)]})
    assert credential.claims["l"] == [i for i, kind in enumerate(kinds) if kind != 2]
    for i, kind in enumerate(kinds):
        assert _is_disclosable(credential, ["l", i]) == (kind != 0)
        assert _verdict(credential, {"path": ["l", i], "mandatory": True}) == (
            REPORTED if kind == 2 else ACCEPTED)
    assert _verdict(credential, {"path": ["l", 4], "mandatory": True}) == REFUSED


# --------------------------------------------------------------------------- #
# §5.6.1.2: a component applied to the wrong kind of value is an error
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("claims, path", [
    ({"x": 1}, ["x", "y"]), ({"x": 1}, ["x", None]), ({"x": 1}, ["x", 0]),
    ({"x": {}}, ["x", None]), ({"x": {}}, ["x", 0]), ({"x": []}, ["x", "y"]),
    ({"x": SD(1)}, ["x", "y"]), ({"x": 1}, [0]), ({"x": 1}, [None]),
    ({"l": [hid({}), 1]}, ["l", None, "x"]), ({"l": [hid([]), {}]}, ["l", None, 0]),
])
@pytest.mark.parametrize("rule", [{}, *RULES[:3]], ids=["none", "mandatory", "always", "never"])
def test_a_component_that_does_not_fit_the_value_is_refused(claims, path, rule):
    with pytest.raises(TypeMetadataClaimsInvalid, match="applied to a non-"):
        _validate(_present(claims), {"path": path, **rule})


def test_a_component_never_fails_on_an_element_that_is_not_disclosed():
    credential = _present({"l": [hid(1), DECOY]})
    for deeper in (["x"], [None], [0], ["x", None, 0, "y"]):
        assert _verdict(credential, {"path": ["l", None, *deeper]}) == ACCEPTED


def test_the_selection_is_bounded():
    # A digest with no Disclosure is a position too.
    wide = _present({"l": [[DECOY] * 101] * 100})
    with pytest.raises(TypeMetadataClaimsInvalid, match="exceeds 10000 nodes"):
        _validate(wide, {"path": ["l", None, None]})


# --------------------------------------------------------------------------- #
# a claim that §2.2.2.3 keeps out of Disclosures cannot have been withheld
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("name", ["exp", "nbf", "cnf", "status", "aka_vcts", "vct#integrity"])
def test_a_mandatory_claim_that_must_be_in_the_clear_cannot_have_been_withheld(name):
    # Withheld, `status` or `exp` would make a revoked or expired credential verify. The type
    # that asks for it is how a verifier notices.
    assert _verdict(_present({DECOY: 1}), {"path": [name], "mandatory": True}) == REFUSED
    assert _verdict(_present({name: hid("x")}), {"path": [name], "mandatory": True}) == REFUSED


@pytest.mark.parametrize("claims, path", [
    ({"status": {DECOY: 1}}, ["status", "status_list"]),
    ({"status": {"status_list": {"uri": "u", "idx": hid(1)}}}, ["status", "status_list", "idx"]),
    ({"cnf": {"jwk": {DECOY: 1}}}, ["cnf", "jwk", "kid"]),
    ({"cnf": {"jwks": [{"kid": "a"}, {DECOY: 1}]}}, ["cnf", "jwks", None, "kid"]),
])
def test_nor_can_anything_inside_one(claims, path):
    assert _verdict(_present(claims), {"path": path, "mandatory": True}) == REFUSED


@pytest.mark.parametrize("claims, path", [
    ({"cnf": {"jwks": [{"kid": "a"}, DECOY]}}, ["cnf", "jwks", None, "kid"]),
    ({"cnf": {"jwks": [{"kid": "a"}, hid({"kid": "b"})]}}, ["cnf", "jwks", None, "kid"]),
    ({"aka_vcts": [DECOY, "urn:a"]}, ["aka_vcts", 0]),
])
def test_an_undisclosed_element_of_one_may_be_a_decoy(claims, path):
    # §5.6 counts an undisclosed element as included, and an issuer may put a decoy there. A
    # verifier cannot tell it from an element that was withheld, so it says so in every case.
    assert _verdict(_present(claims), {"path": path, "mandatory": True}) == REPORTED


def test_the_names_are_those_of_the_top_level():
    # §2.2.2.3 is about the claims of the credential, not about any key called `status`.
    credential = _present({"x": {DECOY: 1}})
    assert _verdict(credential, {"path": ["x", "status"], "mandatory": True}) == REPORTED


W3C = {"@context": ["https://www.w3.org/ns/credentials/v2"], "type": ["VerifiableCredential"],
       "issuer": DID, "credentialSubject": {}}


@pytest.mark.parametrize("claims, typ, name", [
    *[({}, "dc+sd-jwt", name) for name in (
        "credentialStatus", "@context", "validUntil", "sub", "iat", "given_name")],
    *[(W3C, "vc+sd-jwt", name) for name in (
        "credentialStatus", "validFrom", "validUntil", "issuanceDate", "expirationDate", "name")],
])
def test_any_other_claim_can_and_only_its_sd_can_rule_it_out(claims, typ, name):
    # verify() refuses a Disclosure of `credentialStatus`, `@context` and the W3C validity
    # window. That rule is openvc's own: the draft lets an issuer disclose them selectively, so
    # their absence is no more than reported.
    for state in ({DECOY: 1}, {name: hid("x")}):
        credential = _present({**claims, **state}, typ=typ)
        assert credential.vcdm == (claims is W3C)
        assert _verdict(credential, {"path": [name], "mandatory": True}) == REPORTED
        assert _verdict(credential, {"path": [name], "mandatory": True, "sd": "never"}) == REFUSED


def test_nor_is_anything_inside_one_of_those():
    credential = _present({"credentialStatus": [{"type": "T"}, {DECOY: 1}]})
    rule = {"path": ["credentialStatus", None, "type"], "mandatory": True}
    assert _verdict(credential, rule) == REPORTED
    assert _verdict(credential, {**rule, "sd": "never"}) == REFUSED


# --------------------------------------------------------------------------- #
# the limit: a verifier cannot tell a decoy, or another claim, from the missing one
# --------------------------------------------------------------------------- #

def test_limitation_the_holder_can_turn_a_refusal_into_a_report():
    # The issuer never wrote `family_name`. The holder presents everything: refused. The holder
    # withholds `nickname`, which has nothing to do with it: accepted, and reported. That is
    # the draft's rule. A verifier that needs the claim looks at the report, or for the claim.
    rule = {"path": ["family_name"], "mandatory": True}
    everything = {"nickname": SD("Al"), "city": SD("Leeds")}
    less = {**everything, "nickname": hid("Al")}
    assert _verdict(_present(everything), rule) == REFUSED
    assert _validate(_present(less), rule).unconfirmed_mandatory == (("family_name",),)


def test_limitation_the_digests_are_not_counted():
    # One digest cannot be two claims, so the issuer left out `a` or `b`. Both are reported.
    rules = [{"path": [name], "mandatory": True} for name in "ab"]
    assert _validate(_present({DECOY: 1}), *rules).unconfirmed_mandatory == (("a",), ("b",))


def test_limitation_the_sd_of_another_entry_is_not_used():
    # `o` may not be in a Disclosure, so it was left out. Only the `sd` of the entry that makes
    # a claim mandatory is read for that.
    rules = [{"path": ["o"], "sd": "never"}, {"path": ["o", "x"], "mandatory": True}]
    assert _validate(_present({DECOY: 1}), *rules).unconfirmed_mandatory == (("o", "x"),)


# --------------------------------------------------------------------------- #
# draft-28 Appendix A.2, Figures 29 and 30
# --------------------------------------------------------------------------- #

FIGURE_30 = [
    {"path": ["name"], "sd": "always", "mandatory": True},
    {"path": ["address"], "sd": "always"},
    {"path": ["address", "street_address"], "sd": "always"},
    {"path": ["degrees"], "sd": "never"},
    {"path": ["degrees", None], "sd": "always"},
    {"path": ["degrees", None, "field_of_study"], "sd": "never"},
    {"path": ["degrees", None, "date_awarded"], "sd": "always"},
]


def _figure_29(name=SD, address=SD, street=SD, degrees=lambda v: v, degree=SD,
               field=lambda v: v, date=SD) -> dict[str, Any]:
    """The payload of Figure 29. Each argument says how that claim is issued."""
    return {
        "name": name("Zaphod Beeblebrox"),
        "address": address({"street_address": street("42 Galaxy Way"), "country": "Betelgeuse"}),
        "degrees": degrees([
            degree({"field_of_study": field("Intergalactic Politics"),
                    "date_awarded": date("2020-05-15")}),
            degree({"field_of_study": field("Space Navigation"),
                    "date_awarded": date("2018-06-20")})]),
    }


@pytest.mark.parametrize("withheld, reported", [
    ({}, ()),
    ({"name": hid}, (("name",),)),
    ({"address": hid}, ()),
    ({"street": hid}, ()),
    ({"degree": hid}, ()),
    ({"date": hid}, ()),
    ({"name": hid, "address": hid, "degree": hid}, (("name",),)),
], ids=lambda value: ",".join(value) or "nothing" if isinstance(value, dict) else "")
def test_the_drafts_example_is_accepted_whatever_the_holder_withholds(withheld, reported):
    result = _validate(_present(_figure_29(**withheld)), *FIGURE_30)
    assert result.unconfirmed_mandatory == reported


@pytest.mark.parametrize("deviation", [
    {"name": lambda v: v}, {"address": lambda v: v}, {"street": lambda v: v}, {"degrees": SD},
    {"degree": lambda v: v}, {"field": SD}, {"date": lambda v: v},
], ids=lambda deviation: next(iter(deviation)))
def test_the_drafts_example_issued_against_its_type_is_refused(deviation):
    with pytest.raises(TypeMetadataClaimsInvalid, match="selectively disclosable"):
        _validate(_present(_figure_29(**deviation)), *FIGURE_30)


# --------------------------------------------------------------------------- #
# properties, against everything the issuer wrote
# --------------------------------------------------------------------------- #

def _marked(value):
    return st.one_of(value, st.builds(SD, value, st.booleans()))


def _object(inner):
    claims = st.dictionaries(st.sampled_from("ab"), _marked(inner), max_size=2)
    return st.builds(lambda c, decoy: {**c, DECOY: 1} if decoy else c, claims, st.booleans())


_NODE = st.recursive(
    st.integers(0, 1),
    lambda inner: _object(inner) | st.lists(_marked(inner) | st.just(DECOY), max_size=3),
    max_leaves=6)
_COMPONENT = st.sampled_from(["a", "b", None, 0, 1, 2])


def _withheld(node: Any) -> Any:
    """*node* with none of its Disclosures presented."""
    if isinstance(node, SD):
        return hid(_withheld(node.value))
    if isinstance(node, dict):
        return {name: _withheld(value) for name, value in node.items()}
    return [_withheld(value) for value in node] if isinstance(node, list) else node


# Claims that verify() refuses in a Disclosure, with anything in them, so that one gets past it
# only while the holder withholds it: `status` stands for those of §2.2.2.3, and the others are
# openvc's own.
_KEPT_IN_THE_CLEAR = ["status", "credentialStatus", "@context"]
_CREDENTIAL = st.builds(
    lambda claims, kept: {**claims, **{name: _withheld(value) for name, value in kept.items()}},
    _object(_NODE),
    st.dictionaries(st.sampled_from(_KEPT_IN_THE_CLEAR), _marked(_NODE), max_size=2))


def _issued_paths(node: Any) -> list[list[Any]]:
    """The path of every claim the issuer wrote, an element by its position and by ``null``."""
    items = node.items() if isinstance(node, dict) else (
        enumerate(node) if isinstance(node, list) else ())
    paths = []
    for key, mark in items:
        if key is DECOY or mark is DECOY:
            continue
        below = [[], *_issued_paths(mark.value if isinstance(mark, SD) else mark)]
        for component in ([key] if isinstance(node, dict) else [key, None]):
            paths += [[component, *rest] for rest in below]
    return paths


@st.composite
def _typed_credentials(draw) -> tuple[Any, list[dict[str, Any]]]:
    """A credential and the claims of its type: mostly paths the issuer did write, and some
    that it may not have."""
    node = draw(_CREDENTIAL)
    issued = _issued_paths(node)
    anywhere = st.builds(lambda first, rest: [first, *rest],
                         st.sampled_from(["a", "b", *_KEPT_IN_THE_CLEAR]),
                         st.lists(_COMPONENT, max_size=3))
    path = st.one_of(*[st.sampled_from(issued)] * 2, anywhere) if issued else anywhere
    entry = st.fixed_dictionaries({
        "path": path, "mandatory": st.booleans(),
        "sd": st.sampled_from(["allowed", "allowed", "always", "never"])})
    return node, draw(st.lists(entry, min_size=1, max_size=3))


def _truth(node: Any, path: list[Any]) -> tuple[bool, bool, list[bool]]:
    """*path* over everything the issuer wrote, withheld or not: whether it is an error, whether
    something on the way was never issued, and for each claim it selects whether that is
    selectively disclosable. Written from §5.6 on the marks: it sees no digest and no
    provenance. A decoy is a position with no claim, which a verifier takes for a withheld one."""
    nodes: list[Any] = [node]
    error = missing = False
    for component in path:
        selected: list[Any] = []
        for mark in nodes:
            value = mark.value if isinstance(mark, SD) else mark
            if mark is DECOY:
                continue
            if isinstance(component, str) != isinstance(value, dict) or (
                    not isinstance(component, str) and not isinstance(value, list)):
                error = True
            elif component is None:
                selected += value
            elif component in value if isinstance(value, dict) else component < len(value):
                selected.append(value[component])
                missing = missing or value[component] is DECOY
            else:
                missing = True
        nodes = selected
    return error, missing, [mark is DECOY or isinstance(mark, SD) for mark in nodes]


def _has_disclosure(node: Any) -> bool:
    values = node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()
    return isinstance(node, SD) or any(_has_disclosure(value) for value in values)


def _conforms(node: Any, claims: list[dict[str, Any]]) -> bool:
    """Whether the issuer kept to the type (§5.6) and to §2.2.2.3, which names `status`."""
    if _has_disclosure(node.get("status")):
        return False
    for claim in claims:
        error, missing, disclosable = _truth(node, claim["path"])
        if error or (claim["mandatory"] and missing) or (
                claim["sd"] == "always" and not all(disclosable)) or (
                claim["sd"] == "never" and any(disclosable)):
            return False
    return True


def _in_sight(node: Any) -> Any:
    """The marks as a verifier can know them: a withheld claim is not there, and a withheld
    element could be a decoy."""
    def seen(mark: Any) -> Any:
        return SD(_in_sight(mark.value)) if isinstance(mark, SD) else _in_sight(mark)

    if isinstance(node, dict):
        return {name: seen(mark) for name, mark in node.items()
                if name is not DECOY and not (isinstance(mark, SD) and mark.hidden)}
    if isinstance(node, list):
        return [DECOY if isinstance(mark, SD) and mark.hidden else seen(mark) for mark in node]
    return node


def _visible(node: Any) -> Any:
    """What the holder presents, as ``claims`` has it."""
    if isinstance(node, dict):
        return {name: _visible(value.value if isinstance(value, SD) else value)
                for name, value in node.items()
                if name is not DECOY and not (isinstance(value, SD) and value.hidden)}
    if isinstance(node, list):
        return [_visible(value.value if isinstance(value, SD) else value) for value in node
                if value is not DECOY and not (isinstance(value, SD) and value.hidden)]
    return node


def _expected_provenance(node: Any, disclosed: bool = False) -> SdProvenance:
    members: dict[Any, SdProvenance] = {}
    undisclosed: list[int] = []
    digest = 0
    items = node.items() if isinstance(node, dict) else (
        enumerate(node) if isinstance(node, list) else ())
    for key, mark in items:
        in_disclosure = key is DECOY or mark is DECOY or isinstance(mark, SD)
        position = digest if isinstance(node, dict) else key
        digest += in_disclosure
        if key is DECOY or mark is DECOY or (isinstance(mark, SD) and mark.hidden):
            undisclosed.append(position)
            continue
        member = _expected_provenance(mark.value if in_disclosure else mark, in_disclosure)
        if member != SdProvenance():
            members[key] = member
    return SdProvenance(disclosed, tuple(undisclosed), members)


_SETTINGS = settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])


@_SETTINGS
@given(node=_CREDENTIAL)
def test_property_the_provenance_and_the_claims_describe_the_same_presentation(node):
    verified = _present(node)
    assert verified.claims == {"iss": DID, "vct": VCT, **_visible(node)}
    assert verified.provenance == _expected_provenance(node)


@_SETTINGS
@given(typed=_typed_credentials())
def test_property_verdicts_against_everything_the_issuer_wrote(typed):
    node, claims = typed
    verified = _present(node)
    conforms = _conforms(node, claims)
    verdict = _verdict(verified, *claims)
    event(f"conforms={conforms}, {verdict}")
    # No conforming credential is refused, whatever the holder withholds: §5.6 does not let a
    # verifier take a claim that may have been withheld for one that the issuer left out.
    assert verdict != REFUSED or not conforms
    if verdict != REFUSED:
        # What is accepted and not reported was issued.
        reported = _validate(verified, *claims).unconfirmed_mandatory or ()
        for claim in claims:
            error, missing, _ = _truth(node, claim["path"])
            if claim["mandatory"] and tuple(claim["path"]) not in reported:
                assert not missing and not error
        # And all that is in sight is as its `sd` says.
        assert _conforms(_in_sight(node), [{**claim, "mandatory": False} for claim in claims])
    if "hid(" not in repr(node) and "DECOY" not in repr(node):
        # With nothing undisclosed there is nothing to be unsure of.
        assert verdict == (ACCEPTED if conforms else REFUSED)


# --------------------------------------------------------------------------- #
# a dict of claims: the verdicts of before
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("claims, entry, on_a_dict, on_the_credential", [
    ({"x": hid(1)}, {"path": ["x"], "mandatory": True}, REFUSED, REPORTED),               # E1
    ({"l": [{"x": 1}, {}]}, {"path": ["l", None, "x"], "mandatory": True}, ACCEPTED, REFUSED),
    ({"x": 1}, {"path": ["x"], "sd": "always"}, ACCEPTED, REFUSED),                       # E3
    ({"x": SD(1)}, {"path": ["x"], "sd": "never"}, ACCEPTED, REFUSED),
    ({"l": [hid("U"), "A"]}, {"path": ["l", 1], "mandatory": True}, REFUSED, ACCEPTED),   # E4
    ({"l": [hid("U"), {"a": 1}, {}]}, {"path": ["l", 1, "a"], "mandatory": True},
     REFUSED, ACCEPTED),
], ids=["E1", "E2", "E3-always", "E3-never", "E4-index", "E4-element"])
def test_the_dict_call_keeps_its_verdict(claims, entry, on_a_dict, on_the_credential):
    credential = _present(claims)
    assert _verdict(credential.claims, entry, vct=VCT) == on_a_dict
    assert _verdict(credential, entry) == on_the_credential


def test_the_dict_call_says_that_it_cannot_tell():
    assert _validate({"x": 1}, {"path": ["x"], "mandatory": True},
                     vct=VCT).unconfirmed_mandatory is None


# --------------------------------------------------------------------------- #
# what is passed: the credential speaks for itself
# --------------------------------------------------------------------------- #

def _never_resolve(url: str) -> bytes:
    raise AssertionError(f"resolved {url}")


def test_the_type_is_read_from_the_credential():
    credential = _present({})
    assert _validate(credential).vct == VCT
    assert _validate(credential, vct=VCT) == _validate(credential)
    with pytest.raises(TypeMetadataMismatch, match="is not the credential's"):
        validate_type_metadata(credential, vct="https://type.example/x", resolve=_never_resolve)


def test_the_integrity_value_of_the_credential_is_checked_without_being_asked():
    document = json.dumps({"vct": VCT}).encode()
    pin = "sha256-" + base64.b64encode(hashlib.sha256(document).digest()).decode()
    pinned, unpinned = _present({"vct#integrity": pin}), _present({})

    def validate(credential, served, **kwargs):
        return validate_type_metadata(credential, resolve=lambda url: served, **kwargs)

    assert validate(pinned, document) == validate(pinned, document, vct_integrity=pin)
    with pytest.raises(TypeMetadataResolutionError, match="integrity"):
        validate(pinned, document + b" ")
    # The caller cannot swap it, and can pin a credential that carries none.
    with pytest.raises(TypeMetadataMismatch, match="is not the credential's"):
        validate(pinned, document, vct_integrity=pin.replace("sha256", "sha384"))
    assert validate(unpinned, document, vct_integrity=pin)
    with pytest.raises(TypeMetadataResolutionError, match="integrity"):
        validate(unpinned, document + b" ", vct_integrity=pin)


@pytest.mark.parametrize("value", [None, 5, ["sha256-x"], {}], ids=["null", "int", "array", "obj"])
def test_an_integrity_value_that_is_not_a_string_is_refused(value):
    with pytest.raises(TypeMetadataResolutionError, match="vct#integrity must be a string"):
        validate_type_metadata(_present({"vct#integrity": value}), resolve=_never_resolve)


def test_a_credential_without_a_vct_has_no_type_metadata():
    w3c = {"@context": ["https://www.w3.org/ns/credentials/v2"], "type": ["VerifiableCredential"],
           "issuer": DID}
    with pytest.raises(TypeMetadataResolutionError, match="no vct"):
        validate_type_metadata(_present(w3c, typ="vc+sd-jwt", vct=None), resolve=_never_resolve)
    with pytest.raises(TypeMetadataResolutionError, match="no vct"):
        validate_type_metadata({}, resolve=_never_resolve)


@pytest.mark.parametrize("rebuild", [
    lambda verified: dataclasses.replace(verified, provenance=None),
    lambda verified: VerifiedSdJwt(**json.loads(json.dumps(dataclasses.asdict(verified)))),
], ids=["by hand", "from JSON"])
def test_a_result_that_verify_did_not_build_is_refused(rebuild):
    # It has no provenance to read, so it cannot say what was withheld. Falling back to the rules
    # for a dict would skip `sd` in silence.
    with pytest.raises(TypeMetadataClaimsInvalid, match="no SdProvenance"):
        validate_type_metadata(rebuild(_present({"x": SD(1)})), resolve=_never_resolve)


@pytest.mark.parametrize("wrong", [None, "x", [], 5])
def test_anything_else_is_refused_typed(wrong):
    with pytest.raises(TypeMetadataClaimsInvalid, match="is validated on a VerifiedSdJwt"):
        validate_type_metadata(wrong, vct=VCT, resolve=_never_resolve)


def test_the_result_of_the_pipeline_is_passed_as_its_raw():
    token = SUITE.issue({"iss": DID, "name": "Ada", "degree": "Maths"}, signing_key=KEY, vct=VCT,
                        disclosable=["name", "degree"])
    jwt, *disclosures, _ = token.split("~")
    without_name = [d for d in disclosures if b"Ada" not in base64.urlsafe_b64decode(d + "==")]
    result = verify_credential("~".join([jwt, *without_name, ""]), policy=VerificationPolicy())
    rule = {"path": ["name"], "sd": "always", "mandatory": True}
    assert _validate(result.raw, rule).unconfirmed_mandatory == (("name",),)
    with pytest.raises(TypeMetadataError, match="result.raw"):
        _validate(result, rule)


# --------------------------------------------------------------------------- #
# VerifiedSdJwt.provenance
# --------------------------------------------------------------------------- #

def test_the_provenance_of_a_credential():
    verified = _present({
        "name": SD("Ada"), "email": hid("a@b"), "plain": {"deep": [1]},
        "address": {"city": SD("Leeds"), DECOY: 1},
        "roles": [hid("x"), "y", SD({"since": SD(2020)}), DECOY]})
    disclosed = SdProvenance(disclosed=True)
    assert verified.provenance == SdProvenance(undisclosed=(1,), members={
        "name": disclosed,
        "address": SdProvenance(undisclosed=(1,), members={"city": disclosed}),
        "roles": SdProvenance(undisclosed=(0, 3), members={
            2: SdProvenance(disclosed=True, members={"since": disclosed})})})
    assert verified.claims["roles"] == ["y", {"since": 2020}]


def test_a_credential_with_nothing_selectively_disclosable_has_a_provenance_too():
    verified = _present({"x": {"y": [1]}})
    assert verified.provenance == SdProvenance()
    assert _verdict(verified, {"path": ["x", "y"], "mandatory": True, "sd": "never"}) == ACCEPTED


def test_the_provenance_holds_no_value_salt_or_digest():
    token = _token({"name": SD("Ada"), "email": hid("a@b"), "roles": [SD("root")]})
    verified = SUITE.verify(token, public_key_jwk=KEY.public_jwk())
    text = json.dumps(dataclasses.asdict(verified.provenance))
    assert json.loads(text) == {"disclosed": False, "undisclosed": [1], "members": {
        "name": {"disclosed": True, "undisclosed": [], "members": {}},
        "roles": {"disclosed": False, "undisclosed": [], "members": {
            "0": {"disclosed": True, "undisclosed": [], "members": {}}}}}}


def test_the_hash_algorithm_is_not_a_claim():
    # RFC 9901 §7.1 removes `_sd_alg` once the Disclosures are in place, so one that comes in a
    # Disclosure is not in `claims`, nor here.
    verified = _present({"_sd_alg": SD({"x": SD(1)}), "y": SD(1)})
    assert set(verified.claims) == {"iss", "vct", "y"}
    assert set(verified.provenance.members) == {"y"}


def _chain(levels: int) -> dict[str, Any]:
    """A claim in as many Disclosures, each inside the one before."""
    node: Any = 1
    for _ in range(levels):
        node = {"c": SD(node)}
    return node


def test_the_results_stay_plain_data_however_deep():
    with pytest.raises(SdJwtError, match="depth"):
        _present(_chain(101))
    verified = _present(_chain(100))                      # as deep as verify() lets through
    result = _validate(verified, {"path": ["c"] * 100, "mandatory": True, "sd": "always"})
    assert result.unconfirmed_mandatory == ()
    for value in (verified, result):
        assert pickle.loads(pickle.dumps(value)) == value
        assert json.dumps(dataclasses.asdict(value))


def test_a_provenance_that_disagrees_with_the_claims_is_not_used(monkeypatch):
    # Two walks read the payload. If their counts ever differ, verify() says so and not the caller.
    token = _token({"x": hid(1), "y": SD(2)})
    real = sd_jwt_module._provenance
    for wrong in (SdProvenance(), SdProvenance(undisclosed=(0,)),
                  SdProvenance(members={"y": SdProvenance(disclosed=True)}),
                  SdProvenance(undisclosed=(0, 1), members={"y": SdProvenance(disclosed=True)})):
        monkeypatch.setattr(sd_jwt_module, "_provenance", lambda *a, wrong=wrong, **k: wrong)
        with pytest.raises(SdJwtError, match="provenance"):
            SUITE.verify(token, public_key_jwk=KEY.public_jwk())
    monkeypatch.setattr(sd_jwt_module, "_provenance", real)
    assert SUITE.verify(token, public_key_jwk=KEY.public_jwk()).provenance is not None
