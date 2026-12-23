"""
tests/test_type_metadata_claim_rules.py — claim metadata as draft-ietf-oauth-sd-jwt-vc-28
§5.6 defines it: what makes processing fail, what never does, and how a type that extends
another inherits its claims (§5.6.5).

Four behaviours changed with the pin to -28, each of them a wrong verdict before:

* **A malformed ``mandatory`` or ``sd`` was ignored.** ``"mandatory": "true"`` read as "not
  mandatory". §5.6: each object "MUST conform to the definitions of the path, mandatory, and
  sd properties …; otherwise, claim metadata processing fails".
* **An extending type dropped constraints it did not mention.** An entry with only a
  ``display`` replaced the inherited entry whole, ``mandatory: true`` included. §5.6.5
  combines the two property by property.
* **An extending type could relax what it inherits.** §5.6.5.1 forbids it.
* **An empty array counted as a missing mandatory claim.** §5.6.1.2: a ``null`` component
  over an empty array "selects nothing without violating this requirement".

The other half of the §5.6 rule is pinned too: a malformed ``display`` or ``svg_id`` is never
a reason to reject the credential.

Helpers are self-contained (tests/ is not a package — no cross-import).
"""
from __future__ import annotations

import json
from typing import Any

import pytest

from openvc.type_metadata import (
    TypeMetadataClaimsInvalid,
    TypeMetadataResolutionError,
    TypeMetadataResult,
    validate_type_metadata,
)

VCT = "https://type.example/child"
PARENT = "https://type.example/parent"
GRANDPARENT = "https://type.example/grandparent"


def _validate(payload: dict[str, Any], *chain: Any) -> TypeMetadataResult:
    """Validate *payload* against a chain of types, the credential's own first. Each is its
    ``claims`` value; ``None`` is a type with no ``claims`` member."""
    vcts = [VCT, PARENT, GRANDPARENT][:len(chain)]
    store = {}
    for i, (vct, claims) in enumerate(zip(vcts, chain)):
        document: dict[str, Any] = {"vct": vct}
        if claims is not None:
            document["claims"] = claims[0] if isinstance(claims, tuple) else claims
        if i + 1 < len(vcts):
            document["extends"] = vcts[i + 1]
        store[vct] = json.dumps(document).encode()
    return validate_type_metadata(payload, vct=VCT, resolve=store.__getitem__)


def _by_path(result: TypeMetadataResult) -> dict[tuple, dict[str, Any]]:
    assert len({tuple(c["path"]) for c in result.claims}) == len(result.claims)
    return {tuple(c["path"]): c for c in result.claims}


# --------------------------------------------------------------------------- #
# §5.6: `path`, `mandatory` and `sd` must conform, or processing fails
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("mandatory", ["true", "false", 1, 0, None, [], {}],
                         ids=["str-true", "str-false", "one", "zero", "null", "array", "object"])
@pytest.mark.parametrize("payload", [{}, {"x": 1}], ids=["claim-absent", "claim-present"])
def test_a_mandatory_that_is_not_a_boolean_fails(mandatory, payload):
    with pytest.raises(TypeMetadataResolutionError, match="mandatory that is not a boolean"):
        _validate(payload, [{"path": ["x"], "mandatory": mandatory}])


@pytest.mark.parametrize("sd", ["bogus", "Always", "", None, True, 1, ["always"], {}],
                         ids=["unknown", "case", "empty", "null", "true", "one", "array", "object"])
def test_an_sd_outside_the_three_values_fails(sd):
    with pytest.raises(TypeMetadataResolutionError, match="an sd that is not always, allowed"):
        _validate({"x": 1}, [{"path": ["x"], "sd": sd}])


@pytest.mark.parametrize("sd", ["always", "allowed", "never"])
@pytest.mark.parametrize("mandatory", [True, False])
def test_the_defined_values_are_accepted(sd, mandatory):
    result = _validate({"x": 1}, [{"path": ["x"], "sd": sd, "mandatory": mandatory}])
    assert result.claims == ({"path": ["x"], "sd": sd, "mandatory": mandatory},)


@pytest.mark.parametrize("claims", [None, {}, "x", 5, [None], [["x"]], ["x"]],
                         ids=["null", "object", "string", "int", "null-entry", "array-entry",
                              "string-entry"])
def test_claims_must_be_an_array_of_objects(claims):
    with pytest.raises(TypeMetadataResolutionError, match="claims must be an array of objects"):
        _validate({}, (claims,))


def test_a_type_without_claims_constrains_nothing():
    assert _validate({}, None).claims == ()
    assert _validate({}, []).claims == ()


def test_a_malformed_entry_fails_in_an_extended_type_too():
    with pytest.raises(TypeMetadataResolutionError, match="parent.* mandatory that is not a bool"):
        _validate({"x": 1}, None, [{"path": ["x"], "mandatory": "true"}])


# --------------------------------------------------------------------------- #
# §5.6: no other property makes processing fail
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("extra", [
    pytest.param({"display": "nope"}, id="display-not-an-array"),
    pytest.param({"display": [{"label": 5}]}, id="display-bad-label"),
    pytest.param({"display": [{"locale": "en", "label": "A"}, {"locale": "en", "label": "B"}]},
                 id="display-duplicate-locale"),
    pytest.param({"display": [{"locale": "ar", "label": "A", "dir": "sideways"}]},
                 id="display-bad-dir"),
    pytest.param({"display": None}, id="display-null"),
    pytest.param({"svg_id": 5}, id="svg-id-not-a-string"),
    pytest.param({"svg_id": "1-bad id"}, id="svg-id-bad-characters"),
    pytest.param({"x-unknown": {"a": [1]}}, id="unknown-property"),
])
def test_a_malformed_display_or_svg_id_never_rejects(extra):
    entry = {"path": ["x"], "mandatory": True, **extra}
    assert _validate({"x": 1}, [entry]).claims == (entry,)


def test_an_svg_id_on_a_null_path_or_used_twice_never_rejects():
    # §5.6 forbids both to whoever writes the metadata; neither is the holder's problem.
    claims = [{"path": ["l", None], "svg_id": "a"}, {"path": ["x"], "svg_id": "a"}]
    assert _validate({"l": [1], "x": 1}, claims).claims == tuple(claims)


# --------------------------------------------------------------------------- #
# §5.6.5: an extending type's properties go on top of the inherited ones
# --------------------------------------------------------------------------- #

def test_the_drafts_extension_example():
    # Figures 20 (base), 21 (extending type) and 22 (the effective claim metadata).
    base = [{"path": ["name"], "display": [{"label": "Full Name", "locale": "en"}]},
            {"path": ["address", "city"], "display": [{"label": "City", "locale": "en"}]}]
    extending = [
        {"path": ["address", "city"], "display": [{"label": "Town", "locale": "en"}]},
        {"path": ["nationalities"], "display": [{"label": "Nationalities", "locale": "en"}]}]
    assert _by_path(_validate({"address": {}}, extending, base)) == {
        ("name",): base[0], ("address", "city"): extending[0], ("nationalities",): extending[1]}


def test_a_display_only_entry_keeps_the_inherited_constraints():
    display = [{"locale": "en", "label": "X"}]
    child, parent = [{"path": ["x"], "display": display}], [
        {"path": ["x"], "mandatory": True, "sd": "always", "display": [{"locale": "de"}],
         "svg_id": "x"}]
    # `display` is replaced whole, never merged; what the child leaves out is inherited
    assert _validate({"x": 1}, child, parent).claims == (
        {"path": ["x"], "mandatory": True, "sd": "always", "display": display, "svg_id": "x"},)
    with pytest.raises(TypeMetadataClaimsInvalid, match="mandatory claim at path"):
        _validate({}, child, parent)


def test_inherited_constraints_survive_two_extensions():
    chain = ([{"path": ["x"], "display": []}], [{"path": ["x"], "svg_id": "x"}],
             [{"path": ["x"], "mandatory": True}])
    assert _validate({"x": 1}, *chain).claims == (
        {"path": ["x"], "mandatory": True, "svg_id": "x", "display": []},)
    with pytest.raises(TypeMetadataClaimsInvalid, match="mandatory claim at path"):
        _validate({}, *chain)


def test_the_resolved_documents_are_not_rewritten():
    child, parent = [{"path": ["x"], "display": []}], [{"path": ["x"], "mandatory": True}]
    result = _validate({"x": 1}, child, parent)
    assert [d["claims"] for d in result.documents] == [child, parent]


@pytest.mark.parametrize("twice", [
    [{"path": ["x"], "mandatory": True}, {"path": ["x"], "mandatory": False}],
    [{"path": ["x"], "mandatory": False}, {"path": ["x"], "mandatory": True}],
    [{"path": ["x"], "mandatory": True}, {"path": ["x"]}],
], ids=["true-false", "false-true", "true-omitted"])
def test_a_path_the_extended_type_lists_twice_keeps_its_constraint(twice):
    # Nothing in §5.6 forbids it. Without `extends` each entry is checked by itself, so the
    # mandatory one holds whatever the order; extending the type must not lose it.
    for chain in ([twice], [[{"path": ["x"], "display": []}], twice]):
        assert _validate({"x": 1}, *chain)
        with pytest.raises(TypeMetadataClaimsInvalid, match="mandatory claim at path"):
            _validate({}, *chain)


# --------------------------------------------------------------------------- #
# §5.6.5.1: it may tighten `mandatory` and `sd`, never relax or change them
# --------------------------------------------------------------------------- #

def test_an_extending_type_cannot_make_a_mandatory_claim_optional():
    with pytest.raises(TypeMetadataResolutionError, match="child.* optional"):
        _validate({"x": 1}, [{"path": ["x"], "mandatory": False}],
                  [{"path": ["x"], "mandatory": True}])


def test_an_extending_type_can_make_an_optional_claim_mandatory():
    for parent in ({"path": ["x"]}, {"path": ["x"], "mandatory": False}):
        with pytest.raises(TypeMetadataClaimsInvalid, match="mandatory claim at path"):
            _validate({}, [{"path": ["x"], "mandatory": True}], [parent])


@pytest.mark.parametrize("inherited, own", [
    ("always", "never"), ("always", "allowed"), ("never", "always"), ("never", "allowed")])
def test_an_extending_type_cannot_change_a_fixed_sd(inherited, own):
    with pytest.raises(TypeMetadataResolutionError, match=f"child.* from '{inherited}'.*'{own}'"):
        _validate({"x": 1}, [{"path": ["x"], "sd": own}], [{"path": ["x"], "sd": inherited}])


@pytest.mark.parametrize("inherited, own, effective", [
    ({}, {"sd": "always"}, "always"),
    ({"sd": "allowed"}, {"sd": "never"}, "never"),
    ({"sd": "always"}, {"sd": "always"}, "always"),
    ({"sd": "always"}, {}, "always"),
    ({"sd": "never"}, {}, "never"),
])
def test_an_extending_type_can_fix_an_sd_that_was_open(inherited, own, effective):
    result = _validate({"x": 1}, [{"path": ["x"], **own}], [{"path": ["x"], **inherited}])
    assert [c["sd"] for c in result.claims] == [effective]


def test_the_limits_reach_past_the_type_in_the_middle():
    # The parent says nothing about `x`'s constraints, so the grandparent's still bind.
    middle = [{"path": ["x"], "display": []}]
    with pytest.raises(TypeMetadataResolutionError, match="optional"):
        _validate({"x": 1}, [{"path": ["x"], "mandatory": False}], middle,
                  [{"path": ["x"], "mandatory": True}])
    with pytest.raises(TypeMetadataResolutionError, match="changes the sd"):
        _validate({"x": 1}, [{"path": ["x"], "sd": "never"}], None,
                  [{"path": ["x"], "sd": "always"}])


# --------------------------------------------------------------------------- #
# §5.6.1.2: an empty array has nothing missing
# --------------------------------------------------------------------------- #

TYPE_OF_EACH_DEGREE = [{"path": ["degrees", None, "type"], "mandatory": True}]


@pytest.mark.parametrize("payload", [
    {"degrees": []},
    {"degrees": [{"type": "BSc"}]},
], ids=["empty", "one"])
def test_a_null_component_over_an_empty_array_is_not_a_missing_claim(payload):
    assert _validate(payload, TYPE_OF_EACH_DEGREE)


def test_nested_empty_arrays_are_not_a_missing_claim():
    claims = [{"path": ["a", None, None, "b"], "mandatory": True}]
    assert _validate({"a": [[], []]}, claims)
    with pytest.raises(TypeMetadataClaimsInvalid, match="mandatory claim at path"):
        _validate({"a": [[], [{}]]}, claims)              # an object without its key


@pytest.mark.parametrize("payload", [{}, {"degrees": [{}]}, {"degrees": [{"name": "x"}, {}]}],
                         ids=["no-array", "no-key", "no-key-in-any"])
def test_a_missing_key_on_the_way_is_still_a_missing_claim(payload):
    with pytest.raises(TypeMetadataClaimsInvalid, match="mandatory claim at path"):
        _validate(payload, TYPE_OF_EACH_DEGREE)


def test_a_missing_index_is_a_missing_claim_even_in_an_empty_array():
    with pytest.raises(TypeMetadataClaimsInvalid, match="mandatory claim at path"):
        _validate({"degrees": []}, [{"path": ["degrees", 0], "mandatory": True}])
