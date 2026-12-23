"""
tests/test_rp_registration_empty_meta.py — an empty list in a requested DCQL ``meta`` is
never covered by a relying-party registration (``openvc.rp_registration``, issue #408).

OpenID4VP 1.0 defines ``vct_values`` and ``type_values`` as non-empty arrays (and each
``type_values`` member as a non-empty array). ``all([])`` is true, so an empty one passed
the subset test, and a wallet reading ``[]`` as "any type" would have been asked for more
than was registered.

The scope check reads an already-verified registration, so these parse an unsigned token.
"""
from __future__ import annotations

import base64
import json

import pytest

from openvc.rp_registration import (
    RpRegistrationError,
    check_request_within_registration,
    parse_rp_registration_certificate,
)


def _b64url(obj: object) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode("ascii")


def _check(registered_meta: dict, requested_meta: dict) -> None:
    """One registered entry against one query; format and claim path always match, so
    ``meta`` is the only thing that can refuse."""
    entry = {"format": "dc+sd-jwt", "meta": registered_meta, "claim": [{"path": ["a"]}]}
    token = ".".join((
        _b64url({"typ": "rc-wrp+jwt", "alg": "ES256"}),
        _b64url({"sub": "VATES-B12345678", "credentials": [entry]}),
        _b64url("unchecked"),
    ))
    check_request_within_registration(
        parse_rp_registration_certificate(token),
        {"credentials": [{"id": "q", "format": "dc+sd-jwt", "meta": requested_meta,
                          "claims": [{"path": ["a"]}]}]})


@pytest.mark.parametrize("key,registered,requested", [
    pytest.param("vct_values", ["urn:eudi:pid:1"], [], id="empty-vs-listed"),
    pytest.param("vct_values", [], [], id="empty-vs-empty"),
    pytest.param("vct_values", "urn:eudi:pid:1", [], id="empty-vs-scalar"),
    pytest.param("vct_values", ["urn:eudi:pid:1"], (), id="empty-tuple"),
    pytest.param("another_key", ["a"], [], id="empty-under-another-key"),
    pytest.param("type_values", [["IDCredential"]], [], id="empty-type-values"),
    pytest.param("type_values", [["IDCredential"]], [[]], id="empty-member-vs-listed"),
    pytest.param("type_values", [[]], [[]], id="empty-member-vs-empty-member"),
    pytest.param("type_values", [["IDCredential"]], [["IDCredential"], []],
                 id="one-empty-member-vs-listed"),
    pytest.param("type_values", [["IDCredential"], []], [["IDCredential"], []],
                 id="one-empty-member-vs-equal"),
    pytest.param("type_values", [[], ["IDCredential"]], [[], ["IDCredential"]],
                 id="empty-first-member-vs-equal"),
])
def test_an_empty_requested_list_is_never_covered(key, registered, requested):
    with pytest.raises(RpRegistrationError, match="with meta"):
        _check({key: registered}, {key: requested})


def test_one_empty_list_refuses_a_meta_whose_other_keys_are_covered():
    with pytest.raises(RpRegistrationError, match="with meta"):
        _check({"doctype_value": "d", "vct_values": ["v"]},
               {"doctype_value": "d", "vct_values": []})


@pytest.mark.parametrize("registered,requested", [
    pytest.param({"vct_values": ["a", "b"]}, {"vct_values": ["a", "b"]}, id="equal-list"),
    pytest.param({"vct_values": ["a", "b"]}, {"vct_values": ["b"]}, id="proper-subset"),
    pytest.param({"type_values": [["IDCredential"]]}, {"type_values": [["IDCredential"]]},
                 id="equal-type-values"),
    pytest.param({"doctype_value": "d"}, {"doctype_value": "d"}, id="scalar"),
    pytest.param({"another_key": [0, 1]}, {"another_key": [0]}, id="falsy-member"),
    pytest.param({"flag": 0}, {"flag": 0}, id="falsy-scalar"),
    pytest.param({}, {}, id="empty-meta"),
])
def test_what_was_covered_stays_covered(registered, requested):
    _check(registered, requested)
