"""
tests/test_integrity_hash_once.py — the document behind an integrity value is hashed once
(#483).

``digestSRI`` comes from the credential, and ``vct#integrity`` / ``extends#integrity`` from the
credential or a type document. Each can list any number of ``<alg>-<hash>`` options, so the
number of options must not multiply the work on the document. The rule itself is W3C SRI's: any
option of the strongest algorithm present is enough, and a weaker one never counts.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json

import pytest

from openvc import schema
from openvc.schema import (
    SchemaResolutionError,
    validate_credential_schema,
    validate_credential_schema_async,
)
from openvc.type_metadata import TypeMetadataResolutionError, validate_type_metadata

URL = "https://types.example/a"
CHILD = "https://types.example/child"
# A JSON Schema and a Type Metadata document at once, so every way in can read it.
DOCUMENT = json.dumps({"$schema": "https://json-schema.org/draft/2020-12/schema",
                       "type": "object", "vct": URL}).encode()
MANY = 200


def _sri(alg, data=DOCUMENT):
    return f"{alg}-{base64.b64encode(hashlib.new(alg, data).digest()).decode()}"


def _wrong(alg):
    return _sri(alg, b"another document")


def _many(alg):
    """Options of other documents, no two alike: a repeated one could be compared once."""
    return " ".join(_sri(alg, b"%d" % n) for n in range(MANY))


def _credential(value):
    return {"credentialSchema": {"id": URL, "type": "JsonSchema", "digestSRI": value}}


def _digest_sri(value):
    validate_credential_schema(_credential(value), resolve_credential_schema=lambda url: DOCUMENT)


def _digest_sri_async(value):
    async def resolve(url):
        return DOCUMENT
    asyncio.run(validate_credential_schema_async(
        _credential(value), resolve_credential_schema=resolve))


def _vct_integrity(value):
    validate_type_metadata({}, vct=URL, vct_integrity=value, resolve=lambda url: DOCUMENT)


def _extends_integrity(value):
    child = json.dumps({"vct": CHILD, "extends": URL, "extends#integrity": value}).encode()
    validate_type_metadata({}, vct=CHILD, resolve=lambda url: child if url == CHILD else DOCUMENT)


SCHEMA_WAYS = (_digest_sri, _digest_sri_async)
each_way = pytest.mark.parametrize("way, error", [
    *((way, SchemaResolutionError) for way in SCHEMA_WAYS),
    (_vct_integrity, TypeMetadataResolutionError),
    (_extends_integrity, TypeMetadataResolutionError),
])


@pytest.fixture
def hashed(monkeypatch):
    """The algorithm of every hash of the document, in order."""
    calls = []

    def counted(alg, function):
        def hash_(data):
            assert data == DOCUMENT
            calls.append(alg)
            return function(data)
        return hash_

    for alg, function in list(schema._SRI_HASHES.items()):
        monkeypatch.setitem(schema._SRI_HASHES, alg, counted(alg, function))
    return calls


# --------------------------------------------------------------------------- #
# the work
# --------------------------------------------------------------------------- #

@each_way
@pytest.mark.parametrize("alg", ["sha256", "sha384", "sha512"])
def test_many_options_cost_one_hash(way, error, alg, hashed):
    with pytest.raises(error, match="does not match its digestSRI") as caught:
        way(_many(alg))
    assert caught.type is error
    assert hashed == [alg]


@each_way
def test_the_right_option_after_many_others_costs_one_hash(way, error, hashed):
    if way in SCHEMA_WAYS:
        pytest.importorskip("jsonschema")            # accepted, so the schema is then applied
    way(f"{_many('sha256')} {_many('sha512')} {_sri('sha512')} {_many('sha384')}")
    assert hashed == ["sha512"]                      # the weaker ones are never computed


# --------------------------------------------------------------------------- #
# the verdicts, which are those of 1.39.0
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("value", [
    _sri("sha256"),
    _sri("sha384"),
    _sri("sha512"),
    f"{_sri('sha512')} {_wrong('sha512')}",
    f"{_wrong('sha512')} {_sri('sha512')}",
    f"sha512-AAAA {_sri('sha512')}",                          # one of another length is just wrong
    f"{_wrong('sha256')} {_wrong('sha384')} {_sri('sha512')}",
    f"{_sri('sha384')} {_wrong('sha256')}",
    f"sha512 sha512- sha512-A md5-AAAA {_sri('sha384')}",     # what cannot be read is skipped
    f" \t{_sri('sha256')}\n",
])
def test_one_right_option_of_the_strongest_algorithm_is_enough(value):
    schema._verify_sri(DOCUMENT, value, URL)


@pytest.mark.parametrize("value", [
    f"{_sri('sha256')} {_wrong('sha512')}",                   # a weaker one never counts
    f"{_wrong('sha512')} {_sri('sha384')} {_sri('sha256')}",
    f"{_sri('sha256')} {_wrong('sha384')}",
    f"{_sri('sha256')} sha512-AAAA",                          # nor beside one of another length
    "sha512-" + _sri("sha256").partition("-")[2],             # the digest of another algorithm
    "sha256-" + _sri("sha512").partition("-")[2],
    f"sha256-{_sri('sha512').partition('-')[2]} {_wrong('sha512')}",
    "sha384-" + base64.b64encode(hashlib.sha384(DOCUMENT).digest()[:-3]).decode(),
    "sha384-" + base64.b64encode(hashlib.sha384(DOCUMENT).digest() + b"abc").decode(),
    "sha512-====",
])
def test_anything_else_is_refused(value):
    with pytest.raises(SchemaResolutionError, match="does not match its digestSRI") as caught:
        schema._verify_sri(DOCUMENT, value, URL)
    assert caught.type is SchemaResolutionError


# --------------------------------------------------------------------------- #
# the error for a value with nothing to compare
# --------------------------------------------------------------------------- #

@each_way
def test_a_long_unreadable_value_is_cut_in_the_error(way, error, hashed):
    with pytest.raises(error, match="unparseable digestSRI") as caught:
        way("x" * 500_000)
    assert caught.type is error
    assert len(str(caught.value)) < 600
    assert hashed == []


@pytest.mark.parametrize("value", ["not-a-real-sri", "sha512", "md5-AAAA", "x" * 200])
def test_a_short_one_is_shown_whole(value):
    with pytest.raises(SchemaResolutionError) as caught:
        schema._verify_sri(DOCUMENT, value, URL)
    assert str(caught.value) == f"schema {URL!r} has an unparseable digestSRI {value!r}"


def test_the_cut_is_at_200_characters():
    with pytest.raises(SchemaResolutionError) as caught:
        schema._verify_sri(DOCUMENT, "x" * 201, URL)
    assert str(caught.value) == (
        f"schema {URL!r} has an unparseable digestSRI {'x' * 200!r}... (201 chars)")
