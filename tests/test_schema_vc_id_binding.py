"""
tests/test_schema_vc_id_binding.py — a ``JsonSchemaCredential`` must be the one its
``credentialSchema`` entry names (#409).

Without a ``digestSRI`` the schema host picks the bytes, so any signature-valid schema
credential could stand in for another. A schema credential that carries an ``id`` (or
``@id``) must carry the entry's; ``credentialSubject.id`` and the schema's ``$id`` are
free to differ (W3C VC JSON Schema, Example 4).
"""
from __future__ import annotations

import asyncio
import base64
import json

import pytest

from openvc.did.base import DidResolutionError, parse_did_document
from openvc.keys import P256SigningKey
from openvc.proof.vc_jwt import VcJwtProofSuite
from openvc.schema import (
    SchemaResolutionError,
    SchemaValidationError,
    validate_credential_schema,
    validate_credential_schema_async,
)

pytest.importorskip("jsonschema")

URL_A = "https://schemas.example/email"
URL_B = "https://schemas.example/anything"
ISSUER = "did:web:issuer.example"
AUTHORITY = "did:web:schema-authority.example"

DIALECT = "https://json-schema.org/draft/2020-12/schema"
STRICT = {
    "$schema": DIALECT,
    "type": "object",
    "properties": {"credentialSubject": {"type": "object", "required": ["emailAddress"]}},
}
PERMISSIVE = {"$schema": DIALECT, "type": "object"}


def _outer(subject=None, url=URL_A):
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:1",
        "type": ["VerifiableCredential"],
        "issuer": ISSUER,
        "credentialSubject": subject or {"emailAddress": "a@b.com"},
        "credentialSchema": {"id": url, "type": "JsonSchemaCredential"},
    }


def _schema_vc(identity, schema=STRICT):
    """A schema credential whose own identifier members are exactly *identity*."""
    return {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        **identity,
        "type": ["VerifiableCredential", "JsonSchemaCredential"],
        "issuer": AUTHORITY,
        "credentialSubject": {"type": "JsonSchema", "jsonSchema": schema},
    }


def _check(inner, *, is_async, url=URL_A):
    """Run the standalone check with *inner* as the already-verified schema credential."""
    outer = _outer(url=url)
    if not is_async:
        return validate_credential_schema(
            outer, resolve_credential_schema=lambda u: b"vc", verify_inner=lambda raw: inner)

    async def _resolve(u):
        return b"vc"

    async def _verify(raw):
        return inner

    return asyncio.run(validate_credential_schema_async(
        outer, resolve_credential_schema=_resolve, verify_inner=_verify))


both_lanes = pytest.mark.parametrize("is_async", [False, True], ids=["sync", "async"])


@both_lanes
@pytest.mark.parametrize("identity, message", [
    ({"id": URL_B}, "is not the entry's"),
    ({"id": URL_A + "/"}, "is not the entry's"),
    ({"id": URL_A.upper()}, "is not the entry's"),
    ({"@id": URL_B}, "is not the entry's"),
    ({"id": ""}, "is not the entry's"),
    ({"id": None}, "id must be a string"),
    ({"id": [URL_A]}, "id must be a string"),
    ({"id": {"id": URL_A}}, "id must be a string"),
    ({"id": URL_A, "@id": URL_B}, "!= @id"),
    ({"id": URL_B, "@id": URL_A}, "!= @id"),
], ids=["other", "slash", "case", "at-id", "empty", "null", "list", "object",
        "differ", "differ-swapped"])
def test_another_identity_is_refused(identity, message, is_async):
    with pytest.raises(SchemaResolutionError, match=message):
        _check(_schema_vc(identity), is_async=is_async)


@both_lanes
@pytest.mark.parametrize("identity", [
    {"id": URL_A}, {"@id": URL_A}, {"id": URL_A, "@id": URL_A}, {},
], ids=["id", "at-id", "both-equal", "none"])
def test_matching_or_absent_identity_is_accepted(identity, is_async):
    assert _check(_schema_vc(identity), is_async=is_async).schemas == (URL_A,)


@both_lanes
def test_the_specifications_example_4_shape_is_accepted(is_async):
    # The credential is named by the URL the entry points at; the subject and the schema
    # share another one. Comparing either of those with the entry would refuse this.
    credential_url = "https://example.com/credentials/3734"
    schema_url = "https://example.com/schemas/email-credential-schema.json"
    inner = _schema_vc({"id": credential_url}, {**STRICT, "$id": schema_url})
    inner["credentialSubject"]["id"] = schema_url
    assert _check(inner, is_async=is_async, url=credential_url).validated is True


def test_long_values_are_bounded_in_the_message():
    with pytest.raises(SchemaResolutionError) as caught:
        _check(_schema_vc({"id": "x" * 100_000}), is_async=False,
               url="https://schemas.example/" + "y" * 100_000)
    assert len(str(caught.value)) < 1000


# --------------------------------------------------------------------------- #
# End to end through the pipeline, with real signatures
# --------------------------------------------------------------------------- #

def _keys():
    """One signing key per DID and a registry that resolves both."""
    keys, docs = {}, {}
    for did in (ISSUER, AUTHORITY):
        vm = f"{did}#key-1"
        keys[did] = P256SigningKey.generate(kid=vm)
        docs[did] = parse_did_document({
            "id": did,
            "verificationMethod": [{"id": vm, "type": "JsonWebKey2020", "controller": did,
                                    "publicKeyJwk": keys[did].public_jwk()}],
            "assertionMethod": [vm],
            "authentication": [vm],
        })

    class _Registry:
        def supports(self, did):
            return did in docs

        def resolve(self, did):
            if did not in docs:
                raise DidResolutionError(f"unknown DID {did!r}")
            return docs[did]

    return keys, _Registry()


def _pipeline(outer_token, served, registry, *, is_async):
    if not is_async:
        from openvc import verify_credential
        return verify_credential(
            outer_token, resolver=registry, resolve_credential_schema=lambda u: served)

    from openvc.aio import as_async_resolver, verify_credential_async

    async def _resolve(u):
        return served

    return asyncio.run(verify_credential_async(
        outer_token, resolver=as_async_resolver(registry), resolve_credential_schema=_resolve))


@both_lanes
def test_pipeline_refuses_a_permissive_schema_credential_served_for_another(is_async):
    keys, registry = _keys()
    suite = VcJwtProofSuite()
    subject = {"name": "no email address"}      # satisfies B, not A
    outer = suite.sign(_outer(subject), signing_key=keys[ISSUER])

    genuine = suite.sign(_schema_vc({"id": URL_A}), signing_key=keys[AUTHORITY]).encode()
    with pytest.raises(SchemaValidationError):
        _pipeline(outer, genuine, registry, is_async=is_async)

    other = suite.sign(
        _schema_vc({"id": URL_B}, PERMISSIVE), signing_key=keys[AUTHORITY]).encode()
    with pytest.raises(SchemaResolutionError, match="is not the entry's"):
        _pipeline(outer, other, registry, is_async=is_async)


def _jwt_with_claims(claims, key):
    """A compact ES256 JWS over exactly *claims* (the suite's signer derives its own jti)."""
    def b64(data):
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    header = {"alg": "ES256", "typ": "JWT", "kid": key.kid}
    signing_input = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(claims).encode())}"
    return f"{signing_input}.{b64(key.sign(signing_input.encode()))}"


@both_lanes
def test_a_vc_jwt_named_only_by_jti_counts_as_having_no_id(is_async):
    # The documented residual, not extended here: the VC-JWT lane leaves `jti` out of the
    # credential, so there is no id to compare.
    keys, registry = _keys()
    outer = VcJwtProofSuite().sign(_outer(), signing_key=keys[ISSUER])
    served = _jwt_with_claims(
        {"iss": AUTHORITY, "jti": URL_B, "vc": _schema_vc({})}, keys[AUTHORITY]).encode()
    result = _pipeline(outer, served, registry, is_async=is_async)
    assert result.schema is not None and result.schema.schemas == (URL_A,)
