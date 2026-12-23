"""
tests/test_return_contract.py — the frozen return-object contract (issue #7).

`verify_credential` returns a `VerificationResult`, takes a `VerificationPolicy`, and
each proof suite returns a `Verified*` dataclass. Downstream code (openbadgeslib, EUDI
verifiers) destructures these, so their SHAPE is public API: changing a field is a
breaking change that must be a deliberate, CHANGELOG-noted decision. This test pins
the exact fields so an accidental change fails loudly, and enforces the add-only rule
(new fields must default, so old constructions keep working).
"""
from __future__ import annotations

import dataclasses as dc

import pytest

from openvc.mdoc import VerifiedMdoc
from openvc.openid4vci import (
    CredentialIssuerMetadata,
    CredentialOffer,
    CredentialRequest,
    ProofKeyContext,
    UnverifiedKeyAttestation,
    VerifiedProof,
)
from openvc.proof.data_integrity import VerifiedDataIntegrity
from openvc.proof.ecdsa_sd import VerifiedSdCredential
from openvc.proof.sd_jwt import SdProvenance, VerifiedSdJwt
from openvc.proof.vc_jwt import VerifiedCredential
from openvc.proof.vp_jwt import VerifiedPresentation
from openvc.type_metadata import TypeMetadataResult
from openvc.verify import VerificationPolicy, VerificationResult

# The pinned public shape. To change a line here you must also add a CHANGELOG note —
# that is the point: the field list is frozen API toward 1.0.
CONTRACT = {
    VerificationResult: ["format", "credential", "issuer", "subject", "claims",
                         "key_bound", "status", "schema", "raw", "expired"],
    VerificationPolicy: ["leeway_s", "expected_types", "expected_vct", "audience",
                         "nonce", "require_key_binding", "proof_purpose",
                         "require_status", "require_schema", "now",
                         "require_status_issuer_binding", "status_issuer_allowlist",
                         "require_not_expired", "require_not_revoked",
                         "kb_max_age_s", "allow_pq"],
    VerifiedCredential: ["credential", "issuer", "subject", "claims", "expired"],
    VerifiedDataIntegrity: ["credential", "issuer", "subject", "proof", "expired"],
    VerifiedSdCredential: ["credential", "issuer", "subject", "proof", "expired"],
    VerifiedSdJwt: ["claims", "issuer", "vct", "key_bound", "confirmation", "expired",
                    "vcdm", "typ", "provenance"],
    SdProvenance: ["disclosed", "undisclosed", "members"],
    TypeMetadataResult: ["vct", "documents", "claims", "unconfirmed_mandatory"],
    VerifiedPresentation: ["holder", "credentials", "claims", "vp"],
    VerifiedMdoc: ["doc_type", "namespaces", "device_signed", "issuer_key", "validity",
                   "ds_subject", "anchor_subject"],
    VerifiedProof: ["public_jwk", "thumbprint", "alg", "key_source", "issued_at",
                    "nonce", "client_id", "key_attestation", "header", "claims"],
    CredentialRequest: ["credential_configuration_id", "credential_identifier",
                        "proof_type", "proofs", "response_encryption", "raw"],
    CredentialOffer: ["credential_issuer", "credential_configuration_ids", "grants",
                      "raw"],
    CredentialIssuerMetadata: ["credential_issuer", "credential_endpoint",
                               "authorization_servers", "nonce_endpoint",
                               "deferred_credential_endpoint",
                               "notification_endpoint",
                               "credential_configurations_supported", "batch_size",
                               "raw"],
    UnverifiedKeyAttestation: ["attested_keys", "key_storage", "user_authentication",
                               "certification", "nonce", "status", "issued_at",
                               "expires_at", "header", "claims"],
    ProofKeyContext: ["kid", "alg", "header", "key_attestation", "credential_issuer",
                      "index"],
}

# Dataclasses whose EVERY field must default — the add-only rule. A consumer that
# constructs one positionally keeps working when a field is appended.
ADD_ONLY = [VerifiedProof, CredentialRequest, UnverifiedKeyAttestation, ProofKeyContext,
            CredentialOffer, CredentialIssuerMetadata, SdProvenance]


@pytest.mark.parametrize("cls", ADD_ONLY, ids=[c.__name__ for c in ADD_ONLY])
def test_every_field_defaults_so_the_shape_stays_add_only(cls):
    missing = [f.name for f in dc.fields(cls)
               if f.default is dc.MISSING and f.default_factory is dc.MISSING]
    assert not missing, f"{cls.__name__} fields without a default break add-only: {missing}"


@pytest.mark.parametrize("cls,expected", list(CONTRACT.items()),
                         ids=[c.__name__ for c in CONTRACT])
def test_return_object_shape_is_frozen(cls, expected):
    actual = [f.name for f in dc.fields(cls)]
    assert actual == expected, (
        f"{cls.__name__} return-object shape changed to {actual} — update the pinned "
        "contract AND add a CHANGELOG note (breaking for consumers who destructure it)")
    assert cls.__dataclass_params__.frozen, f"{cls.__name__} must stay frozen (immutable)"


def test_verification_policy_is_add_only():
    # Every VerificationPolicy field must default, so a caller's existing construction
    # keeps working when a new policy knob is added (add-only invariant).
    missing = [f.name for f in dc.fields(VerificationPolicy)
               if f.default is dc.MISSING and f.default_factory is dc.MISSING]
    assert not missing, f"VerificationPolicy fields without a default break add-only: {missing}"


SUITE_RESULTS = [VerifiedCredential, VerifiedDataIntegrity, VerifiedSdCredential,
                 VerifiedSdJwt]


@pytest.mark.parametrize("cls", SUITE_RESULTS, ids=[c.__name__ for c in SUITE_RESULTS])
def test_suite_expired_field_defaults_false(cls):
    # 1.30.0 appended `expired` to the suite results; it must default (add-only), and
    # to False, so a consumer constructing one positionally keeps a non-expired result
    field = {f.name: f for f in dc.fields(cls)}["expired"]
    assert field.default is False


@pytest.mark.parametrize("cls,name", [(VerifiedSdJwt, "provenance"),
                                      (TypeMetadataResult, "unconfirmed_mandatory")])
def test_what_type_metadata_needs_defaults_to_not_known(cls, name):
    # 1.40.0 appended both. None is "nobody recorded it", which is not "there was nothing".
    assert {f.name: f for f in dc.fields(cls)}[name].default is None


def test_verification_result_optional_outputs_default():
    # The non-core outputs must default so the constructor stays back-compatible as
    # new outputs (like `schema` was) are added.
    optional = {"claims", "key_bound", "status", "schema", "raw"}
    for f in dc.fields(VerificationResult):
        if f.name in optional:
            assert f.default is not dc.MISSING or f.default_factory is not dc.MISSING, \
                f"VerificationResult.{f.name} must have a default"
