"""
tests/test_jwt_vc_issuer.py — SD-JWT VC / OID4VC issuer-key discovery via
/.well-known/jwt-vc-issuer (Etapa 8), and its opt-in use through the pipeline.

All offline: the https fetch is stubbed, so no network and no real well-known host.
"""
from __future__ import annotations

import asyncio

import pytest

from openvc import VerificationPolicy, verify_credential
from openvc.aio import verify_credential_async
from openvc.jwt_vc_issuer import (
    JwtVcIssuerError,
    jwt_vc_issuer_metadata_url,
    resolve_jwt_vc_issuer_key,
)
from openvc.keys import P256SigningKey
from openvc.proof.vc_jwt import VcJwtProofSuite
from openvc.verify import KeyResolutionFailed

ISS = "https://issuer.example"
VC2 = "https://www.w3.org/ns/credentials/v2"


# --------------------------------------------------------------------------- #
# metadata URL construction
# --------------------------------------------------------------------------- #

def test_metadata_url():
    wk = "/.well-known/jwt-vc-issuer"
    assert jwt_vc_issuer_metadata_url("https://ex.com") == f"https://ex.com{wk}"
    assert jwt_vc_issuer_metadata_url("https://ex.com/") == f"https://ex.com{wk}"
    assert jwt_vc_issuer_metadata_url("https://ex.com/tenant/1") == f"https://ex.com{wk}/tenant/1"
    with pytest.raises(JwtVcIssuerError):
        jwt_vc_issuer_metadata_url("http://ex.com")             # not https
    with pytest.raises(JwtVcIssuerError):
        jwt_vc_issuer_metadata_url("did:web:ex.com")


@pytest.mark.parametrize("iss, url", [
    ("https://ex.com/tenant/1/", "https://ex.com/.well-known/jwt-vc-issuer/tenant/1"),
    ("https://ex.com/tenant//", "https://ex.com/.well-known/jwt-vc-issuer/tenant"),
    ("https://ex.com//", "https://ex.com/.well-known/jwt-vc-issuer"),
    ("https://ex.com:8443/a/", "https://ex.com:8443/.well-known/jwt-vc-issuer/a"),
    # only what ends the path: not a slash inside it, nor an encoded one
    ("https://ex.com//a//b", "https://ex.com/.well-known/jwt-vc-issuer//a//b"),
    ("https://ex.com/a%2F", "https://ex.com/.well-known/jwt-vc-issuer/a%2F"),
])
def test_metadata_url_drops_the_slash_that_ends_the_path(iss, url):
    # draft-ietf-oauth-sd-jwt-vc-28 §4.1: "any terminating / MUST be removed before
    # inserting /.well-known/". Before 1.39.1 openvc asked for ".../jwt-vc-issuer/tenant/1/".
    assert jwt_vc_issuer_metadata_url(iss) == url


# --------------------------------------------------------------------------- #
# key resolution
# --------------------------------------------------------------------------- #

def _fetch(mapping):
    def fetch(url):
        try:
            return mapping[url]
        except KeyError:
            raise AssertionError(f"unexpected fetch {url!r}")
    return fetch


def test_resolve_inline_jwks_by_kid():
    jwk = {"kty": "EC", "crv": "P-256", "x": "a", "y": "b", "kid": "k1"}
    fetch = _fetch({f"{ISS}/.well-known/jwt-vc-issuer": {"issuer": ISS, "jwks": {"keys": [jwk]}}})
    assert resolve_jwt_vc_issuer_key(ISS, "k1", fetch=fetch) == jwk


def test_resolve_via_jwks_uri_single_key_no_kid():
    jwk = {"kty": "EC", "crv": "P-256", "x": "a", "y": "b"}
    fetch = _fetch({
        f"{ISS}/.well-known/jwt-vc-issuer": {"issuer": ISS, "jwks_uri": f"{ISS}/jwks"},
        f"{ISS}/jwks": {"keys": [jwk]},
    })
    assert resolve_jwt_vc_issuer_key(ISS, None, fetch=fetch) == jwk


def test_resolve_rejects_issuer_mismatch():
    fetch = _fetch({f"{ISS}/.well-known/jwt-vc-issuer":
                    {"issuer": "https://evil.example", "jwks": {"keys": [{"kty": "EC"}]}}})
    with pytest.raises(JwtVcIssuerError, match="issuer"):
        resolve_jwt_vc_issuer_key(ISS, None, fetch=fetch)


def test_resolve_rejects_missing_kid_and_ambiguous_and_private():
    base = f"{ISS}/.well-known/jwt-vc-issuer"
    with pytest.raises(JwtVcIssuerError, match="kid"):
        resolve_jwt_vc_issuer_key(ISS, "want", fetch=_fetch(
            {base: {"issuer": ISS, "jwks": {"keys": [{"kty": "EC", "kid": "other"}]}}}))
    with pytest.raises(JwtVcIssuerError, match="multiple"):
        resolve_jwt_vc_issuer_key(ISS, None, fetch=_fetch(
            {base: {"issuer": ISS, "jwks": {"keys": [{"kty": "EC"}, {"kty": "EC"}]}}}))
    with pytest.raises(JwtVcIssuerError, match="public"):
        resolve_jwt_vc_issuer_key(ISS, None, fetch=_fetch(
            {base: {"issuer": ISS, "jwks": {"keys": [{"kty": "EC", "d": "secret"}]}}}))
    with pytest.raises(JwtVcIssuerError, match="jwks"):
        resolve_jwt_vc_issuer_key(ISS, None, fetch=_fetch({base: {"issuer": ISS}}))


# --------------------------------------------------------------------------- #
# pipeline integration (opt-in)
# --------------------------------------------------------------------------- #

def _https_issuer_token(iss=ISS):
    sk = P256SigningKey.generate(kid="key-1")
    cred = {
        "@context": [VC2], "id": "urn:uuid:1", "type": ["VerifiableCredential"],
        "issuer": iss, "credentialSubject": {"id": "did:example:subject"},
    }
    token = VcJwtProofSuite().sign(cred, signing_key=sk)
    jwk = dict(sk.public_jwk(), kid="key-1")
    return token, jwk


def test_pipeline_resolves_https_issuer_via_well_known():
    token, jwk = _https_issuer_token()
    fetch = _fetch({f"{ISS}/.well-known/jwt-vc-issuer": {"issuer": ISS, "jwks": {"keys": [jwk]}}})
    result = verify_credential(token, jwt_vc_issuer_fetch=fetch,
                               policy=VerificationPolicy(require_status=False))
    assert result.format == "vc-jwt" and result.issuer == ISS


@pytest.mark.parametrize("lane", ["sync", "async"])
@pytest.mark.parametrize("iss, named, verifies", [
    (f"{ISS}/tenant/", f"{ISS}/tenant/", True),
    (f"{ISS}/tenant", f"{ISS}/tenant", True),
    (f"{ISS}/tenant/", f"{ISS}/tenant", False),
    (f"{ISS}/tenant", f"{ISS}/tenant/", False),
])
def test_pipeline_two_issuers_that_share_a_metadata_url_are_not_confused(
        lane, iss, named, verifies):
    # §4.3: the `issuer` in the document "MUST be identical" to `iss`. The slash is dropped
    # to build the URL only, never to compare the two.
    token, jwk = _https_issuer_token(iss)
    fetch = _fetch({f"{ISS}/.well-known/jwt-vc-issuer/tenant":
                    {"issuer": named, "jwks": {"keys": [jwk]}}})

    async def fetch_async(url):
        return fetch(url)

    def verify():
        if lane == "sync":
            return verify_credential(token, jwt_vc_issuer_fetch=fetch)
        return asyncio.run(verify_credential_async(token, jwt_vc_issuer_fetch=fetch_async))

    if verifies:
        assert verify().issuer == iss
    else:
        with pytest.raises(KeyResolutionFailed, match="metadata issuer .* != token iss"):
            verify()


def test_pipeline_https_issuer_without_fetch_fails_closed():
    token, _ = _https_issuer_token()
    with pytest.raises(KeyResolutionFailed, match="https"):
        verify_credential(token, policy=VerificationPolicy(require_status=False))


def test_pipeline_https_issuer_substitution_rejected():
    token, jwk = _https_issuer_token()
    fetch = _fetch({f"{ISS}/.well-known/jwt-vc-issuer":
                    {"issuer": "https://evil.example", "jwks": {"keys": [jwk]}}})
    with pytest.raises(KeyResolutionFailed):
        verify_credential(token, jwt_vc_issuer_fetch=fetch,
                          policy=VerificationPolicy(require_status=False))


def test_pipeline_wraps_fetch_ssrf_error_as_key_resolution_failed():
    # the SSRF-guarded fetch raises UnsafeUrlError (a DidError); the pipeline must
    # surface it as KeyResolutionFailed, not leak the raw fetch exception
    from openvc.fetch import UnsafeUrlError

    token, _ = _https_issuer_token()

    def fetch(url):
        raise UnsafeUrlError("resolved to a blocked internal address")

    with pytest.raises(KeyResolutionFailed):
        verify_credential(token, jwt_vc_issuer_fetch=fetch,
                          policy=VerificationPolicy(require_status=False))
