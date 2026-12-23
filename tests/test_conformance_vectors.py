"""
tests/test_conformance_vectors.py — a wire-format drift alarm for the two IETF
formats openvc implements that are still pre-RFC (issue #13).

TRACKED DRAFT VERSIONS: ``SD_JWT_VC_DRAFT`` (its base, SD-JWT, is RFC 9901) and
``STATUS_LIST_DRAFT``, below. Both texts are IESG-approved and in the RFC Editor queue as of
2026-12-23, with no RFC number yet; swapping the citations for the RFCs is #127. When either
advances: read the diff, handle each normative change, then move the constant and every
citation that ``test_the_tree_cites_only_the_pinned_revisions`` reports.

Late drafts still shift small normative details (the ``typ`` header, claim names,
the reference shape, status values). This test pins the wire details openvc emits
and accepts, plus the module constants that carry them, so a change — in openvc, or
one a new draft requires openvc to make — fails loudly and prompts a review. It is a
regression/drift alarm on the wire contract; it is not a cross-implementation interop
suite (that would vendor another implementation's signed vectors — a larger follow-up).
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from openvc.proof._jws import parse_compact
from openvc.proof.sd_jwt import (
    _ACCEPTED_ISSUER_TYP,
    _ISSUER_TYP,
    _KB_TYP,
    _SD_JWT_VC_NON_DISCLOSABLE,
    SdJwtError,
    SdJwtVcProofSuite,
)
from openvc.status import (
    STATUS_INVALID,
    STATUS_LIST_JWT_TYP,
    STATUS_SUSPENDED,
    STATUS_VALID,
    build_status_list_token,
    build_token_status_reference,
    check_token_status,
    new_status_list,
    parse_token_status_ref,
    set_status,
    verify_status_list_token,
)

# The revisions openvc is written against, and the only ones the tree may cite.
SD_JWT_VC_DRAFT = "draft-ietf-oauth-sd-jwt-vc-28"
STATUS_LIST_DRAFT = "draft-ietf-oauth-status-list-22"

TOKEN_URI = "https://issuer.example/statuslist/1"


def _p256(kid="did:example:issuer#k"):
    from openvc.keys import P256SigningKey
    return P256SigningKey.generate(kid=kid)


# --------------------------------------------------------------------------- #
# the citations: one revision of each draft, everywhere
# --------------------------------------------------------------------------- #

_ROOT = Path(__file__).parent.parent
# Every file that says what openvc does now in terms of the drafts. Point-in-time records are
# not among them: a CHANGELOG entry or an ADR keeps the revision it was written against. Nor is
# this file, which holds the stale samples of the scanner's own test.
_CITING_FILES = [
    path for pattern in ("README.md", "SECURITY.md", "src/**/*.py", "tests/*.py", "examples/*",
                         "wiki/*.md", "docs/index.md", "docs/ROADMAP.md", "docs/api/*.md",
                         "docs/audit/*.md")
    for path in sorted(_ROOT.glob(pattern))
    if path.suffix in (".md", ".py") and path.name != Path(__file__).name]
# A citation is a full draft name with its revision, or the shorthand `draft-NN §x.y`, which the
# tree uses for the SD-JWT VC draft only. "draft-19 dropped the old typ" names no section: that
# is history, it stays true, and it is not a citation.
_CITATION = re.compile(
    r"draft-ietf-oauth-(?:sd-jwt-vc|status-list)-\d\d|\bdraft-\d\d(?=[\s#]+§)")
_PINNED = {SD_JWT_VC_DRAFT, STATUS_LIST_DRAFT, "draft-" + SD_JWT_VC_DRAFT[-2:]}


def _stale_citations(text: str) -> list[str]:
    return [cited for cited in _CITATION.findall(text) if cited not in _PINNED]


@pytest.mark.parametrize("text, stale", [
    (f"{SD_JWT_VC_DRAFT} §2.2.1 and {STATUS_LIST_DRAFT}, in the queue", []),
    (f"(draft-{SD_JWT_VC_DRAFT[-2:]} §2.2.2.3)", []),
    ("draft-ietf-oauth-sd-jwt-vc-19 §2.2.1", ["draft-ietf-oauth-sd-jwt-vc-19"]),
    ("**draft-ietf-oauth-status-list-21 §4.1**", ["draft-ietf-oauth-status-list-21"]),
    ("(draft-18 §2.2.2.2)", ["draft-18"]),
    ("    # typed by draft-19\n    # §2.2.1", ["draft-19"]),
    ("draft-06 renamed it and draft-19 dropped the transitional acceptance", []),
    ("https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/", []),
])
def test_stale_citation_scanner(text, stale):
    assert _stale_citations(text) == stale


def test_the_tree_cites_only_the_pinned_revisions():
    stale = {str(path.relative_to(_ROOT)): found for path in _CITING_FILES
             if (found := _stale_citations(path.read_text(encoding="utf-8")))}
    assert stale == {}


@pytest.mark.parametrize("path, draft", [
    ("src/openvc/proof/sd_jwt.py", SD_JWT_VC_DRAFT),
    ("src/openvc/type_metadata.py", SD_JWT_VC_DRAFT),
    ("src/openvc/status/token_status_list.py", STATUS_LIST_DRAFT),
    ("wiki/SD-JWT-VC.md", SD_JWT_VC_DRAFT),
    ("wiki/Status-Lists.md", STATUS_LIST_DRAFT),
])
def test_the_format_modules_and_pages_name_their_revision(path, draft):
    assert _ROOT / path in _CITING_FILES                 # the scan above does read them
    assert draft in (_ROOT / path).read_text(encoding="utf-8")


# --------------------------------------------------------------------------- #
# SD-JWT VC (SD_JWT_VC_DRAFT)
# --------------------------------------------------------------------------- #

def test_sd_jwt_vc_wire_constants_match_the_draft():
    assert _ISSUER_TYP == "dc+sd-jwt"                     # current draft media type
    # accepted for W3C VCDM payloads only (VC-JOSE-COSE §6.1.3; #264)
    assert "vc+sd-jwt" in _ACCEPTED_ISSUER_TYP
    assert _KB_TYP == "kb+jwt"


def test_sd_jwt_vc_issued_vector_conforms_and_verifies():
    key = _p256()
    claims = {"iss": "did:example:issuer", "sub": "did:example:alice",
              "given_name": "Ada", "email": "a@b.com"}
    sd_jwt = SdJwtVcProofSuite().issue(
        claims, signing_key=key, vct="https://example.com/ExampleCredential",
        disclosable=["given_name"])

    assert "~" in sd_jwt                                  # issuer-jwt ~ disclosures ~ [kb]
    issuer_jwt = sd_jwt.split("~", 1)[0]
    header, payload, _, _ = parse_compact(issuer_jwt)
    assert header["typ"] == "dc+sd-jwt"                   # draft typ header
    assert header["alg"] == "ES256"
    assert "_sd_alg" in payload and payload["_sd_alg"] == "sha-256"
    assert "_sd" in payload                               # selective-disclosure digests
    assert "vct" in payload                               # SD-JWT VC type claim

    verified = SdJwtVcProofSuite().verify(sd_jwt, public_key_jwk=key.public_jwk())
    assert verified.claims["given_name"] == "Ada"         # the disclosed claim is recovered


def test_sd_jwt_vc_non_disclosable_claims_are_the_drafts_list():
    # §2.2.2.3: these "MUST NOT be included in Disclosures". Of the registered claims it names,
    # only `sub` and `iat` MAY be.
    assert _SD_JWT_VC_NON_DISCLOSABLE == {
        "iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status"}


def test_sd_jwt_vc_refusal_cites_the_pinned_revision():
    # The one citation a caller sees at run time.
    with pytest.raises(SdJwtError, match=re.escape(f"({SD_JWT_VC_DRAFT} §2.2.2.3)")):
        SdJwtVcProofSuite().issue(
            {"iss": "did:example:issuer"}, signing_key=_p256(),
            vct="https://example.com/ExampleCredential", disclosable=["exp"], expires_in_s=60)


def test_sd_jwt_vc_cnf_needs_no_sub():
    # §2.2.2.3.1 lifts the RFC 7800 §3 rule that a JWT with a `cnf` also has a `sub` or an
    # `iss`. openvc never asked for the `sub`. It does ask for the `iss`, `cnf` or not: that
    # is how it finds the issuer's key.
    issuer, holder, suite = _p256(), _p256("holder#k"), SdJwtVcProofSuite()
    issued = suite.issue(
        {"iss": "did:example:issuer"}, signing_key=issuer,
        vct="https://example.com/ExampleCredential", holder_jwk=holder.public_jwk())
    presented = suite.create_presentation(
        issued, holder_key=holder, audience="https://verifier.example", nonce="n-1")
    verified = suite.verify(
        presented, public_key_jwk=issuer.public_jwk(), require_key_binding=True,
        audience="https://verifier.example", nonce="n-1")
    assert verified.key_bound is True
    assert "sub" not in verified.claims


# --------------------------------------------------------------------------- #
# IETF Token Status List (STATUS_LIST_DRAFT)
# --------------------------------------------------------------------------- #

def test_status_list_wire_constants_match_the_draft():
    assert STATUS_LIST_JWT_TYP == "statuslist+jwt"
    assert (STATUS_VALID, STATUS_INVALID, STATUS_SUSPENDED) == (0x00, 0x01, 0x02)


def test_status_list_reference_shape_conforms():
    ref = build_token_status_reference(uri=TOKEN_URI, index=7)
    # a referenced token carries: status.status_list.{idx, uri}
    assert ref == {"status": {"status_list": {"idx": 7, "uri": TOKEN_URI}}}
    parsed = parse_token_status_ref(ref)
    assert parsed is not None and parsed.index == 7 and parsed.uri == TOKEN_URI


def test_status_list_token_vector_conforms_and_verifies():
    key = _p256()
    lst = new_status_list(64, bits=2)
    set_status(lst, 3, STATUS_INVALID, bits=2)
    token = build_status_list_token(
        signing_key=key, uri=TOKEN_URI, status_list=lst, bits=2, issuer="did:example:issuer")

    header, payload, _, _ = parse_compact(token)
    assert header["typ"] == "statuslist+jwt"             # draft typ header
    assert payload["sub"] == TOKEN_URI                   # sub == the list URI (anti-swap)
    sl = payload["status_list"]
    assert sl["bits"] == 2 and isinstance(sl["lst"], str)  # {bits, lst} member

    claims = verify_status_list_token(
        token, public_key_jwk=key.public_jwk(), expected_uri=TOKEN_URI)
    result = check_token_status(
        {"status": {"status_list": {"idx": 3, "uri": TOKEN_URI}}},
        resolve_status_list_token=lambda _uri: claims)
    assert result is not None and result.revoked          # index 3 -> INVALID -> revoked
