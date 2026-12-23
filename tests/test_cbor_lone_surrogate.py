"""
tests/test_cbor_lone_surrogate.py — ``cbor.encode`` refuses a ``str`` holding a lone UTF-16
surrogate with :class:`~openvc.cbor.CborError` (#393).

Decoded CBOR text went through a strict UTF-8 decoder, so what reaches the encoder unchecked
is the caller's own: the ``nonce`` and ``expected_origins`` that go verbatim into the Digital
Credentials API ``SessionTranscript`` of an ``mso_mdoc`` query. A JSON session store can hand
either back holding ``"\\ud800"``.
"""
from __future__ import annotations

import base64
import datetime as dt

import pytest

from openvc import cbor, mdoc
from openvc.openid4vp import dcapi_session_transcript, verify_vp_token

ORIGIN = "https://verifier.example"
NONCE = "abcdefgh-nonce-0123456789"
MARKER = "do-not-echo"
BAD = MARKER + "\ud800"


@pytest.mark.parametrize("obj", [
    pytest.param(BAD, id="top-level"),
    pytest.param(["ok", BAD], id="list"),
    pytest.param(("ok", BAD), id="tuple"),
    pytest.param({"k": BAD}, id="map-value"),
    pytest.param({BAD: 1}, id="map-key"),
    pytest.param(cbor.CborTag(24, BAD), id="tag"),
    pytest.param([{"k": [cbor.CborTag(0, BAD)]}], id="nested"),
])
def test_encode_refuses_a_lone_surrogate_typed(obj):
    with pytest.raises(cbor.CborError) as excinfo:
        cbor.encode(obj)
    assert type(excinfo.value) is cbor.CborError
    message = str(excinfo.value)
    assert f"a CBOR text string holds a lone UTF-16 surrogate (U+D800 at index {len(MARKER)})" \
        in message
    assert MARKER not in message


def test_encode_does_not_repair_a_split_surrogate_pair():
    # two code points that UTF-16 would join into one: refused, not joined
    with pytest.raises(cbor.CborError, match="lone UTF-16 surrogate"):
        cbor.encode("\ud83d\ude00")


@pytest.mark.parametrize("text, encoded", [
    pytest.param("abc", b"\x63abc", id="ascii"),
    pytest.param("caf\u00e9", b"\x65caf\xc3\xa9", id="accented"),
    pytest.param("\U0001F600", b"\x64\xf0\x9f\x98\x80", id="outside-the-bmp"),
])
def test_valid_text_encodes_to_the_same_bytes(text, encoded):
    assert cbor.encode(text) == encoded
    assert cbor.encode({text: text}) == b"\xa1" + encoded + encoded
    assert cbor.decode(encoded) == text


@pytest.mark.parametrize("origin, nonce", [
    pytest.param(ORIGIN, "\ud800", id="nonce"),
    pytest.param("https://\ud800.example", NONCE, id="origin"),
])
def test_dcapi_session_transcript_refuses_a_lone_surrogate_typed(origin, nonce):
    with pytest.raises(cbor.CborError, match="lone UTF-16 surrogate"):
        dcapi_session_transcript(origin, nonce)


def _verify(*, nonce, expected_origins):
    # Base64url of something that is not CBOR: the transcript is built before the
    # DeviceResponse is read, and the control below shows what the junk fails with.
    junk = base64.urlsafe_b64encode(b"\xff\xff not cbor").rstrip(b"=").decode("ascii")
    return verify_vp_token(
        {"mdl": [junk]},
        dcql_query={"credentials": [{"id": "mdl", "format": "mso_mdoc"}]},
        nonce=nonce, expected_origins=expected_origins, trust_anchors=[],
        now=dt.datetime.now(dt.timezone.utc))


@pytest.mark.parametrize("nonce, expected_origins", [
    pytest.param("\ud800", [ORIGIN], id="nonce"),
    pytest.param(NONCE, ["https://\ud800.example"], id="origin"),
])
def test_verify_vp_token_mso_mdoc_refuses_a_lone_surrogate_typed(nonce, expected_origins):
    with pytest.raises(cbor.CborError, match="lone UTF-16 surrogate") as excinfo:
        _verify(nonce=nonce, expected_origins=expected_origins)
    assert type(excinfo.value) is cbor.CborError


def test_control_the_same_call_with_sound_values_reaches_the_device_response():
    with pytest.raises(mdoc.MdocMalformed):
        _verify(nonce=NONCE, expected_origins=[ORIGIN])
