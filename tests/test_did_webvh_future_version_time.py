"""
tests/test_did_webvh_future_version_time.py — a did:webvh log entry dated in the future is
refused (#400).

did:webvh v1.0, Read: the ``versionTime`` of every entry MUST NOT be more than a small
tolerance in the future of the resolver's clock, and such an entry MUST fail resolution.
openvc's tolerance is its default leeway, 60 s.

Negatives first. Each log here is valid on every other count (SCID, entryHash chain, an
``eddsa-jcs-2022`` proof by its ``updateKey``, non-decreasing times), so a refusal is the
``versionTime`` check's doing. The log builder is a cut-down copy of the one in
``test_did_webvh_scid_binding.py`` (``tests/`` is not a package). The clock is read inside
each test.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from openvc.did.did_webvh import (
    AsyncDidWebvhResolver,
    DidWebvhError,
    DidWebvhResolver,
    _jcs,
    _multihash_b58,
)
from openvc.keys import Ed25519SigningKey
from openvc.multibase import encode_multibase

HOST = "issuer.example"
PAST = "2026-01-01T00:00:00Z"
REFUSAL = "s in the future"


def _log(*times: str) -> tuple[str, str]:
    """``(did, did.jsonl)``: a valid log with one entry per element of *times*, each entry
    carrying that ``versionTime`` and signed by the log's only ``updateKey``."""
    private = ed25519.Ed25519PrivateKey.generate()
    signer = Ed25519SigningKey(private, kid="_")
    jwk = signer.public_jwk()
    multikey = encode_multibase(
        bytes([0xED, 0x01]) + base64.urlsafe_b64decode(jwk["x"] + "=="))
    proof_options = {"type": "DataIntegrityProof", "cryptosuite": "eddsa-jcs-2022",
                     "verificationMethod": f"did:key:{multikey}#{multikey}",
                     "created": PAST, "proofPurpose": "assertionMethod"}

    def sign(entry: dict) -> dict:
        hash_data = hashlib.sha256(_jcs(proof_options)).digest() \
            + hashlib.sha256(_jcs(entry)).digest()
        return {**entry, "proof": [{**proof_options,
                                    "proofValue": encode_multibase(signer.sign(hash_data))}]}

    def state(did: str) -> dict:
        return {"id": did, "verificationMethod": [
            {"id": f"{did}#k", "type": "JsonWebKey2020", "controller": did,
             "publicKeyJwk": jwk}], "assertionMethod": [f"{did}#k"]}

    template = {"versionId": "{SCID}", "versionTime": times[0],
                "parameters": {"method": "did:webvh:1.0", "scid": "{SCID}",
                               "updateKeys": [multikey]},
                "state": state(f"did:webvh:{{SCID}}:{HOST}")}
    scid = _multihash_b58(_jcs(template))
    did = f"did:webvh:{scid}:{HOST}"
    genesis = json.loads(json.dumps(template).replace("{SCID}", scid))
    genesis["versionId"] = f"1-{_multihash_b58(_jcs({**genesis, 'versionId': scid}))}"
    entries = [sign(genesis)]
    for number, version_time in enumerate(times[1:], start=2):
        update = {"versionId": entries[-1]["versionId"], "versionTime": version_time,
                  "parameters": {}, "state": state(did)}
        update["versionId"] = f"{number}-{_multihash_b58(_jcs(update))}"
        entries.append(sign(update))
    return did, "".join(json.dumps(entry) + "\n" for entry in entries)


def _sync(did: str, log: str):
    return DidWebvhResolver(fetch=lambda url: log).resolve(did)


def _async(did: str, log: str):
    async def fetch(url: str) -> str:
        return log
    return asyncio.run(AsyncDidWebvhResolver(fetch=fetch).resolve(did))


RESOLVERS = pytest.mark.parametrize("resolve", [_sync, _async], ids=["sync", "async"])


def _at(offset: timedelta, zone: timezone = timezone.utc) -> str:
    """The ``versionTime`` *offset* away from now, written in *zone*."""
    return (datetime.now(timezone.utc) + offset).astimezone(zone).isoformat()


def _refused(resolve, times: list[str], entry: int) -> None:
    """The log of *times* is refused for the ``versionTime`` of entry number *entry*."""
    did, log = _log(*times)
    with pytest.raises(DidWebvhError) as exc:
        resolve(did, log)
    assert type(exc.value) is DidWebvhError
    message = str(exc.value)
    assert message.startswith(f"entry {entry}: versionTime ") and REFUSAL in message
    assert times[entry - 1] in message


# --------------------------------------------------------------------------- #
# refused
# --------------------------------------------------------------------------- #

@RESOLVERS
@pytest.mark.parametrize("version_time", [
    "2999-01-01T00:00:00Z",
    "9999-12-31T23:59:59Z",             # the largest representable date
    "9999-12-31T23:59:59-23:59",        # ... past it once taken to UTC: no OverflowError
], ids=["2999", "year-9999", "year-9999-offset"])
def test_a_genesis_entry_in_the_future_is_refused(resolve, version_time):
    _refused(resolve, [version_time], entry=1)


@RESOLVERS
def test_a_second_entry_in_the_future_is_refused(resolve):
    _refused(resolve, [PAST, "2999-01-01T00:00:00Z"], entry=2)


@RESOLVERS
def test_every_entry_is_checked_not_only_the_last(resolve):
    # non-decreasing times make the last entry future too; the first one is named
    _refused(resolve, ["2999-01-01T00:00:00Z", "2999-01-02T00:00:00Z"], entry=1)


@RESOLVERS
def test_two_minutes_ahead_is_refused(resolve):
    _refused(resolve, [PAST, _at(timedelta(minutes=2))], entry=2)


@RESOLVERS
@pytest.mark.parametrize("hours", [-11, 14])
def test_a_future_time_written_with_an_offset_is_refused(resolve, hours):
    # at -11:00 the wall-clock digits read earlier than UTC now; the instant is what counts
    _refused(resolve, [_at(timedelta(minutes=10), timezone(timedelta(hours=hours)))], entry=1)


# --------------------------------------------------------------------------- #
# accepted
# --------------------------------------------------------------------------- #

@RESOLVERS
@pytest.mark.parametrize("ahead", [
    timedelta(seconds=1), timedelta(seconds=30), timedelta(0), timedelta(days=-365),
], ids=["1s-ahead", "30s-ahead", "now", "past"])
def test_a_time_within_the_tolerance_is_accepted(resolve, ahead):
    did, log = _log(PAST if ahead >= timedelta(0) else _at(ahead), _at(ahead))
    assert resolve(did, log).id == did
