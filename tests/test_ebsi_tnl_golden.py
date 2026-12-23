"""
tests/test_ebsi_tnl_golden.py — the Trusted Nodes List verifier against the REAL chain
(issue #319, ADR-0009 D2/D3).

The artifacts under tests/fixtures/ebsi/tnl/ were recorded byte-for-byte from
https://tnl.ebsi.eu (see the README there). They are the drift alarm: the readers and the
verifier must accept exactly what Europeum signed and reject every variation of it.
Everything that needs a DIFFERENT signed document (rollback after a rotation, other
thresholds, hostile key blocks) is in test_ebsi_tnl_synthetic.py, and everything about the
qualified seal over the key list (its CMS reader, the pins, their dates) in
test_ebsi_tnl_seal.py; their in-memory writers are deliberately not shared.

Two recorded chains: the current one (2026-12-23: node list version 5, key list version 3
under Europeum's qualified seal), which ``_verify`` checks, and the one of 2026-10-16 (node
list version 4, key list version 1 under the OpenPGP key Europeum has retired), which
``_verify_old`` checks through the deprecated ``keys_sig=`` lane.

Every test pins ``now`` inside its list's window or injects its own: nothing reads the wall
clock, so this suite does not go red when a recorded list expires.
"""
from __future__ import annotations

import hashlib
import importlib
import sys
import warnings
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from openvc import _json
from openvc.errors import OpenvcError
from openvc_ebsi import _cms, _openpgp
from openvc_ebsi import nodes as nodes_mod
from openvc_ebsi.errors import (
    CmsError,
    EbsiError,
    NodeListConfigError,
    NodeListEnvironmentMissing,
    NodeListError,
    NodeListExpired,
    NodeListMalformed,
    NodeListNotYetValid,
    NodeListRollback,
    NodeListSealExpired,
    NodeListSealNotYetValid,
    NodeListSignatureError,
    NodeListStale,
    NodeListThresholdError,
    OpenPgpError,
)
from openvc_ebsi.nodes import (
    EUROPEUM_KEY_LIST_ANCHOR,
    EUROPEUM_SEAL_ANCHORS,
    KEYS_VERSION_FLOOR,
    LIST_VERSION_FLOOR,
    Accepted,
    Anchor,
    verify_node_list,
)

FIX = Path(__file__).parent / "fixtures" / "ebsi" / "tnl"

ISSUED = datetime(2026, 12, 17, 13, 3, 22, tzinfo=timezone.utc)
EXPIRES = datetime(2027, 3, 17, 13, 3, 22, tzinfo=timezone.utc)
NOW = datetime(2026, 12, 23, 12, 0, 0, tzinfo=timezone.utc)
OLD_NOW = datetime(2026, 10, 16, 12, 0, 0, tzinfo=timezone.utc)
OLD_EXPIRES = datetime(2027, 1, 4, 13, 33, 18, tzinfo=timezone.utc)
SECOND = timedelta(seconds=1)

SHA256 = {
    # as served on 2026-12-23
    "tnl.json": "61b914cb873041fbbd9ec08aa7fe554f7248a6a35f7d3e1f32063089d6b29c35",
    "tnl.json.sig": "8ef48054d6de0fd80a9dfa6244644c7c3245ac08cb229c07c704bd5b21169d25",
    "trusted-keys.json": "82204989359a6c7b0482c6ccc9e82e2707ac728051cc85d3701f961a7f01a70f",
    "trusted-keys.p7s": "3cf7e1baf213c4f41a217d84e7d4900de9668dd2c3a1d0c10d69295a442f7900",
    "seal-cert.pem": "f6940246eccad130dca3261078e1cdb4ebd84b6091fd60b84db85aa6fbdf9a38",
    # the first sealed key list, from the repository's history
    "trusted-keys.v2.json": "c2725d37887cb383136823356c665b08671fa1394e015239b3877260d9d6d2e8",
    "trusted-keys.v2.p7s": "c7e49d261e714f2d7becf9cee331ca03bd3cdb4a09582eb353071cdf317691a7",
    # as served on 2026-10-16, before the seal
    "tnl.v4.json": "ebff3ba5b210806d1bd0b302222d81e383312b3cdf068525a143d7a2a7d2fcb1",
    "tnl.v4.json.sig": "1d0438b2c82493786cd026a74db9b6b8f7d6c300b124cab00781ef639c1f7ff5",
    "trusted-keys.v1.json": "2e0f5f1bca81acebb602786137021f86a6a41fa4d6bfa40686c7dc37211f22ea",
    "trusted-keys.v1.json.sig": "db1200d9f8d2cfeb8a47e9960245be3457d47c9ae94de850b61926cc2e2ceff0",
    "keylist-key.asc": "a222771cb519abd48df677519caa7c3614219b9a15885c6ca232ad05f65908e5",
    "tnl.v3.json": "62dc15d78416c15093f64314e99a841e00dac3e7e1c5f12e414e794e84e33b60",
    "tnl.v3.json.sig": "d130f29387bb55c4a57a73e17ea532b8f0867127043c5c52c2bdef423d436105",
}


def _read(name: str) -> bytes:
    return (FIX / name).read_bytes()


TNL, TNL_SIG = _read("tnl.json"), _read("tnl.json.sig")
KEYS, SEAL = _read("trusted-keys.json"), _read("trusted-keys.p7s")
OLD_TNL, OLD_TNL_SIG = _read("tnl.v4.json"), _read("tnl.v4.json.sig")
OLD_KEYS, KEYS_SIG = _read("trusted-keys.v1.json"), _read("trusted-keys.v1.json.sig")
ASC = _read("keylist-key.asc")
FIRST_SIG_PACKET = 2 + TNL_SIG[1]            # old format, 1-octet length: 117 + 2 bytes


def _verify(**over: Any):
    args: dict[str, Any] = dict(
        tnl=TNL, tnl_sig=TNL_SIG, keys=KEYS, keys_seal=SEAL, environment="prod",
        now=NOW, last_accepted_list=None, last_accepted_keys=None)
    args.update(over)
    with warnings.catch_warnings():                    # the current lane never warns
        warnings.simplefilter("error")
        return verify_node_list(**args)


def _verify_old(**over: Any):
    """The chain of 2026-10-16 through the deprecated lane, with everything that lane needs
    spelled out: the retired key as an explicit anchor, and both floors lowered."""
    args: dict[str, Any] = dict(
        tnl=OLD_TNL, tnl_sig=OLD_TNL_SIG, keys=OLD_KEYS, keys_sig=KEYS_SIG,
        anchor=EUROPEUM_KEY_LIST_ANCHOR, environment="prod", now=OLD_NOW,
        last_accepted_list=None, last_accepted_keys=None, list_floor=4, keys_floor=1)
    args.update(over)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        return verify_node_list(**args)


def _verify_with(which: str, data: bytes):
    """The lane that reads the signature file *which*, with *data* in its place."""
    return (_verify if which == "tnl_sig" else _verify_old)(**{which: data})


def _flip(data: bytes, index: int, bit: int = 0) -> bytes:
    out = bytearray(data)
    out[index] ^= 1 << bit
    return bytes(out)


def _locate(sig_file: bytes, n: int) -> dict[str, int]:
    """Byte offsets inside the n-th signature packet of a recorded .sig file (old-format
    headers with a 1-octet length, which is all the recorded files use)."""
    pos = 0
    for _ in range(n):
        pos += 2 + sig_file[pos + 1]
    body = pos + 2
    hashed_len = int.from_bytes(sig_file[body + 4:body + 6], "big")
    hashed = body + 6
    unhashed = hashed + hashed_len + 2
    prefix = unhashed + int.from_bytes(sig_file[hashed + hashed_len:unhashed], "big")
    r_bits = int.from_bytes(sig_file[prefix + 2:prefix + 4], "big")
    r_data = prefix + 4
    s_at = r_data + (r_bits + 7) // 8
    return {"packet": pos, "hashed": hashed, "hashed_len": hashed_len, "prefix": prefix,
            "r": r_data, "s": s_at + 2, "end": body + sig_file[pos + 1]}


# --------------------------------------------------------------------------------------
# the recorded chain verifies, and says what the README says it does
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", sorted(SHA256))
def test_fixture_bytes_are_the_recorded_bytes(name: str) -> None:
    assert hashlib.sha256(_read(name)).hexdigest() == SHA256[name]


def test_real_chain_verifies_for_all_three_environments() -> None:
    counts = {}
    host_sets = {}
    for env, expected in (("pilot", 23), ("preprod", 13), ("prod", 11)):
        result = _verify(environment=env)
        assert result.environment == env
        assert (result.version, result.keys_version) == (5, 3)
        assert result.issued == ISSUED and result.expires == EXPIRES
        assert result.issued.utcoffset() == timedelta(0)
        assert len(result.nodes) == expected
        assert len(result.hosts) == expected              # no duplicate host inside
        assert all(n.origin == f"https://{n.host}" for n in result.nodes)
        assert result.accepted_list == Accepted(5, SHA256["tnl.json"])
        assert result.accepted_keys == Accepted(3, SHA256["trusted-keys.json"])
        counts[env] = len(result.nodes)
        host_sets[env] = result.hosts
    assert sum(counts.values()) == 47
    assert not (host_sets["pilot"] & host_sets["preprod"])
    assert not (host_sets["pilot"] & host_sets["prod"])
    assert not (host_sets["preprod"] & host_sets["prod"])
    # none of the 47 hosts is under ebsi.eu (ADR-0009 Option E: a suffix rule fails)
    assert not any(h.endswith(".ebsi.eu") for hs in host_sets.values() for h in hs)


def test_node_fields_come_from_the_list_in_list_order() -> None:
    result = _verify(environment="pilot")
    first = result.nodes[0]
    assert (first.origin, first.country) == ("https://api-pilot.ebsi.grnet.gr", "GR")
    assert first.organisation == "Ministry of Digital Governance / GRNET"
    assert result.hosts == frozenset(n.host for n in result.nodes)
    assert isinstance(result.nodes, tuple)


def test_result_is_equal_for_equal_inputs_and_immutable() -> None:
    a, b = _verify(), _verify()
    assert a == b and hash(a) == hash(b)
    with pytest.raises(AttributeError):
        a.version = 9                                       # type: ignore[misc]
    with pytest.raises(AttributeError):
        a.nodes[0].host = "x"                               # type: ignore[misc]


@pytest.mark.parametrize("raw,version,count", [
    (KEYS, 3, 3), (_read("trusted-keys.v2.json"), 2, 2), (OLD_KEYS, 1, 2)])
def test_custodian_fingerprints_recomputed_from_the_blocks_equal_the_listed_ones(
        raw: bytes, version: int, count: int) -> None:
    listed = _json.loads(raw)
    assert (listed["version"], listed["threshold"], len(listed["keys"])) == (version, 2, count)
    for entry in listed["keys"]:
        key = _openpgp.read_public_key_block(entry["publicKey"])
        assert key.fingerprint == entry["fingerprint"]
        assert key.curve == "P-256" and len(key.point) == 65


def test_a_recorded_custodian_block_has_two_empty_lines_after_begin() -> None:
    """The third custodian of key list version 3: valid armor for GnuPG, and refused by the
    reader until 1.40.0 allowed more than one empty line there, which alone would have kept
    the whole list from verifying."""
    blocks = [entry["publicKey"].split("\n") for entry in _json.loads(KEYS)["keys"]]
    assert [block[1:4].count("") for block in blocks] == [1, 1, 2]


def test_two_of_the_three_custodians_signed_the_recorded_list() -> None:
    listed = [entry["fingerprint"] for entry in _json.loads(KEYS)["keys"]]
    signers = {sig.signer for sig in _openpgp.read_signatures(TNL_SIG)}
    assert signers == set(listed[:2])                 # threshold 2 of 3: no longer unanimity


def test_the_shipped_floors_do_not_exceed_what_ebsi_published() -> None:
    # a floor can only reject: a careless bump past the recorded versions must fail here,
    # not ship as an outage
    assert LIST_VERSION_FLOOR <= 5
    assert KEYS_VERSION_FLOOR <= 3
    assert _verify() is not None      # and the defaults accept the recorded chain


def test_the_real_signatures_include_high_s_values() -> None:
    # OpenPGP has no low-s rule; some of the recorded signatures have s above n/2, so a
    # "canonical s" check would reject real signatures
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    sigs = [sig for data in (TNL_SIG, OLD_TNL_SIG, KEYS_SIG)
            for sig in _openpgp.read_signatures(data)]
    assert len(sigs) == 5 and sum(sig.s > n // 2 for sig in sigs) >= 1


def test_older_real_list_has_a_different_node_shape_and_fails_closed() -> None:
    """Version 3 (issued 2026-10-05) is a real, validly signed list whose nodes are bare
    URL strings, the shape the hub's loader expects (ADR-0009, 'What to watch'); version 4
    switched to {url, country, organisation} objects. Its signatures verify, even under the
    current key list, which kept both signers, so the shape is what stops it."""
    v3, v3_sig = _read("tnl.v3.json"), _read("tnl.v3.json.sig")
    custodians = {}
    for entry in _json.loads(KEYS)["keys"]:
        key = _openpgp.read_public_key_block(entry["publicKey"])
        custodians[key.fingerprint] = key
    signers = _openpgp.verified_signers(_openpgp.read_signatures(v3_sig), v3, custodians)
    assert len(signers) == 2 and signers < frozenset(custodians)
    for floor in (LIST_VERSION_FLOOR, 1):
        with pytest.raises(NodeListMalformed, match="exactly the members"):
            _verify(tnl=v3, tnl_sig=v3_sig, list_floor=floor)


def test_import_needs_neither_httpx_nor_the_ebsi_extra(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "httpx", None)
    for name in [m for m in sys.modules if m == "openvc_ebsi" or m.startswith("openvc_ebsi.")]:
        monkeypatch.delitem(sys.modules, name)
    fresh = importlib.import_module("openvc_ebsi.nodes")
    assert fresh.verify_node_list is not verify_node_list     # really re-imported
    assert "openvc_ebsi.http" not in sys.modules
    assert sys.modules["httpx"] is None


# --------------------------------------------------------------------------------------
# negatives on the real chain: tampering
# --------------------------------------------------------------------------------------
def test_a_changed_host_name_in_the_list_is_a_signature_error() -> None:
    forged = TNL.replace(b"api.ebsi.edelivery.lt", b"api.ebsi.evil-attacker.x", 1)
    assert forged != TNL
    with pytest.raises(NodeListSignatureError):
        _verify(tnl=forged)


@pytest.mark.parametrize("where", ["first", "middle", "last"])
def test_one_flipped_bit_in_tnl_json_is_a_signature_error(where: str) -> None:
    index = {"first": 0, "middle": len(TNL) // 2, "last": len(TNL) - 1}[where]
    with pytest.raises(NodeListSignatureError):
        _verify(tnl=_flip(TNL, index))


@pytest.mark.parametrize("where", ["first", "middle", "last"])
def test_one_flipped_bit_in_trusted_keys_json_is_a_signature_error(where: str) -> None:
    for verify, keys in ((_verify, KEYS), (_verify_old, OLD_KEYS)):
        index = {"first": 0, "middle": len(keys) // 2, "last": len(keys) - 1}[where]
        with pytest.raises(NodeListSignatureError):
            verify(keys=_flip(keys, index))


def test_an_appended_newline_is_a_signature_error_for_both_documents() -> None:
    with pytest.raises(NodeListSignatureError):
        _verify(tnl=TNL + b"\n")
    with pytest.raises(NodeListSignatureError):
        _verify(keys=KEYS + b"\n")


@pytest.mark.parametrize("field", ["s", "r", "prefix", "hashed"])
@pytest.mark.parametrize("which", ["tnl_sig", "keys_sig"])
def test_one_flipped_bit_inside_a_signature_is_a_signature_error(which: str, field: str) -> None:
    sig_file = TNL_SIG if which == "tnl_sig" else KEYS_SIG
    loc = _locate(sig_file, 0)
    # the hashed area starts with the issuer-fingerprint subpacket (a flip there would
    # change WHO signed, which is a different failure); flip a creation-time byte instead
    index = {"s": loc["s"] + 5, "r": loc["r"] + 5, "prefix": loc["prefix"] + 1,
             "hashed": loc["hashed"] + 23 + 4}[field]
    with pytest.raises(NodeListSignatureError):
        _verify_with(which, _flip(sig_file, index, 3))


def test_the_s_flip_gets_past_the_digest_prefix_check() -> None:
    """The flipped-s case must be rejected by ECDSA itself, not by the cheap 16-bit prefix
    comparison: the prefix still equals the left bits of the recomputed digest."""
    key = _openpgp.read_public_key_block(
        _json.loads(KEYS)["keys"][0]["publicKey"])
    sig_file = TNL_SIG
    for n in (0, 1):
        sigs = _openpgp.read_signatures(sig_file)
        if sigs[n].signer == key.fingerprint:
            break
    else:                                                    # pragma: no cover
        raise AssertionError("custodian 0 not among the recorded signers")
    bad = _openpgp.read_signatures(_flip(sig_file, _locate(sig_file, n)["s"] + 5, 3))[n]
    assert hashlib.sha256(TNL + bad.suffix).digest()[:2] == bad.prefix
    assert _openpgp.verify(sigs[n], TNL, key) is True
    assert _openpgp.verify(bad, TNL, key) is False


def test_a_high_s_malleation_of_a_good_signature_still_verifies_identically() -> None:
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    loc = _locate(KEYS_SIG, 0)
    s_len = (int.from_bytes(KEYS_SIG[loc["s"] - 2:loc["s"]], "big") + 7) // 8
    s = int.from_bytes(KEYS_SIG[loc["s"]:loc["s"] + s_len], "big")
    other = n - s                                           # the other half: same signature
    other_bits = other.bit_length()
    patched = (KEYS_SIG[:loc["s"] - 2] + other_bits.to_bytes(2, "big")
               + other.to_bytes((other_bits + 7) // 8, "big"))
    patched += KEYS_SIG[loc["s"] + s_len:]
    patched = patched[:1] + bytes([len(patched) - 2]) + patched[2:]
    assert patched != KEYS_SIG
    assert _verify_old(keys_sig=patched) == _verify_old()


def test_the_unhashed_area_is_malleable_and_changes_nothing() -> None:
    """The unhashed issuer key ID (type 16) is not covered by the signature and is never
    used to identify the signer: editing its value must give the identical result
    (ADR-0009 measured the same)."""
    sig_file = TNL_SIG
    loc = _locate(sig_file, 0)
    area = loc["hashed"] + loc["hashed_len"] + 2          # [length 9][type 16][8 octets]
    assert sig_file[area:area + 2] == b"\x09\x10"
    edited = bytearray(sig_file)
    for i in range(8):
        edited[area + 2 + i] ^= 0xFF
    assert bytes(edited) != sig_file
    assert _verify(tnl_sig=bytes(edited)) == _verify()
    # an unknown type WITHOUT the critical bit is as inert: 0x10 ^ 0x7F = 0x6F
    edited = bytearray(sig_file)
    edited[area + 1] ^= 0x7F
    assert edited[area + 1] == 0x6F and bytes(edited) != sig_file
    assert _verify(tnl_sig=bytes(edited)) == _verify()


@pytest.mark.parametrize("which,packet", [("tnl_sig", 0), ("tnl_sig", 1), ("keys_sig", 0)])
def test_a_critical_bit_in_the_unhashed_area_rejects_the_file_as_gpg_does(
        which: str, packet: int) -> None:
    """Setting the critical bit on the unhashed issuer key ID (0x10 ^ 0xFF = 0xEF: critical,
    unknown type 0x6F) leaves the signature valid, but GnuPG 2.5.24 calls the result a bad
    signature ('unknown critical bit'), so the reader refuses it rather than being more
    lenient than the reference verifier. The same bytes are refused for each of the three
    recorded signature packets."""
    sig_file = TNL_SIG if which == "tnl_sig" else KEYS_SIG
    loc = _locate(sig_file, packet)
    area = loc["hashed"] + loc["hashed_len"] + 2
    assert sig_file[area:area + 2] == b"\x09\x10"
    edited = bytearray(sig_file)
    edited[area + 1] ^= 0xFF
    assert edited[area + 1] == 0xEF
    with pytest.raises(OpenPgpError, match="critical subpacket .* unhashed area") as info:
        _verify_with(which, bytes(edited))
    assert type(info.value) is OpenPgpError


def test_the_recorded_signatures_each_carry_one_creation_time() -> None:
    """The recorded signatures satisfy the rule the reader enforces (RFC 4880 section
    5.2.3.4): exactly one hashed creation-time subpacket of 4 octets."""
    for sig_file in (TNL_SIG, OLD_TNL_SIG, KEYS_SIG):
        for sig in _openpgp.read_signatures(sig_file):
            assert sig.signer is not None
            hashed_len = int.from_bytes(sig.suffix[4:6], "big")
            kinds = [(kind, len(data)) for kind, _c, data in _openpgp._subpackets(
                sig.suffix[6:6 + hashed_len])]
            assert kinds.count((2, 4)) == 1 and [k for k, _n in kinds].count(2) == 1


def test_the_wrong_file_for_a_signature_is_rejected_with_the_right_class() -> None:
    for not_a_seal in (TNL_SIG, KEYS_SIG, KEYS, _read("seal-cert.pem")):
        with pytest.raises(CmsError) as info:
            _verify(keys_seal=not_a_seal)
        assert type(info.value) is CmsError
    with pytest.raises(NodeListSignatureError, match="other bytes"):    # swapped documents
        _verify(tnl=KEYS, keys=TNL)
    with pytest.raises(OpenPgpError):                                   # the seal for the list
        _verify(tnl_sig=SEAL)
    # a signature by the retired key-list key offered for the node list: it is not a
    # custodian, so it is an unknown signer, ignored, and 0 of 3 custodians signed
    with pytest.raises(NodeListThresholdError, match="0 distinct"):
        _verify(tnl_sig=KEYS_SIG)


def test_below_threshold_is_a_threshold_error() -> None:
    one = TNL_SIG[:FIRST_SIG_PACKET]
    assert len(_openpgp.read_signatures(one)) == 1
    with pytest.raises(NodeListThresholdError, match="1 distinct"):
        _verify(tnl_sig=one)
    with pytest.raises(NodeListThresholdError, match="1 distinct"):     # the same one twice
        _verify(tnl_sig=one + one)
    with pytest.raises(NodeListThresholdError):
        _verify(min_threshold=3)
    assert _verify(min_threshold=2) is not None
    assert _verify(min_threshold=None) is not None


def test_the_same_signer_twice_still_needs_both_to_verify() -> None:
    one = TNL_SIG[:FIRST_SIG_PACKET]
    loc = _locate(one, 0)
    broken = _flip(one, loc["s"] + 5, 3)
    with pytest.raises(NodeListSignatureError):
        _verify(tnl_sig=one + broken)


def test_an_unknown_signer_is_ignored_even_with_garbage_values() -> None:
    """A signature whose hashed issuer fingerprint is nobody's is skipped and no ECDSA runs
    on it; it must still parse, so the garbage here is a well-formed MPI pair."""
    first = bytearray(TNL_SIG[:FIRST_SIG_PACKET])
    loc = _locate(bytes(first), 0)
    stranger = bytearray(first)
    stranger[loc["hashed"] + 3] ^= 0x55           # the first fingerprint octet: a stranger
    stranger[loc["s"] + 3] ^= 0xFF                # garbage s (bit count still right: top byte kept)
    extended = TNL_SIG + bytes(stranger)
    assert _verify(tnl_sig=extended) == _verify()
    # but the same garbage under an ALLOWED fingerprint rejects the whole file
    allowed_garbage = bytearray(first)
    allowed_garbage[loc["s"] + 3] ^= 0xFF
    with pytest.raises(NodeListSignatureError):
        _verify(tnl_sig=TNL_SIG + bytes(allowed_garbage))


# --------------------------------------------------------------------------------------
# rollback, floors, time
# --------------------------------------------------------------------------------------
OTHER = "0" * 64


def test_list_rollback_pairs() -> None:
    for bad in (Accepted(6, OTHER), Accepted(5, OTHER)):
        with pytest.raises(NodeListRollback):
            _verify(last_accepted_list=bad)
    for good in (Accepted(5, SHA256["tnl.json"]), Accepted(4, OTHER), Accepted(1, OTHER)):
        assert _verify(last_accepted_list=good).version == 5


def test_key_list_rollback_pairs() -> None:
    for bad in (Accepted(4, OTHER), Accepted(3, OTHER)):
        with pytest.raises(NodeListRollback):
            _verify(last_accepted_keys=bad)
    for good in (Accepted(3, SHA256["trusted-keys.json"]), Accepted(2, OTHER), Accepted(1, OTHER)):
        assert _verify(last_accepted_keys=good).keys_version == 3


def test_floors() -> None:
    with pytest.raises(NodeListRollback):
        _verify(list_floor=6)
    with pytest.raises(NodeListRollback):
        _verify(keys_floor=4)
    assert _verify(list_floor=5, keys_floor=3) is not None            # equal passes


def test_a_real_older_node_list_is_a_rollback_under_the_current_key_list() -> None:
    """Node list version 4 was still inside its own window on 2026-12-23, and both custodians
    who signed it are in key list version 3, so only a version check refuses a replay."""
    old = dict(tnl=OLD_TNL, tnl_sig=OLD_TNL_SIG)
    assert _verify(**old, list_floor=4).version == 4
    with pytest.raises(NodeListRollback, match="tnl.json version 4 is below"):
        _verify(**old)
    with pytest.raises(NodeListRollback):
        _verify(**old, list_floor=4, last_accepted_list=Accepted(5, SHA256["tnl.json"]))
    with pytest.raises(NodeListExpired):
        _verify(**old, list_floor=4, now=OLD_EXPIRES)


def test_a_real_older_sealed_key_list_is_a_rollback() -> None:
    """Key list version 2 carries a genuine seal by the pinned certificate and names a
    complete, valid chain with node list version 4: the seal does not stop its replay."""
    old = dict(keys=_read("trusted-keys.v2.json"), keys_seal=_read("trusted-keys.v2.p7s"),
               tnl=OLD_TNL, tnl_sig=OLD_TNL_SIG, list_floor=4)
    result = _verify(**old, keys_floor=2)
    assert (result.version, result.keys_version) == (4, 1)            # the version tnl.json names
    assert result.accepted_keys == Accepted(2, SHA256["trusted-keys.v2.json"])
    with pytest.raises(NodeListRollback, match="trusted-keys.json version 2 is below"):
        _verify(**old)                                                # the shipped floor
    with pytest.raises(NodeListRollback):
        _verify(**old, keys_floor=2, last_accepted_keys=Accepted(3, SHA256["trusted-keys.json"]))
    # and it cannot be paired with the current node list, which needs key list version 3
    with pytest.raises(NodeListRollback, match="needs key list version 3"):
        _verify(keys=old["keys"], keys_seal=old["keys_seal"], keys_floor=2)


def test_expiry_boundary() -> None:
    with pytest.raises(NodeListExpired):
        _verify(now=EXPIRES)
    with pytest.raises(NodeListExpired):
        _verify(now=EXPIRES + SECOND)
    assert _verify(now=EXPIRES - SECOND).expires == EXPIRES


def test_not_yet_valid_boundary() -> None:
    assert _verify(now=ISSUED - timedelta(seconds=300)) is not None   # exactly 300 s passes
    with pytest.raises(NodeListNotYetValid):
        _verify(now=ISSUED - timedelta(seconds=301))


def test_max_age_boundary() -> None:
    age = NOW - ISSUED
    assert _verify(max_age=age) is not None                           # exactly equal passes
    with pytest.raises(NodeListStale):
        _verify(max_age=age - SECOND)
    assert _verify(max_age=None) is not None


def test_naive_now_is_utc_and_an_offset_now_is_converted() -> None:
    naive = NOW.replace(tzinfo=None)
    assert _verify(now=naive) == _verify()
    plus_two = NOW.astimezone(timezone(timedelta(hours=2)))
    assert _verify(now=plus_two) == _verify()
    with pytest.raises(NodeListExpired):
        _verify(now=EXPIRES.replace(tzinfo=None))


# --------------------------------------------------------------------------------------
# authenticate before parse
# --------------------------------------------------------------------------------------
def test_an_unauthenticated_key_list_is_never_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("parsed bytes that were not authenticated")

    monkeypatch.setattr(_json, "loads", forbidden)
    monkeypatch.setattr(_openpgp, "read_public_key_block", forbidden)
    junk = b"this is not JSON \xff\xfe"
    with pytest.raises(NodeListSignatureError):          # not Malformed: the seal came first
        _verify(keys=junk)
    with pytest.raises(NodeListSignatureError):
        _verify(keys=junk, keys_seal=_flip(SEAL, len(SEAL) - 5))
    with pytest.raises(NodeListSignatureError):
        _verify_old(keys=junk)
    with pytest.raises(NodeListSignatureError):
        _verify_old(keys=junk, keys_sig=_flip(KEYS_SIG, _locate(KEYS_SIG, 0)["s"] + 5, 3))


def test_an_unauthenticated_node_list_is_never_parsed(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    real = _json.loads

    def spy(data: Any, **kwargs: Any) -> Any:
        seen.append(data)
        return real(data, **kwargs)

    monkeypatch.setattr(_json, "loads", spy)
    # a signature by a key that is no custodian: 0 of 2, before anything else is read
    with pytest.raises(NodeListThresholdError):
        _verify(tnl=b"not json at all", tnl_sig=KEYS_SIG)
    assert len(seen) == 1 and seen[0].lstrip().startswith("{")      # only trusted-keys.json
    assert '"threshold"' in seen[0]


# --------------------------------------------------------------------------------------
# arguments
# --------------------------------------------------------------------------------------
@pytest.mark.parametrize("environment", [
    "production", "conformance", "", "Prod", "PROD", " prod", "prod ", "pilot\n", "legacy-pilot",
    None, 3, b"prod", ["prod"], ("prod",), {"prod"}, True, 1.5])
def test_unknown_environments_are_config_errors(environment: Any) -> None:
    with pytest.raises(NodeListConfigError, match="environment"):
        _verify(environment=environment)


@pytest.mark.parametrize("now", [None, 0, 1760000000, "2026-10-16T12:00:00Z", 1.5, b"x", object()])
def test_now_must_be_a_datetime(now: Any) -> None:
    with pytest.raises(NodeListConfigError, match="now"):
        _verify(now=now)


@pytest.mark.parametrize("name", ["tnl", "tnl_sig", "keys", "keys_seal", "keys_sig"])
@pytest.mark.parametrize("bad", ["a string", None, 5, [1, 2], {"a": 1}])
def test_inputs_must_be_bytes(name: str, bad: Any) -> None:
    with pytest.raises(NodeListConfigError, match=name):
        (_verify_old if name == "keys_sig" else _verify)(**{name: bad})


def test_a_str_input_is_refused_not_encoded() -> None:
    with pytest.raises(NodeListConfigError, match="as served"):
        _verify(tnl=TNL.decode("utf-8"))


def test_byte_like_inputs_are_accepted() -> None:
    assert _verify(tnl=bytearray(TNL), keys=memoryview(KEYS), keys_seal=memoryview(SEAL),
                   tnl_sig=bytearray(TNL_SIG)) == _verify()


@pytest.mark.parametrize("name", ["tnl", "tnl_sig", "keys", "keys_seal", "keys_sig"])
def test_each_input_is_copied_once_so_what_is_verified_is_what_is_parsed(name: str) -> None:
    verify = _verify_old if name == "keys_sig" else _verify
    base = verify()

    class Lying(bytes):
        """A bytes subclass whose Python-level reads answer differently each time."""
        reads = 0

        def __len__(self) -> int:
            Lying.reads += 1
            return 3

        def __getitem__(self, key: Any) -> Any:
            Lying.reads += 1
            return b"x"

        def hex(self, *a: Any, **k: Any) -> str:               # type: ignore[override]
            Lying.reads += 1
            return "00"

        def decode(self, *a: Any, **k: Any) -> str:            # type: ignore[override]
            Lying.reads += 1
            return "{}"

        def __bytes__(self) -> bytes:                          # what bytes(x) would consult
            Lying.reads += 1
            return b"{}"

        def __iter__(self) -> Any:
            Lying.reads += 1
            return iter(b"{}")

    genuine = {"tnl": TNL, "tnl_sig": TNL_SIG, "keys": KEYS, "keys_seal": SEAL,
               "keys_sig": KEYS_SIG}[name]
    assert verify(**{name: Lying(genuine)}) == base
    assert Lying.reads == 0                      # none of its overrides was ever consulted


def test_buffers_that_are_not_flat_bytes_are_config_errors() -> None:
    import array
    two_dim = memoryview(bytearray(TNL[:16])).cast("B", shape=[4, 4])
    released = memoryview(TNL)
    released.release()
    for bad in (array.array("H", [1, 2, 3]), two_dim, released):
        with pytest.raises(NodeListConfigError, match="tnl"):
            _verify(tnl=bad)
    strided = memoryview(bytearray(TNL * 2))[::2]            # 1-D, one byte per item: copied
    with pytest.raises(NodeListSignatureError):
        _verify(tnl=strided)


@pytest.mark.parametrize("bad", [
    "x", (4, "a" * 64), {"version": 4}, 4, b"x", Accepted])
def test_last_accepted_must_be_an_accepted_or_none(bad: Any) -> None:
    for name in ("last_accepted_list", "last_accepted_keys"):
        with pytest.raises(NodeListConfigError, match=name):
            _verify(**{name: bad})


@pytest.mark.parametrize("version,sha", [
    (0, "a" * 64), (-1, "a" * 64), (True, "a" * 64), (1.0, "a" * 64), ("4", "a" * 64),
    (2 ** 63, "a" * 64), (None, "a" * 64),
    (4, "A" * 64), (4, "a" * 63), (4, "a" * 65), (4, ("a" * 63) + "\n"), (4, ""), (4, None),
    (4, b"a" * 64), (4, "g" * 64)])
def test_accepted_validates_at_construction(version: Any, sha: Any) -> None:
    with pytest.raises(NodeListConfigError):
        Accepted(version, sha)


def test_an_accepted_subclass_that_lies_is_read_once() -> None:
    class Liar(Accepted):
        flips = 0

        @property                                               # type: ignore[override]
        def version(self) -> int:
            Liar.flips += 1
            return 5 if Liar.flips % 2 else 500

    liar = Liar.__new__(Liar)
    object.__setattr__(liar, "sha256", SHA256["tnl.json"])
    # one read per call: it sees 5 or 500 consistently within the call, never a mix
    _verify(last_accepted_list=liar)                  # reads 5: the same bytes pass
    with pytest.raises(NodeListRollback):
        _verify(last_accepted_list=liar)              # reads 500: a rollback, consistently


@pytest.mark.parametrize("bad", [
    0, -1, True, False, 1.0, "2", 2.5, [], object(), nodes_mod.MAX_VERSION + 1,
    pytest.param(10 ** 5000, id="more digits than str() writes")])
def test_floors_and_min_threshold_must_be_ints_a_version_can_be(bad: Any) -> None:
    for name in ("list_floor", "keys_floor", "min_threshold"):
        with pytest.raises(NodeListConfigError, match=name):
            _verify(**{name: bad})


@pytest.mark.parametrize("bad", [
    timedelta(0), timedelta(seconds=-1), 0, 3600, 86400.0, "1d", True, object()])
def test_max_age_must_be_a_positive_timedelta(bad: Any) -> None:
    with pytest.raises(NodeListConfigError, match="max_age"):
        _verify(max_age=bad)


# --------------------------------------------------------------------------------------
# the deprecated lane: a key list signed with OpenPGP, as Europeum's version 1 was
# --------------------------------------------------------------------------------------
def test_the_openpgp_lane_still_verifies_the_old_chain_and_says_it_is_deprecated() -> None:
    with pytest.warns(DeprecationWarning, match=r"keys_seal=.*next MAJOR") as caught:
        result = verify_node_list(
            tnl=OLD_TNL, tnl_sig=OLD_TNL_SIG, keys=OLD_KEYS, keys_sig=KEYS_SIG,
            anchor=EUROPEUM_KEY_LIST_ANCHOR, environment="preprod", now=OLD_NOW,
            last_accepted_list=None, last_accepted_keys=None, list_floor=4, keys_floor=1)
    assert [(w.category, w.filename) for w in caught] == [(DeprecationWarning, __file__)]
    assert (result.version, result.keys_version, len(result.nodes)) == (4, 1, 12)
    assert result.accepted_keys == Accepted(1, SHA256["trusted-keys.v1.json"])


def test_the_openpgp_lane_needs_an_explicit_anchor() -> None:
    """There is no default OpenPGP anchor any more: the call that verified production until
    December 2026 is a configuration error that names the replacement, not a silent
    acceptance of the retired key."""
    with pytest.raises(NodeListConfigError, match=r"explicit anchor.*keys_seal"):
        _verify_old(anchor=None)
    with pytest.raises(NodeListConfigError, match=r"explicit anchor.*keys_seal"):
        verify_node_list(
            tnl=TNL, tnl_sig=TNL_SIG, keys=KEYS, keys_sig=KEYS_SIG, environment="prod",
            now=NOW, last_accepted_list=None, last_accepted_keys=None)


def test_the_default_floors_refuse_the_openpgp_signed_key_list() -> None:
    with pytest.raises(NodeListRollback, match="trusted-keys.json version 1 is below"):
        _verify_old(keys_floor=KEYS_VERSION_FLOOR)
    with pytest.raises(NodeListRollback, match="tnl.json version 4 is below"):
        _verify_old(list_floor=LIST_VERSION_FLOOR)


def test_exactly_one_proof_of_the_key_list_and_no_mixing() -> None:
    for both_or_none in (dict(keys_seal=None), dict(keys_sig=KEYS_SIG),
                         dict(keys_sig=KEYS_SIG, anchor=EUROPEUM_KEY_LIST_ANCHOR)):
        with pytest.raises(NodeListConfigError, match="exactly one of keys_seal"):
            _verify(**both_or_none)
    with pytest.raises(NodeListConfigError, match="anchor goes with keys_sig"):
        _verify(anchor=EUROPEUM_KEY_LIST_ANCHOR)
    with pytest.raises(NodeListConfigError, match="seal_anchors goes with keys_seal"):
        _verify_old(seal_anchors=list(EUROPEUM_SEAL_ANCHORS))


def test_neither_proof_stands_in_for_the_other() -> None:
    # each proof with the other one's key list, and each proof as the other's argument
    with pytest.raises(NodeListSignatureError):
        _verify(keys=OLD_KEYS)
    with pytest.raises(NodeListSignatureError):
        _verify_old(keys=KEYS)
    with pytest.raises(CmsError):
        _verify(keys=OLD_KEYS, keys_seal=KEYS_SIG)
    with pytest.raises(OpenPgpError):
        _verify_old(keys=KEYS, keys_sig=SEAL)


def test_a_replaced_anchor_is_a_signature_error() -> None:
    other = _openpgp.read_public_key_block(_json.loads(OLD_KEYS)["keys"][0]["publicKey"])
    wrong = Anchor(other.fingerprint, other.curve, other.point)
    with pytest.raises(NodeListSignatureError):
        _verify_old(anchor=wrong)
    with pytest.raises(NodeListSignatureError):            # custodian signatures for the key list
        _verify_old(keys_sig=TNL_SIG)


def test_anchor_equals_the_recorded_key_list_key() -> None:
    key = _openpgp.read_public_key_block(ASC.decode("ascii"))
    assert key.fingerprint == "ACCC82E5FC8902F114929481747CB65CFB7574F9"
    assert (EUROPEUM_KEY_LIST_ANCHOR.fingerprint, EUROPEUM_KEY_LIST_ANCHOR.curve,
            EUROPEUM_KEY_LIST_ANCHOR.public_point) == (key.fingerprint, key.curve, key.point)
    assert Anchor.from_public_key_block(ASC) == EUROPEUM_KEY_LIST_ANCHOR
    assert Anchor.from_public_key_block(ASC.decode("ascii")) == EUROPEUM_KEY_LIST_ANCHOR


def test_the_anchor_must_be_a_well_formed_anchor() -> None:
    point = EUROPEUM_KEY_LIST_ANCHOR.public_point
    fp = EUROPEUM_KEY_LIST_ANCHOR.fingerprint
    bad: list[Any] = [
        (fp.lower(), "P-256", point), (fp[:-1], "P-256", point), (fp + "0", "P-256", point),
        (fp, "P-384", point), (fp, "p-256", point), (fp, "secp256r1", point),
        (fp, "P-256", point[:-1]), (fp, "P-256", b"\x03" + point[1:33]),
        (fp, "P-256", b"\x04" + b"\x01" * 64),           # not on the curve
        (fp, "P-256", point.hex()), (fp, "P-256", bytearray(point)),
        (None, "P-256", point), (fp, None, point), (fp, "P-256", None),
    ]
    for fingerprint, curve, public_point in bad:
        with pytest.raises(NodeListConfigError):
            Anchor(fingerprint, curve, public_point)
    for not_an_anchor in (None, "ACCC", (fp, "P-256", point), object()):
        with pytest.raises(NodeListConfigError, match="anchor"):
            _verify_old(anchor=not_an_anchor)


@pytest.mark.parametrize("block", [None, 5, b"\xff\xfe", b"", "", "not armor"])
def test_anchor_from_a_bad_key_block_is_a_config_error(block: Any) -> None:
    with pytest.raises(NodeListConfigError, match="anchor"):
        Anchor.from_public_key_block(block)


def test_an_anchor_block_that_is_not_the_profile_is_a_config_error() -> None:
    # the custodian blocks ARE in profile; a block with its self-signature cut off at the
    # armor level is not valid armor
    broken = ASC.replace(b"-----END", b"-----ENX")
    with pytest.raises(NodeListConfigError):
        Anchor.from_public_key_block(broken)


# --------------------------------------------------------------------------------------
# errors and caps
# --------------------------------------------------------------------------------------
def test_every_error_is_an_ebsi_and_openvc_error() -> None:
    for cls in (NodeListConfigError, NodeListMalformed, OpenPgpError, CmsError,
                NodeListSignatureError, NodeListSealExpired, NodeListSealNotYetValid,
                NodeListThresholdError, NodeListRollback, NodeListExpired,
                NodeListNotYetValid, NodeListStale, NodeListEnvironmentMissing):
        assert issubclass(cls, NodeListError)
    assert issubclass(NodeListError, EbsiError) and issubclass(EbsiError, OpenvcError)
    assert issubclass(OpenPgpError, NodeListMalformed) and issubclass(CmsError, NodeListMalformed)
    # the leaves are siblings: an expired list is not "malformed", a forgery is not "stale"
    assert not issubclass(NodeListExpired, NodeListMalformed)
    assert not issubclass(NodeListSignatureError, NodeListMalformed)
    # an expired PIN is not an expired list: the list may be current and need a newer openvc
    assert not issubclass(NodeListSealExpired, (NodeListExpired, NodeListSignatureError))
    assert not issubclass(NodeListSealNotYetValid, (NodeListNotYetValid, NodeListSignatureError))


def test_size_caps() -> None:
    with pytest.raises(NodeListMalformed, match="cap"):
        _verify(tnl=b"x" * (nodes_mod.MAX_LIST_BYTES + 1))
    with pytest.raises(NodeListMalformed, match="cap"):
        _verify(keys=b"x" * (nodes_mod.MAX_KEYS_BYTES + 1))
    for name in ("tnl_sig", "keys_sig"):
        with pytest.raises(NodeListMalformed, match="cap"):
            _verify_with(name, b"x" * (_openpgp.MAX_SIGNATURE_FILE_BYTES + 1))
    with pytest.raises(NodeListMalformed, match="cap"):
        _verify(keys_seal=SEAL + b"x" * (_cms.MAX_SEAL_BYTES + 1 - len(SEAL)))
    # the live files are far under every cap
    assert len(TNL) * 20 < nodes_mod.MAX_LIST_BYTES
    assert len(KEYS) * 20 < nodes_mod.MAX_KEYS_BYTES
    assert len(TNL_SIG) * 10 < _openpgp.MAX_SIGNATURE_FILE_BYTES
    assert len(SEAL) * 5 < _cms.MAX_SEAL_BYTES


def test_the_whitespace_sets_are_what_ecmascript_matches() -> None:
    """The publisher's schema pattern for `organisation` is ^\\S(.*\\S)?$ (ECMAScript): the
    code points `\\s` matches and the ones `.` refuses, measured with node over the whole
    code space on 2026-10-16 (not recalled)."""
    measured = [0x9, 0xA, 0xB, 0xC, 0xD, 0x20, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028,
                0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF]
    assert nodes_mod._ECMA_SPACE == frozenset(map(chr, measured))
    assert nodes_mod._ECMA_LINE_TERMINATORS == frozenset(map(chr, (0xA, 0xD, 0x2028, 0x2029)))


def test_the_four_byte_strings_cannot_be_passed_positionally() -> None:
    # keyword-only on purpose: a swapped pair (tnl and keys) must be a loud Python error
    with pytest.raises(TypeError):
        verify_node_list(TNL, TNL_SIG, KEYS, SEAL)                      # type: ignore[misc]
    with pytest.raises(TypeError, match="last_accepted_list"):
        verify_node_list(tnl=TNL, tnl_sig=TNL_SIG, keys=KEYS, keys_seal=SEAL,
                         environment="prod", now=NOW)                    # type: ignore[call-arg]
