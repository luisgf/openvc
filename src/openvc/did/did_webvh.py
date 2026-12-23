"""
openvc.did.did_webvh — verify-side resolver for the did:webvh method (DIF
Recommended DID Method v1.0).

did:webvh is did:web plus a **self-certifying, hash-chained version log**: the DID
document is not fetched as a single ``did.json`` but *replayed* from a ``did.jsonl``
log whose every entry is cryptographically bound to the one before it. Resolving
therefore means **verifying history**, not just parsing a document:

    did:webvh:{SCID}:example.com:issuers:1  ->  https://example.com/issuers/1/did.jsonl

For each log entry (one JSON object per line) this checks, fail-closed:

* **SCID** (first entry) — the identifier is the ``base58btc(multihash-sha256(JCS(...)))``
  of the genesis entry with the SCID placeholdered out; a forged genesis cannot keep
  the same SCID. The SCID is the one in the **requested** DID (a well-formed base58btc
  segment, checked before any fetch): it must equal ``parameters.scid`` of the genesis
  entry, the placeholder substitution and the hash are computed with it, and it must be
  the SCID segment of every entry's ``state.id`` — so a log answers only for the DID it
  commits to, never for another DID of the same host (v1.0, "Reading did:webvh DID
  URLs"; #376).
* **entryHash chain** — each ``versionId`` is ``{n}-{entryHash}`` where the hash is
  computed over the entry with its predecessor's ``versionId`` substituted in; the
  version numbers must increment by one, so an inserted/removed/reordered entry breaks
  the chain.
* **proof** — each entry carries an ``eddsa-jcs-2022`` Data Integrity proof by a key in
  the *active* ``updateKeys``; the same JCS hashData + Ed25519 verify the DI suites use.
* **key pre-rotation** — once ``nextKeyHashes`` is set, the next entry's ``updateKeys``
  must hash into it, so a compromised current key cannot rotate to an attacker key.
* **versionTime** — no entry may be earlier than the one before it, or more than
  ``DEFAULT_LEEWAY_S`` (60 s) in the future of the resolver's clock (v1.0, Read; #400).
  The proof's ``created`` is not read.
* **state** — the state of the last entry *is* the DID document (v1.0, "The DID Log File"),
  so its ``id`` must be the requested DID and a ``didDocument`` member in it is refused, not
  unwrapped: the ``id`` that was checked is the ``id`` of the document that is returned.

Verify-side only: this resolves and validates a log; it does NOT create, update, rotate
or witness one (issuer-side tooling is out of scope). A log that declares a **witness
threshold** policy is refused fail-closed — openvc does not verify witness co-signatures,
so it will not silently downgrade to the un-witnessed trust model. Dependency-light — the
JCS, multibase/multihash and Ed25519 primitives already live in the core.

SSRF note: like did:web, did:webvh is intentionally cross-host, so it takes an injected
text fetch (pass :func:`openvc.fetch.https_text_fetch` for the SSRF-guarded one, or use
:func:`openvc.fetch.default_did_webvh_resolver`). Never route it through the EBSI
client's host allow-list.
"""
from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable

from .. import _json
from ..multibase import (
    MultibaseError, b58btc_decode, b58btc_encode, decode_multibase, read_varint,
)
from ..proof._jcs import JcsError, canonicalize
from ..proof._verify_common import DEFAULT_LEEWAY_S, safe_repr
from .base import DidDocument, DidResolutionError, parse_did_document
from .did_web import _did_web_url  # reuse the did:web host/path mapping (SSRF-neutral, pure)

# A did.jsonl is JSON Lines TEXT (not one JSON object), so this resolver takes a text
# fetch — Callable[[str], str] — not the JSON-object fetch did:web uses.
TextFetch = Callable[[str], str]
AsyncTextFetch = Callable[[str], Awaitable[str]]

_SCID_PLACEHOLDER = "{SCID}"
_MULTIHASH_SHA256_PREFIX = b"\x12\x20"      # multihash: sha2-256 (0x12), 32-byte digest (0x20)
_ED25519_MULTICODEC = 0xED                  # multicodec ed25519-pub varint head
_EDDSA_JCS = "eddsa-jcs-2022"
_MAX_LOG_ENTRIES = 1000          # bound a runaway log (the fetch already bounds total bytes)
_MAX_SCID_LEN = 128              # a SCID is base58btc(multihash): 46 chars for sha2-256. Cap the
#                                  requested DID's segment so an attacker-sized identifier is
#                                  refused before any fetch and never echoed in full
_MAX_SCID_DEPTH = 100            # bound _deep_replace_scid over the attacker-controlled genesis
#                                  entry (parity with _jcs / cbor / sd_jwt) — fail closed typed
#                                  before Python's RecursionError


class DidWebvhError(DidResolutionError):
    """A did:webvh log is malformed or fails a history/proof/pre-rotation check."""


# --------------------------------------------------------------------------- #
# identifier -> URL
# --------------------------------------------------------------------------- #

def _scid_segment(did: str) -> str:
    """The SCID segment of a ``did:webvh`` identifier, unchecked: ``""`` for any other
    string (so a ``state.id`` that is not a did:webvh never equals a real SCID)."""
    if not did.startswith("did:webvh:"):
        return ""
    return did[len("did:webvh:"):].partition(":")[0]


def _scid_of(did: str) -> str:
    """The SCID segment of the requested ``did:webvh`` identifier, checked to be a
    well-formed SCID — the value the whole replay is bound to.

    did:webvh v1.0 defines the SCID as ``base58btc(multihash(...))``, so the segment must
    be a non-empty base58btc string (the alphabet check is :func:`b58btc_decode`'s, the one
    openvc has); it is capped at ``_MAX_SCID_LEN`` characters so an attacker-sized
    identifier is refused, typed and cut by :func:`safe_repr`, before any fetch. Anything
    else — empty, an excluded character (``0``, ``O``, ``I``, ``l``), a separator, a
    non-ASCII code point, a lone surrogate — is a :class:`DidWebvhError`."""
    scid = _scid_segment(did)
    if not scid or len(scid) > _MAX_SCID_LEN:
        raise DidWebvhError(
            f"did:webvh {safe_repr(did)}: the SCID segment must be a non-empty base58btc "
            f"string of at most {_MAX_SCID_LEN} characters")
    try:
        b58btc_decode(scid)
    except MultibaseError as exc:
        raise DidWebvhError(
            f"did:webvh {safe_repr(did)}: the SCID segment is not base58btc ({exc})") from exc
    return scid


def _did_webvh_url(did: str) -> str:
    """Map a ``did:webvh`` identifier to its ``did.jsonl`` URL.

    The identifier is ``did:webvh:{SCID}:{did:web-style host+path}``; dropping the SCID
    segment leaves exactly a did:web identifier, so the host/path/``%3A``-port mapping is
    reused — only the file is ``did.jsonl`` (versioned log) instead of ``did.json``. The
    SCID segment is checked too (:func:`_scid_of`), so a malformed identifier maps to no
    URL and is refused before any fetch, on the sync and the async resolver alike."""
    msi = did[len("did:webvh:"):]
    scid, _, rest = msi.partition(":")
    if not scid or not rest:
        raise DidWebvhError("did:webvh must be did:webvh:{scid}:{domain}[:path...]")
    # Reuse did:web's mapping (and its host check) on the post-SCID remainder, then
    # swap the filename.
    try:
        web_url = _did_web_url("did:web:" + rest)
    except DidResolutionError as exc:
        raise DidWebvhError(f"did:webvh {safe_repr(did)}: {exc}") from exc
    _scid_of(did)
    return web_url[: -len("did.json")] + "did.jsonl"


# --------------------------------------------------------------------------- #
# hashing / key primitives (all validated against the didwebvh-rs golden vectors)
# --------------------------------------------------------------------------- #

def _jcs(obj: Any) -> bytes:
    try:
        return canonicalize(obj)
    except (JcsError, RecursionError, ValueError, TypeError) as exc:
        raise DidWebvhError(f"log entry is not JCS-canonicalizable: {exc}") from exc


def _multihash_b58(data: bytes) -> str:
    """``base58btc(0x12 0x20 ‖ sha256(data))`` — the did:webvh SCID / entryHash hash."""
    return b58btc_encode(_MULTIHASH_SHA256_PREFIX + hashlib.sha256(data).digest())


def _deep_replace_scid(obj: Any, scid: str, depth: int = 0) -> Any:
    """Replace every occurrence of *scid* with the ``{SCID}`` placeholder in all string
    values — the genesis entry carries the SCID in ``parameters.scid`` AND inside the DID
    string in ``state`` (id/controller/verificationMethod ids).

    ``depth`` bounds recursion over the attacker-controlled genesis entry: a hostile
    deeply-nested entry (in the band that survives ``json.loads`` but overruns the C stack)
    fails closed with a typed :class:`DidWebvhError`, not a bare ``RecursionError``."""
    if depth > _MAX_SCID_DEPTH:
        raise DidWebvhError(f"genesis entry nesting exceeds the maximum depth of {_MAX_SCID_DEPTH}")
    if isinstance(obj, str):
        return obj.replace(scid, _SCID_PLACEHOLDER)
    if isinstance(obj, list):
        return [_deep_replace_scid(x, scid, depth + 1) for x in obj]
    if isinstance(obj, dict):
        return {k: _deep_replace_scid(v, scid, depth + 1) for k, v in obj.items()}
    return obj


def _prerotation_hash(multikey: str) -> str:
    """The pre-rotation commitment hash of an updateKey — ``base58btc(multihash-sha256(
    utf8(multikey)))`` over the multikey STRING (not its JCS form)."""
    return _multihash_b58(multikey.encode("utf-8"))


def _multikey_to_jwk(multikey: str) -> dict[str, Any]:
    """Decode an Ed25519 ``z6Mk…`` multikey to an OKP JWK, fail-closed. did:webvh v1.0
    ``updateKeys`` are Ed25519 (the ``eddsa-jcs-2022`` proof suite)."""
    try:
        raw = decode_multibase(multikey)
        code, off = read_varint(raw)
    except MultibaseError as exc:
        raise DidWebvhError(f"invalid updateKey multikey {multikey!r}: {exc}") from exc
    key = raw[off:]
    if code != _ED25519_MULTICODEC or len(key) != 32:
        raise DidWebvhError(
            f"updateKey {multikey!r} is not an Ed25519 multikey "
            f"(codec 0x{code:x}, {len(key)} bytes)")
    return {"kty": "OKP", "crv": "Ed25519",
            "x": base64.urlsafe_b64encode(key).rstrip(b"=").decode("ascii")}


def _entry_without_proof(entry: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in entry.items() if k != "proof"}


# --------------------------------------------------------------------------- #
# per-entry verification
# --------------------------------------------------------------------------- #

def _verify_entry_proof(entry: dict[str, Any], active_keys: list[str]) -> None:
    """Verify the entry's ``eddsa-jcs-2022`` Data Integrity proof by a key in
    *active_keys*. hashData = ``sha256(JCS(proofConfig)) ‖ sha256(JCS(entry−proof))`` —
    the same shape as the JCS DI suites, over the log entry as the document."""
    from ..keys import UnusablePublicKey, verify_signature      # local: keeps did<-keys import lazy

    proofs = entry.get("proof")
    if isinstance(proofs, dict):              # tolerate a single proof object
        proofs = [proofs]
    if not isinstance(proofs, list) or not proofs:
        raise DidWebvhError("log entry has no proof")

    active = set(active_keys)
    document = _entry_without_proof(entry)
    doc_hash = hashlib.sha256(_jcs(document)).digest()

    for proof in proofs:
        if not isinstance(proof, dict):
            continue
        if proof.get("type") != "DataIntegrityProof" or proof.get("cryptosuite") != _EDDSA_JCS:
            continue
        if proof.get("proofPurpose") != "assertionMethod":
            continue
        vm = proof.get("verificationMethod")
        pv = proof.get("proofValue")
        if not isinstance(vm, str) or not isinstance(pv, str):
            continue
        # The verificationMethod names a key that MUST appear verbatim in active updateKeys.
        multikey = vm[len("did:key:"):].split("#", 1)[0] if vm.startswith("did:key:") else ""
        if multikey not in active:
            continue
        config = {k: v for k, v in proof.items() if k != "proofValue"}
        hash_data = hashlib.sha256(_jcs(config)).digest() + doc_hash
        try:
            sig = decode_multibase(pv)
        except MultibaseError:
            continue
        try:
            verified = verify_signature(
                alg="EdDSA", public_jwk=_multikey_to_jwk(multikey),
                signing_input=hash_data, signature=sig)
        except UnusablePublicKey as exc:   # an updateKey that is no usable key: the log is refused
            raise DidWebvhError(
                f"updateKey {multikey!r} is not a usable Ed25519 key: {exc}") from exc
        if verified:
            return
    raise DidWebvhError(
        "no valid eddsa-jcs-2022 proof by an authorized updateKey on this log entry")


def _parse_version_id(version_id: Any, expected_number: int) -> str:
    """Split ``{n}-{entryHash}``, checking *n* == *expected_number*; return entryHash."""
    if not isinstance(version_id, str) or "-" not in version_id:
        raise DidWebvhError(f"malformed versionId {safe_repr(version_id)}")
    number, _, entry_hash = version_id.partition("-")
    if number != str(expected_number) or not entry_hash:
        raise DidWebvhError(
            f"versionId {safe_repr(version_id)} is not version {expected_number} of the log")
    return entry_hash


def _witness_policy_active(witness: Any) -> bool:
    """Whether *witness* declares a policy that requires witness co-signatures.

    A ``did:webvh`` witness parameter is ``{"threshold": N, "witnesses": [...]}``.
    openvc cannot verify witness attestations, so ANY active policy must fail closed
    (:meth:`resolve` refuses) rather than silently downgrade to the un-witnessed model.
    The type of *threshold* is irrelevant to whether a policy is declared — a float,
    a string, or an omitted threshold alongside a witnesses list all still bind — so
    this treats any non-empty ``witnesses`` list, or any ``threshold`` that is not an
    explicit zero/false disable, as an active policy.
    """
    if not isinstance(witness, dict) or not witness:
        return False
    witnesses = witness.get("witnesses")
    if isinstance(witnesses, list) and len(witnesses) > 0:
        return True
    threshold = witness.get("threshold")
    return threshold is not None and threshold != 0     # 0 / False disable; else it binds


def _version_time(entry: dict[str, Any]) -> datetime:
    raw = entry.get("versionTime")
    if not isinstance(raw, str):
        raise DidWebvhError("log entry has no versionTime")
    text = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise DidWebvhError(f"invalid versionTime {raw!r}: {exc}") from exc
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------- #
# the resolver
# --------------------------------------------------------------------------- #

class _WebvhReplay:
    """Shared did:webvh log replay — the SCID / entryHash-chain / proof / pre-rotation
    verification both resolvers run once the ``did.jsonl`` text is fetched. The replay is
    pure compute, so only the fetch (sync vs async) differs between the two subclasses."""

    _did_to_url = staticmethod(_did_webvh_url)
    _allow_pq = False

    def _set_allow_pq(self, allow_pq: Any) -> None:
        if type(allow_pq) is not bool:
            raise DidWebvhError(
                f"allow_pq must be True or False, got {type(allow_pq).__name__}")
        self._allow_pq = allow_pq

    def supports(self, did: str) -> bool:
        return did.startswith("did:webvh:")

    def _replay(self, did: str, log: str) -> DidDocument:
        # The SCID of the REQUESTED DID is what the replay is bound to: the genesis entry
        # must declare it and hash to it, and every state must carry it (v1.0, "Reading
        # did:webvh DID URLs"). The log's own `parameters.scid` is only compared with it,
        # never used in its place — a log that is self-consistent under another SCID is not
        # this DID's log, whatever its `state.id` says (#376). Checked here as well as in
        # the URL mapping, so a direct caller of the replay gets the same contract.
        scid_from_did = _scid_of(did)
        entries = self._parse_lines(log)
        now = datetime.now(timezone.utc)        # one reading: every entry is held to it

        prev_version_id: str | None = None
        prev_time: datetime | None = None
        active_keys: list[str] = []            # updateKeys in force, carried forward
        next_key_hashes: list[str] = []        # pre-rotation commitment in force
        witness: dict[str, Any] = {}           # witness policy in force, carried forward
        state: dict[str, Any] = {}
        deactivated = False

        for index, entry in enumerate(entries):
            number = index + 1
            params = entry.get("parameters")
            if not isinstance(params, dict):
                raise DidWebvhError(f"entry {number} has no parameters object")
            declared_keys = params.get("updateKeys")
            # updateKeys, when present, must be a list of multikey STRINGS — a non-string
            # element would otherwise crash _prerotation_hash with a bare AttributeError,
            # before the entryHash/proof checks (so with no valid signature required).
            # A multikey is base58btc, so ASCII by definition: a lone UTF-16 surrogate
            # (JSON "\ud800") would crash the same hash with a bare UnicodeEncodeError.
            if declared_keys is not None and (
                    not isinstance(declared_keys, list)
                    or not all(isinstance(k, str) and k.isascii() for k in declared_keys)):
                raise DidWebvhError(
                    f"entry {number}: updateKeys must be a list of ASCII multikey strings")

            # -- authorized signing keys for THIS entry -------------------- #
            if index == 0:
                if params.get("method") != "did:webvh:1.0":
                    raise DidWebvhError(
                        f"unsupported did:webvh method {params.get('method')!r} "
                        "(need did:webvh:1.0)")
                declared_scid = params.get("scid")
                if not isinstance(declared_scid, str) or not declared_scid:
                    raise DidWebvhError("genesis entry has no scid")
                if declared_scid != scid_from_did:
                    raise DidWebvhError(
                        "the SCID of the requested DID does not match the log's genesis SCID "
                        f"({safe_repr(scid_from_did)} != {safe_repr(declared_scid)})")
                if not isinstance(declared_keys, list) or not declared_keys:
                    raise DidWebvhError("genesis entry has no updateKeys")
                authorized = declared_keys
                predecessor = scid_from_did
            elif next_key_hashes:               # pre-rotation active (set by the previous entry)
                if not isinstance(declared_keys, list) or not declared_keys:
                    raise DidWebvhError(
                        f"entry {number}: pre-rotation is active but it declares no updateKeys")
                for key in declared_keys:
                    if _prerotation_hash(key) not in next_key_hashes:
                        raise DidWebvhError(
                            f"entry {number}: updateKey {key!r} is not a pre-rotated key "
                            f"(its hash is not in the previous nextKeyHashes)")
                authorized = declared_keys
                assert prev_version_id is not None
                predecessor = prev_version_id
            else:                               # no pre-rotation: signed by the keys in force
                authorized = active_keys
                assert prev_version_id is not None
                predecessor = prev_version_id

            # -- SCID (genesis): the requested DID's, not the log's -------- #
            if index == 0:
                prelim = _deep_replace_scid(
                    {**_entry_without_proof(entry), "versionId": _SCID_PLACEHOLDER},
                    scid_from_did)
                if _multihash_b58(_jcs(prelim)) != scid_from_did:
                    raise DidWebvhError("SCID does not match the genesis entry (forged inception)")

            # -- entryHash chain ------------------------------------------- #
            entry_hash = _parse_version_id(entry.get("versionId"), number)
            assert predecessor is not None
            rehashed = {**_entry_without_proof(entry), "versionId": predecessor}
            recomputed = _multihash_b58(_jcs(rehashed))
            if recomputed != entry_hash:
                raise DidWebvhError(
                    f"entry {number}: entryHash mismatch — the log entry has been tampered with")

            # -- versionTime (monotonic, not in the future) ---------------- #
            vtime = _version_time(entry)
            if prev_time is not None and vtime < prev_time:
                raise DidWebvhError(f"entry {number}: versionTime goes backwards")
            # A difference, never `now + tolerance`: nothing to overflow at year 9999 (#400).
            if vtime - now > timedelta(seconds=DEFAULT_LEEWAY_S):
                raise DidWebvhError(
                    f"entry {number}: versionTime {safe_repr(entry['versionTime'])} is more "
                    f"than {DEFAULT_LEEWAY_S} s in the future")

            # -- proof ----------------------------------------------------- #
            _verify_entry_proof(entry, authorized)

            # -- carry parameters forward ---------------------------------- #
            if isinstance(declared_keys, list):
                active_keys = declared_keys
            if "nextKeyHashes" in params:
                nkh = params.get("nextKeyHashes")
                next_key_hashes = nkh if isinstance(nkh, list) else []
            if "witness" in params:
                w = params.get("witness")
                witness = w if isinstance(w, dict) else {}
            if "deactivated" in params:
                deactivated = bool(params.get("deactivated"))

            # A declared witness policy requires threshold witness co-signatures on each
            # entry, so a compromised updateKey alone cannot push an accepted update. openvc
            # does not verify witness attestations (verify-side witnessing is unsupported),
            # so a log that mandates them fails CLOSED rather than silently downgrading to
            # the un-witnessed trust model.
            if _witness_policy_active(witness):
                raise DidWebvhError(
                    f"entry {number}: a witness policy ({witness!r}) is declared, but verify-side "
                    "witness verification is unsupported — refusing to downgrade trust")

            new_state = entry.get("state")
            if not isinstance(new_state, dict):
                raise DidWebvhError(f"entry {number} has no state (DID document)")
            # Every state carries the requested DID's SCID (the full DID is compared on the
            # last state below; a portable log may change host, never SCID).
            state_id = new_state.get("id")
            if not isinstance(state_id, str) or _scid_segment(state_id) != scid_from_did:
                raise DidWebvhError(
                    f"entry {number}: the SCID segment of state.id {safe_repr(state_id)} != "
                    f"the requested DID's SCID {safe_repr(scid_from_did)}")
            state = new_state
            prev_version_id = entry["versionId"]
            prev_time = vtime

        if state.get("id") != did:
            # Both values through safe_repr: the state is host-controlled and self-signed, so
            # an attacker-sized id must not become an attacker-sized error.
            raise DidWebvhError(
                f"resolved document id {safe_repr(state.get('id'))} != requested {safe_repr(did)}")
        if "didDocument" in state:
            # In did:webvh the log state IS the DID document (v1.0, "The DID Log File"; Read
            # step 6): the spec defines no `didDocument` member in it. parse_did_document
            # unwraps one (it tolerates the resolution envelope the EBSI registry and
            # did:web may serve, ADR-0001), which would return a document other than the
            # state whose `id` was just compared. The controller signs the wrapper too, so
            # it passes every log check above; refuse it here, in the returned (last) state
            # only (the earlier states are never parsed). A present-but-null member counts.
            raise DidWebvhError(
                f"did:webvh {safe_repr(did)}: the log state carries a 'didDocument' member; "
                "the state is the DID document itself, so a wrapper is refused")
        if deactivated:
            # A deactivated DID resolves, but its keys must not be handed back for
            # verification — fail closed so a caller cannot trust a retired identity.
            raise DidWebvhError(f"did:webvh {safe_repr(did)} is deactivated")
        # allow_pq widens only the returned document's verification methods; the log's own
        # update keys stay classical (eddsa-jcs-2022), whatever the flag. The default call
        # is the one it always was (no keyword), so it stays exactly as before.
        doc = (parse_did_document(state, allow_pq=True) if self._allow_pq
               else parse_did_document(state))
        if doc.id != did:       # defence in depth, as did:web: the document returned is the one
            raise DidWebvhError(                    # for the DID asked for, whatever the parser
                f"resolved document id {safe_repr(doc.id)} != requested {safe_repr(did)}")
        return doc

    def _parse_lines(self, log: str) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        for line in log.splitlines():
            if not line.strip():
                continue
            if len(entries) >= _MAX_LOG_ENTRIES:
                raise DidWebvhError(f"did.jsonl exceeds {_MAX_LOG_ENTRIES} entries")
            try:
                obj = _json.loads(line)
            except (ValueError, json.JSONDecodeError, RecursionError) as exc:
                raise DidWebvhError(f"did.jsonl line is not valid JSON: {exc}") from exc
            if not isinstance(obj, dict):
                raise DidWebvhError("each did.jsonl line must be a JSON object")
            entries.append(obj)
        if not entries:
            raise DidWebvhError("did.jsonl is empty")
        return entries


class DidWebvhResolver(_WebvhReplay):
    """Resolve a ``did:webvh`` DID by fetching and **replaying** its ``did.jsonl`` log.

    Takes an injected text fetch (``Callable[[str], str]`` returning the raw ``did.jsonl``);
    pass :func:`openvc.fetch.https_text_fetch`, or use
    :func:`openvc.fetch.default_did_webvh_resolver`.

    *allow_pq* (**EXPERIMENTAL**, ADR-0010, default ``False``; exactly ``True`` or ``False``)
    also decodes an ML-DSA ``publicKeyMultibase`` (DRAFT multicodec) in the resolved document
    to an ``AKP`` JWK; the log's update-key proofs are unaffected. The pipeline never flips
    it on a resolver you built."""

    def __init__(self, fetch: TextFetch, *, allow_pq: bool = False) -> None:
        self._fetch = fetch
        self._set_allow_pq(allow_pq)

    def resolve(self, did: str) -> DidDocument:
        return self._replay(did, self._fetch(_did_webvh_url(did)))


class AsyncDidWebvhResolver(_WebvhReplay):
    """The async counterpart of :class:`DidWebvhResolver` — awaits an injected async text
    fetch (pass :func:`openvc.fetch.https_text_fetch_async`, or use
    :func:`openvc.fetch.default_async_did_webvh_resolver`), then replays the log (pure
    compute). Identical history/proof/pre-rotation checks. *allow_pq* is as on
    :class:`DidWebvhResolver`."""

    def __init__(self, fetch: AsyncTextFetch, *, allow_pq: bool = False) -> None:
        self._fetch = fetch
        self._set_allow_pq(allow_pq)

    async def resolve(self, did: str) -> DidDocument:
        return self._replay(did, await self._fetch(_did_webvh_url(did)))


__all__ = [
    "AsyncDidWebvhResolver",
    "AsyncTextFetch",
    "DidWebvhError",
    "DidWebvhResolver",
    "TextFetch",
]
