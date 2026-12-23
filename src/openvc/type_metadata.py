"""
openvc.type_metadata — SD-JWT VC Type Metadata (draft-ietf-oauth-sd-jwt-vc-28 §5).

Verifier side: resolve the Type Metadata a credential's ``vct`` points to, pin it with
``vct#integrity`` (a W3C Subresource-Integrity hash), enforce ``metadata.vct`` equals
the credential's ``vct``, walk the ``extends`` chain (parent before child, each
integrity-pinned, cycle-/depth-bounded), compose the inherited claim metadata, and
validate the credential against it — the DCQL-style ``path`` engine plus ``mandatory`` and
``sd``. Fetch is **opt-in** and every failure is **fail-closed** (§5.7: "*If claim metadata
processing or validation fails, the SD-JWT VC MUST be rejected*").

``aka_vcts`` (draft-28 §2.2.2.2) is orthogonal: Type Metadata does not
read it, and a type listed there does not imply a document to fetch. Shape
validation of the claim lives in :mod:`openvc.proof.sd_jwt`.

Two scope notes tied to the current draft:

* Embedded **JSON Schema was removed** from Type Metadata in draft-12 — there is no
  ``schema`` / ``schema_uri`` member and no schema dialect. Payload validation is done
  through the ``claims`` array, not a JSON Schema.
* §5.6 is about the credential as it was issued, so it needs the
  :class:`~openvc.proof.sd_jwt.VerifiedSdJwt` that the suite returned, whose ``provenance``
  says what was a Disclosure and where something is undisclosed. A dict of claims has lost
  that: ``sd`` is **not enforced** on one, and whatever was withheld counts as never issued.
  This is a documented boundary, not a silent skip:
  ``TypeMetadataResult.unconfirmed_mandatory`` is None then.

Reuses :func:`openvc.schema._verify_sri` (the reviewed, constant-time SRI check) and,
via the caller-supplied resolver, :func:`openvc.fetch.https_bytes_fetch` — so the fetch
inherits the SSRF / size / time guards. Type Metadata URLs are as untrusted as
``did:web``; never resolve them through the EBSI client.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, NamedTuple

from . import _json
from .errors import OpenvcError
from .proof._verify_common import safe_repr
from .proof.sd_jwt import _SD_JWT_VC_NON_DISCLOSABLE, SdProvenance, VerifiedSdJwt
from .schema import SchemaResolutionError, _verify_sri

__all__ = [
    "validate_type_metadata",
    "TypeMetadataResult",
    "TypeMetadataError",
    "TypeMetadataResolutionError",
    "TypeMetadataMismatch",
    "TypeMetadataClaimsInvalid",
    "ResolveTypeMetadata",
]

# A resolver maps a Type Metadata URL (the credential's ``vct``, or an ``extends`` URI)
# to the raw document bytes. Opt-in; e.g. openvc.resolvers.default_type_metadata_resolver.
ResolveTypeMetadata = Callable[[str], bytes]

# Bound the extends chain so a hostile hierarchy cannot exhaust resolution (§7.4).
_MAX_EXTENDS_DEPTH = 10

# The values §5.6.4 defines for `sd`; one that is left out means "allowed".
_SD_VALUES = frozenset({"always", "allowed", "never"})

# Bound path selection so a `null`-heavy path over a deeply-nested (issuer-signed)
# payload cannot blow up combinatorially. Generous for any real credential.
_MAX_SELECT_NODES = 10_000


class TypeMetadataError(OpenvcError):
    """Base class for SD-JWT VC Type Metadata failures."""


class TypeMetadataResolutionError(TypeMetadataError):
    """The Type Metadata could not be fetched, parsed, integrity-checked, its ``claims``
    are malformed or relax those of the type it extends, or the ``extends`` chain cycles /
    is too deep."""


class TypeMetadataMismatch(TypeMetadataError):
    """A resolved document's ``vct`` differs from the credential's ``vct``, or the caller named
    another ``vct`` or ``vct#integrity`` than those of the credential."""


class TypeMetadataClaimsInvalid(TypeMetadataError):
    """The credential does not satisfy the composed claim metadata, or what was passed is not
    something it can be checked on."""


@dataclass(frozen=True)
class TypeMetadataResult:
    """The outcome of Type Metadata processing for a verified SD-JWT VC."""
    vct: str
    documents: tuple[dict[str, Any], ...]     # the resolved chain, subtype first
    claims: tuple[dict[str, Any], ...]        # the composed claim-metadata objects
    # The mandatory paths that the presentation does not confirm: on the way there is a claim
    # that may have been withheld, or an array element that is not disclosed. Either can be a
    # decoy. Empty when every mandatory path is in sight. None when a dict was validated, which
    # cannot tell.
    unconfirmed_mandatory: tuple[tuple[str | int | None, ...], ...] | None = None


def validate_type_metadata(
    payload: VerifiedSdJwt | dict[str, Any],
    *,
    vct: str | None = None,
    vct_integrity: str | None = None,
    resolve: ResolveTypeMetadata,
    max_extends_depth: int = _MAX_EXTENDS_DEPTH,
) -> TypeMetadataResult:
    """Resolve and enforce the Type Metadata of a verified SD-JWT VC.

    Pass the :class:`~openvc.proof.sd_jwt.VerifiedSdJwt` that the suite returned (after the
    pipeline, ``result.raw``). The rules of §5.6 are checked on the credential as issued:

    * A mandatory claim that is not there is refused, unless something undisclosed may be that
      claim. Then it is accepted, and its path is in ``unconfirmed_mandatory``: require that to
      be empty if you need every mandatory claim confirmed.
    * A claim that is selectively disclosable, or is not, against its ``sd`` is refused.
    * An index in a path is a position in the array as issued, undisclosed elements included.

    ``vct`` and ``vct#integrity`` are then read from the credential. *vct* and *vct_integrity*
    may be left out, and may not contradict it.

    A dict of claims is accepted too, with what it can support. Whatever was withheld counts as
    never issued, a whole array element included, and a mandatory claim that is then missing is
    refused. One that only some elements of an array have is accepted, ``sd`` is not checked, and
    an index is a position in the disclosed array. *vct* is required then, and *vct_integrity* is
    only checked if you pass it.

    *resolve* fetches a Type Metadata document by URL (opt-in — pass e.g.
    :func:`openvc.resolvers.default_type_metadata_resolver`). Fails closed: an integrity
    mismatch, a document whose ``vct`` differs, an ``extends`` cycle / over-depth, or a
    claim-metadata violation each raise a :class:`TypeMetadataError`.
    """
    if isinstance(payload, VerifiedSdJwt):
        if not isinstance(payload.provenance, SdProvenance):
            raise TypeMetadataClaimsInvalid(
                "this VerifiedSdJwt has no SdProvenance: pass the one that the suite's verify() "
                "returned")
        vct, vct_integrity = _own_type(payload, vct, vct_integrity)
    elif not isinstance(payload, dict):
        raise TypeMetadataClaimsInvalid(
            "type metadata is validated on a VerifiedSdJwt (from the pipeline, `result.raw`) or "
            f"a dict of claims, not a {type(payload).__name__}")
    if vct is None:
        raise TypeMetadataResolutionError("there is no vct to resolve the type metadata of")

    documents, claims = _resolve_chain(vct, vct_integrity, resolve, max_extends_depth, [])
    unconfirmed = None
    if isinstance(payload, VerifiedSdJwt):
        unconfirmed = _validate_presentation(payload, claims)
    else:
        _validate_claims(payload, claims)
    return TypeMetadataResult(vct=vct, documents=tuple(documents), claims=tuple(claims),
                              unconfirmed_mandatory=unconfirmed)


def _own_type(
    verified: VerifiedSdJwt, vct: str | None, integrity: str | None,
) -> tuple[str | None, str | None]:
    """The credential's own ``vct`` and ``vct#integrity``. The caller may repeat them, not
    replace them, and may pin a credential that carries no integrity value."""
    if vct is not None and vct != verified.vct:
        raise TypeMetadataMismatch(f"vct {vct!r} is not the credential's, {verified.vct!r}")
    if "vct#integrity" in verified.claims:
        own = verified.claims["vct#integrity"]
        if not isinstance(own, str):
            raise TypeMetadataResolutionError(
                f"the credential's vct#integrity must be a string: {safe_repr(own)}")
        if integrity is not None and integrity != own:
            raise TypeMetadataMismatch(
                f"vct#integrity {integrity!r} is not the credential's, {own!r}")
        integrity = own
    return verified.vct, integrity


# --------------------------------------------------------------------------- #
# resolution + the extends chain
# --------------------------------------------------------------------------- #

def _resolve_chain(
    vct: str, integrity: str | None, resolve: ResolveTypeMetadata,
    max_depth: int, seen: list[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    if len(seen) >= max_depth:
        raise TypeMetadataResolutionError(
            f"type metadata extends chain exceeds {max_depth} levels")
    if vct in seen:
        raise TypeMetadataResolutionError(f"type metadata extends cycle at {vct!r}")
    seen.append(vct)

    document = _fetch_document(vct, integrity, resolve)
    documents = [document]
    claims = _claim_list(document, vct)

    extends = document.get("extends")
    if extends is not None:
        if not isinstance(extends, str):
            raise TypeMetadataResolutionError(
                f"type metadata {vct!r} has a non-string extends")
        parent_docs, parent_claims = _resolve_chain(
            extends, document.get("extends#integrity"), resolve, max_depth, seen)
        documents = documents + parent_docs
        claims = _compose_claims(child=claims, parent=parent_claims, vct=vct)
    return documents, claims


def _fetch_document(
    vct: str, integrity: str | None, resolve: ResolveTypeMetadata,
) -> dict[str, Any]:
    try:
        raw = resolve(vct)
    except Exception as exc:                            # SSRF block, oversize, HTTP error — or a
        raise TypeMetadataResolutionError(              # custom resolver's own error; all typed
            f"could not retrieve type metadata for {vct!r}: {exc}") from exc
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeMetadataResolutionError(
            f"type metadata resolver for {vct!r} must return bytes")
    raw = bytes(raw)

    # Integrity is verified over the RAW retrieved bytes, before parsing (§6).
    if integrity is not None:
        if not isinstance(integrity, str):
            raise TypeMetadataResolutionError(f"{vct!r} #integrity must be a string")
        try:
            _verify_sri(raw, integrity, vct)
        except SchemaResolutionError as exc:
            raise TypeMetadataResolutionError(
                f"type metadata for {vct!r} fails its integrity hash: {exc}") from exc

    try:
        document = _json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise TypeMetadataResolutionError(
            f"type metadata for {vct!r} is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise TypeMetadataResolutionError(
            f"type metadata for {vct!r} must be a JSON object")
    # The identity check (§5.3): the document must describe the type it was fetched for.
    if document.get("vct") != vct:
        raise TypeMetadataMismatch(
            f"type metadata vct {document.get('vct')!r} != requested {vct!r}")
    return document


def _claim_list(document: dict[str, Any], vct: str) -> list[dict[str, Any]]:
    if "claims" not in document:
        return []
    claims = document["claims"]
    if not isinstance(claims, list) or not all(isinstance(c, dict) for c in claims):
        raise TypeMetadataResolutionError(
            f"type metadata {vct!r} claims must be an array of objects")
    # Validate the path SHAPE at ingestion (path is REQUIRED, §5.6) so a malformed —
    # e.g. unhashable, a nested list — path fails closed as a typed error before it is
    # used as a dict/set key in _compose_claims.
    for claim in claims:
        if not _is_valid_path(claim.get("path")):
            raise TypeMetadataResolutionError(
                f"type metadata {vct!r} has a malformed claim path {claim.get('path')!r}")
        # §5.6 holds `mandatory` and `sd` to their definitions too: a `"true"` read as "not
        # mandatory" would drop the constraint. No other property is a reason to refuse the
        # document, a malformed `display` or `svg_id` included.
        mandatory, sd = claim.get("mandatory", False), claim.get("sd", "allowed")
        if not isinstance(mandatory, bool):
            raise TypeMetadataResolutionError(
                f"type metadata {vct!r} claim path {claim['path']} has a mandatory that is "
                f"not a boolean: {safe_repr(mandatory)}")
        if not isinstance(sd, str) or sd not in _SD_VALUES:
            raise TypeMetadataResolutionError(
                f"type metadata {vct!r} claim path {claim['path']} has an sd that is not "
                f"always, allowed or never: {safe_repr(sd)}")
    return claims


def _is_valid_component(component: Any) -> bool:
    return (isinstance(component, str) or component is None
            or (isinstance(component, int) and not isinstance(component, bool)
                and component >= 0))


def _is_valid_path(path: Any) -> bool:
    return isinstance(path, list) and bool(path) and all(_is_valid_component(c) for c in path)


def _compose_claims(
    *, child: list[dict[str, Any]], parent: list[dict[str, Any]], vct: str,
) -> list[dict[str, Any]]:
    # §5.6.5: the supertype's claim metadata is inherited. Where both describe a path, the
    # child's properties go on top of the inherited ones: a property the child leaves out (a
    # `mandatory`, an `sd`) still holds, and one it sets replaces the inherited one whole.
    # Child entries come first, then the parent entries for the other paths.
    inherited: dict[tuple, dict[str, Any]] = {}
    for entry in parent:
        key = _path_key(entry["path"])
        inherited[key] = _strictest(inherited[key], entry) if key in inherited else entry
    composed = [
        _extend_claim(inherited[key], entry, vct)
        if (key := _path_key(entry["path"])) in inherited else entry for entry in child]
    overridden = {_path_key(entry["path"]) for entry in child}
    return composed + [p for p in parent if _path_key(p["path"]) not in overridden]


def _extend_claim(base: dict[str, Any], claim: dict[str, Any], vct: str) -> dict[str, Any]:
    """*claim*'s properties on top of *base*'s, within the limits of §5.6.5.1: an extending
    type cannot make a mandatory claim optional, nor change an ``sd`` of always / never."""
    if base.get("mandatory") is True and claim.get("mandatory") is False:
        raise TypeMetadataResolutionError(
            f"type metadata {vct!r} makes claim path {claim['path']} optional, which the type "
            "it extends makes mandatory")
    sd = base.get("sd", "allowed")
    if sd != "allowed" and claim.get("sd", sd) != sd:
        raise TypeMetadataResolutionError(
            f"type metadata {vct!r} changes the sd of claim path {claim['path']} from {sd!r}, "
            f"set by the type it extends, to {claim['sd']!r}")
    return {**base, **claim}


def _strictest(first: dict[str, Any], second: dict[str, Any]) -> dict[str, Any]:
    """One entry for a path a type describes twice (nothing forbids it), for a type that
    extends it. It is mandatory if either entry says so, and has the first ``sd`` that is not
    ``allowed``: when one says ``always`` and the other ``never``, the second is lost."""
    merged = {**first, **second}
    if first.get("mandatory") is True:
        merged["mandatory"] = True
    if first.get("sd", "allowed") != "allowed":
        merged["sd"] = first["sd"]
    return merged


def _path_key(path: Any) -> tuple:
    return tuple(path) if isinstance(path, list) else (path,)


# --------------------------------------------------------------------------- #
# claim-metadata validation (the DCQL-style path engine + mandatory)
# --------------------------------------------------------------------------- #

def _validate_claims(payload: dict[str, Any], claims: list[dict[str, Any]]) -> None:
    for claim in claims:
        path = claim.get("path")
        if not isinstance(path, list) or not path:
            raise TypeMetadataClaimsInvalid("a claim metadata object needs a non-empty path")
        selection, missing = _select(payload, path)
        # `mandatory` (default false): the claim must be present in the payload being
        # validated. An empty array on the way to it leaves nothing to select and nothing
        # missing, so it is not a violation (§5.6.1.2). `sd` is not checked on a dict, which
        # does not say what came in a Disclosure: see _validate_presentation.
        if claim.get("mandatory") is True and missing and not selection:
            raise TypeMetadataClaimsInvalid(
                f"mandatory claim at path {path} is not present in the credential")


def _select(payload: dict[str, Any], path: list[Any]) -> tuple[list[Any], bool]:
    """Select the node(s) a Type Metadata / DCQL *path* addresses (§5.6.1.2): a string
    selects an object key, ``None`` selects every element of an array, a non-negative
    integer selects an array index. A component applied to the wrong node type is a
    structural error (reject); a missing key/index drops from the selection. Returns the
    selection and whether a key or an index was missing on the way."""
    nodes: list[Any] = [payload]
    missing = False
    for component in path:
        selected: list[Any] = []
        for node in nodes:
            if isinstance(component, str):
                if not isinstance(node, dict):
                    raise TypeMetadataClaimsInvalid(
                        f"path component {component!r} applied to a non-object")
                if component in node:
                    selected.append(node[component])
                else:
                    missing = True
            elif component is None:
                if not isinstance(node, list):
                    raise TypeMetadataClaimsInvalid("null path component applied to a non-array")
                selected.extend(node)
            elif isinstance(component, int) and not isinstance(component, bool) and component >= 0:
                if not isinstance(node, list):
                    raise TypeMetadataClaimsInvalid(
                        f"index path component {component} applied to a non-array")
                if component < len(node):
                    selected.append(node[component])
                else:
                    missing = True
            else:
                raise TypeMetadataClaimsInvalid(f"invalid path component {component!r}")
        nodes = selected
        if len(nodes) > _MAX_SELECT_NODES:
            raise TypeMetadataClaimsInvalid(
                f"claim path selection exceeds {_MAX_SELECT_NODES} nodes")
    return nodes, missing


# --------------------------------------------------------------------------- #
# the same on a presentation, knowing what was a Disclosure and what is undisclosed
# --------------------------------------------------------------------------- #

# An array element the presentation does not disclose: it was issued, its value is unknown.
_UNDISCLOSED = object()
_PLAIN = SdProvenance()


class _IssuedObject(NamedTuple):
    claims: dict[str, tuple[Any, bool]]       # name: (value, selectively disclosable)
    undisclosed: bool                         # a claim that is not there may have been withheld


def _as_issued(value: Any, provenance: SdProvenance) -> Any:
    """*value* as it was issued, for :func:`_select_issued`: an object is an
    :class:`_IssuedObject`, and an array a list of ``(element, selectively disclosable)`` with
    the undisclosed elements back in their places."""
    if isinstance(value, dict):
        claims = {}
        for name, claim in value.items():
            inner = provenance.members.get(name, _PLAIN)
            claims[name] = (_as_issued(claim, inner), inner.disclosed)
        return _IssuedObject(claims, bool(provenance.undisclosed))
    if isinstance(value, list):
        undisclosed = set(provenance.undisclosed)
        elements: list[tuple[Any, bool]] = []
        for element in value:
            while len(elements) in undisclosed:
                elements.append((_UNDISCLOSED, True))
            inner = provenance.members.get(len(elements), _PLAIN)
            elements.append((_as_issued(element, inner), inner.disclosed))
        while len(elements) in undisclosed:
            elements.append((_UNDISCLOSED, True))
        return elements
    return value


def _validate_presentation(
    verified: VerifiedSdJwt, claims: list[dict[str, Any]],
) -> tuple[tuple[str | int | None, ...], ...]:
    """Raise unless the credential satisfies *claims* (§5.6). Return the mandatory paths that
    only something undisclosed can satisfy, each once."""
    issued = _as_issued(verified.claims, verified.provenance or _PLAIN)
    unconfirmed: dict[tuple[str | int | None, ...], None] = {}
    for claim in claims:
        path, sd = claim["path"], claim.get("sd", "allowed")
        # §2.2.2.3 keeps `exp`, `status`, … and anything in them out of Disclosures. The draft
        # allows one of `credentialStatus` and the others that only openvc refuses, so the
        # absence of those is not the issuer's omission (§5.6).
        in_clear = path[0] in _SD_JWT_VC_NON_DISCLOSABLE
        selection, missing, hidden = _select_issued(
            issued, path, in_clear=in_clear, never=sd == "never")
        if claim.get("mandatory") is True:
            if missing:
                raise TypeMetadataClaimsInvalid(
                    f"mandatory claim at path {path} is not in the credential, and nothing it "
                    "leaves undisclosed can be that claim")
            if hidden:
                unconfirmed[tuple(path)] = None
        if sd == "always" and not all(disclosable for _, disclosable in selection):
            raise TypeMetadataClaimsInvalid(
                f"claim at path {path} is not selectively disclosable, and its sd is always")
        if sd == "never" and any(disclosable for _, disclosable in selection):
            raise TypeMetadataClaimsInvalid(
                f"claim at path {path} is selectively disclosable, and its sd is never")
    return tuple(unconfirmed)


def _select_issued(
    issued: _IssuedObject, path: list[Any], *, in_clear: bool, never: bool,
) -> tuple[list[tuple[Any, bool]], bool, bool]:
    """Evaluate *path* on the claims as issued (§5.6, §5.6.1.2). Returns the claims it selects,
    each with whether it is selectively disclosable; whether a key or an index on the way is
    missing; and whether one is out of sight, in something undisclosed. *in_clear*: nothing on
    the path may be in a Disclosure. *never*: the claim it leads to may not, by its ``sd``. A
    component applied to the wrong kind of value is an error, as in :func:`_select`."""
    nodes: list[tuple[Any, bool]] = [(issued, False)]
    missing = hidden = False
    for step, component in enumerate(path, 1):
        selected: list[tuple[Any, bool]] = []
        for node, _ in nodes:
            if node is _UNDISCLOSED:
                hidden = True                       # selects nothing: its contents are unknown
            elif isinstance(component, str):
                if not isinstance(node, _IssuedObject):
                    raise TypeMetadataClaimsInvalid(
                        f"path component {component!r} applied to a non-object")
                if component in node.claims:
                    selected.append(node.claims[component])
                elif node.undisclosed and not in_clear and not (never and step == len(path)):
                    hidden = True
                else:
                    # Not withheld: every digest here has its Disclosure, or this claim may not be
                    # in one. An undisclosed element is another matter: it may be a decoy.
                    missing = True
            elif not isinstance(node, list):
                raise TypeMetadataClaimsInvalid(
                    f"path component {component!r} applied to a non-array")
            elif component is None:
                selected.extend(node)
            elif component < len(node):
                selected.append(node[component])
                # §5.6 counts it as included, also where nothing may be in a Disclosure. A decoy
                # looks the same, so it is not confirmed.
                hidden = hidden or node[component][0] is _UNDISCLOSED
            else:
                missing = True                      # past the end of the array as issued
        nodes = selected
        if len(nodes) > _MAX_SELECT_NODES:
            raise TypeMetadataClaimsInvalid(
                f"claim path selection exceeds {_MAX_SELECT_NODES} nodes")
    return nodes, missing, hidden
