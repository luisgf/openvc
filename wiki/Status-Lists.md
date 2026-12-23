# Status lists (revocation)

A status list is a bitstring an issuer publishes; each credential points at
one bit of it (`credentialStatus`), and flipping the bit revokes (or suspends)
the credential without reissuing anything. openvc implements **both** wire
encodings behind **one interface** — the W3C
[Bitstring Status List](https://www.w3.org/TR/vc-bitstring-status-list/)
(a W3C Recommendation since 2025-05) and
the IETF [Token Status List](https://datatracker.ietf.org/doc/draft-ietf-oauth-status-list/)
(draft-21, IESG-approved and in the RFC Editor queue as of 2026-07) — and can
**check and issue** either. The Token Status List codec is pinned byte-for-byte to
the draft's §4.1 worked examples, and the Bitstring codec to the W3C REC's own
`encodedList` example (plus a third-party Digital Bazaar vector).

The Bitstring `encodedList` is **multibase**-encoded (a leading `u`, base64url) as the
REC mandates: `decode_bitstring` consumes real W3C lists that carry the `u` prefix and
still reads legacy prefix-less lists, and `encode_bitstring` emits the conformant `u`.

## Issue a list, stamp a credential, revoke it

```python
from openvc.status import (
    build_status_list_credential,
    build_status_list_entry,
    check_credential_status,
    new_bitstring,
    set_status_bit,
)

LIST_URL = "https://issuer.example/status/1"
INDEX = 17

# A credential the issuer hands out, pointing at bit 17 of the list.
credential = {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    "type": ["VerifiableCredential"], "issuer": "did:example:issuer",
    "credentialStatus": build_status_list_entry(
        status_list_credential=LIST_URL, index=INDEX),
    "credentialSubject": {"id": "did:example:alice"},
}


def status_list(revoked: bool):
    """The (unsigned) status-list credential a resolver would fetch + verify."""
    bits = new_bitstring(1024)
    if revoked:
        set_status_bit(bits, INDEX, 1)
    return build_status_list_credential(
        id=LIST_URL, issuer="did:example:issuer", bitstring=bits)


live, dead = status_list(revoked=False), status_list(revoked=True)
print(check_credential_status(credential, resolve_status_list=lambda _u: live).revoked)
print(check_credential_status(credential, resolve_status_list=lambda _u: dead).revoked)
```

In production, sign the status-list credential like any other credential and
serve it at `LIST_URL`.

The builders hold what they mint to the rules the verifier applies, so a bad value
fails at build time with a `StatusListError` instead of in the field:

- `index` is an `int` below 2^27, the same rule as the check side. A `bool`, a
  `float` (`NaN` included), a string, a negative or an oversized index raises. The
  W3C entry still *emits* it as the base-10 string the spec asks for, and the IETF
  `idx` stays a JSON integer.
- `status_list_credential`, `status_purpose` and the IETF `uri` are non-empty strings.
- A list is a `bytes`, `bytearray`, `memoryview` or `array.array` (wrap any other
  buffer in `memoryview()`; an `int` is refused, where it used to become a zeroed
  list, and so is anything else `bytes()` would have taken, a `list` or `tuple` of
  ints say: pass `bytes(values)`). A non-contiguous `memoryview` counts as the bytes
  it shows. It may not exceed the 16 MiB the verifier decompresses:
  `build_status_list_credential` and `build_status_list_token`
  refuse a longer one, and `new_bitstring(size)` / `new_status_list(size, bits=...)`
  refuse a `size` that would need it: 2^27 one-bit statuses, but only 2^24 at 8 bits.
- The time inputs and `ttl` follow the verifier's shape rules too, and a naive
  `datetime` is read as UTC in both builders (the section below).
- The strings an artefact names are checked too: the credential's `issuer`,
  `subject_id` and `contexts`, an entry's `id` and the token's `issuer`. An empty or
  falsy value is an error, not a way to ask for the default (the subsection on issuer, subject, contexts and the entry `id`, below).

`get_status_bit`, `set_status_bit`, `get_status` and `set_status` hold their `index` to
the same type rule (the list's own length bounds it): a `bool` is no longer read as
index 1, and a `float` is a `StatusListError`, not a `TypeError`. `set_status` also
wants an `int` `value`, while `set_status_bit` still reads its `value` for truthiness.

This is a behaviour change in 1.32.3: some inputs that used to build something are
now refused. Most minted an entry or a list that the verifier then refused in the
field, or raised a bare `TypeError` (a `bool`, `float` or oversized index, a list past
16 MiB, a `bits` of `True`). Some built an artefact that worked and are refused only
because they were never the documented types. Pass these instead:

- anything `bytes()` accepted as the list that is not a buffer (a `list`, `tuple`,
  `range`, generator, `dict` or an object with `__bytes__`): `bytes(values)`;
- an integral `Decimal` or `Fraction` as the index: `int(index)`;
- a `bool` or `Fraction` `bits` or `size`: the `int` (`1`);
- a falsy `status_purpose` (`""`, `None`, `0`) or an empty `id` on the list credential:
  the purpose (`"revocation"` is the default) and the URL.

The [CHANGELOG](https://github.com/luisgf/openvc/blob/main/CHANGELOG.md) entry for
1.32.3 lists every case.

### Times and `ttl`

`valid_from` / `valid_until` (the credential) are a `datetime` or `None`;
`issued_at` / `expires` (the token) are a `datetime` or a finite number of epoch
seconds, so `time.time()` still works. A `datetime` is read the way every openvc
clock check reads one: **a naive value is UTC**, never the host's local time, and an
aware one is converted. Both builders agree, so one naive `datetime` is the same
instant in the credential's `validFrom` and in the token's `iat`, on any host:

```python
from datetime import datetime

from openvc.status import build_status_list_credential, new_bitstring

naive = datetime(2026, 1, 1, 12, 0)             # UTC, whatever zone this host is in
vc = build_status_list_credential(
    id="https://issuer.example/status/1", issuer="did:example:issuer",
    bitstring=new_bitstring(64), valid_from=naive, ttl=300)
assert vc["validFrom"] == "2026-01-01T12:00:00Z"
```

These are a `StatusListError` at build time, before anything is signed:

- a `valid_from` / `valid_until` that is not a `datetime` (an ISO string, an epoch
  number, a `date`);
- in any of the four parameters, a `datetime` with no UTC equivalent between years 1 and
  9999 (year 1 at `+01:00`, `9999-12-31T23:00` at `-05:00`) or whose `tzinfo` raises.
  Both builders read a `datetime` the same way, and the token takes its epoch from the
  plain `datetime` that reading returns, never from the object the caller passed;
- an `issued_at` / `expires` that is a `bool`, a digit string (`"1700000000"`), a
  `date`, a `timedelta`, `NaN`, `inf`, or an integer no float holds (`10**400`) — the
  last would have been signed and then refused by `verify_status_list_token`, which
  only accepts a finite NumericDate;
- a `ttl` that is not `None` or a positive `int`: a `bool`, a `float` (`NaN` and `inf`
  included, which are not JSON), a string, `0`, a negative number, a `list`. The IETF
  `ttl` is seconds and the W3C one milliseconds; the builder does not convert.

The order of a window is not checked, by the builders or by the verifiers: a past
`expires`, an `issued_at` in the future, an `expires` before `issued_at` and a
`valid_until` before `valid_from` all build. `verify_status_list_token` /
`VcJwtProofSuite.verify` refuse the artefact when the time they read it at falls outside
the window by more than their leeway (60 seconds by default), so a window inverted by less
than the leeway is still accepted. The leeway is a whole number of seconds from 0 to a day
([Getting started](Getting-Started#clock-skew-leeway_s)); `verify_status_list_token` and the four `default_status_list*_resolver` factories
refuse anything else with `StatusListError`, before they read the token.

This is a behaviour change in 1.32.4. A digit string or a `bool` for `issued_at` /
`expires`, a `Decimal` or `Fraction` there (pass `int(x)`), and a `ttl` that is not a
positive `int` used to build and are now refused, and so is a `datetime` that has no UTC
equivalent, which `build_status_list_token` used to sign as an `iat` / `exp` (year 1 at
`+01:00` as `-62135600400`). A naive `valid_from` / `valid_until`
on a host that is not on UTC now yields its UTC reading, a different `validFrom` /
`validUntil` string from before for the same call (it used the host's local zone): pass
an aware `datetime` if you meant local time. The
[CHANGELOG](https://github.com/luisgf/openvc/blob/main/CHANGELOG.md) entry for 1.32.4
has the list.

### Issuer, subject, contexts and the entry `id`

The strings a list names used to be copied as given, and the proof suite you signed with
decided whether they mattered: a `contexts` string was accepted by VC-JWT and by
`eddsa-jcs-2022` and refused only at `add_proof` by `eddsa-rdfc-2022`. The builder is the
one place that can decide for all of them, so it holds these to what the verifier reads:

| Parameter | Accepted | `StatusListError` |
|---|---|---|
| `issuer`, `build_status_list_credential` | a non-empty string, or an object with a non-empty string `id` and no `@id` (other members, such as `name`, are carried as given) | `None`, `""`, a number, `bytes`, a list; an object with no string `id`, or with an `@id`, equal or not, or with a member named `_sd`, `_sd_alg` or `...` at any depth, or nested past 98 levels |
| `subject_id` | `None` (the subject is `<id>#list`) or a non-empty string | `""`, `0`, `[]`, `{}`, any non-string |
| `contexts` | `None` (the VC 2.0 context) or a non-empty `list` / `tuple` that starts with a VC base context, followed by context URLs (non-empty strings) or inline context objects | a bare string (it was read one character at a time), a `dict`, an iterator, an empty list, a first entry that is not a VC base context, any other entry that is not a non-empty string or an object, an inline object with a member named `_sd`, `_sd_alg` or `...` at any depth, or nested past 97 levels |
| `id`, `build_status_list_entry` | `None` (the entry has no `id`) or a non-empty string | `""`, `0`, `[]`, `{}`, any non-string |
| `issuer`, `build_status_list_token` | `None` (no `iss` claim) or a non-empty string | `""`, `0`, `[]`, `{}`, any non-string |

`None` is the only way to ask for a default. An empty or falsy value (`subject_id=""`,
`contexts=[]`, `contexts=0`) used to be replaced by the default without a word and is now
an error. A VC base context is `https://www.w3.org/ns/credentials/v2` or
`https://www.w3.org/2018/credentials/v1`, the rule the RDF suites apply to the first entry.
It is a shape rule, not a promise that the list verifies on every lane: only the VC 2.0
context defines `BitstringStatusListCredential`, `encodedList` and `statusPurpose`, and
only it is bundled, so pass it first. A list that starts with the VC 1.1 context builds and
is read by VC-JWT and `eddsa-jcs-2022`, which load no context, and `eddsa-rdfc-2022`
refuses it at `add_proof` (`DocumentLoaderError`: the 1.1 document is not bundled). A context
URL that is not bundled with openvc still needs `extra_contexts` on the `eddsa-rdfc-2022`
suite.

```python
from openvc.status import StatusListError, build_status_list_credential, new_bitstring

VC2 = "https://www.w3.org/ns/credentials/v2"
vc = build_status_list_credential(
    id="https://issuer.example/status/1",
    issuer={"id": "did:example:issuer", "name": "Example issuer"},
    bitstring=new_bitstring(64),
    contexts=[VC2, {"@vocab": "https://example.org/terms#"}])
assert vc["credentialSubject"]["id"] == "https://issuer.example/status/1#list"

try:
    build_status_list_credential(
        id="https://issuer.example/status/1", issuer="did:example:issuer",
        bitstring=new_bitstring(64), contexts="https://example.org/ctx")
except StatusListError as exc:
    print(exc)          # contexts must be None or a non-empty list of context URLs ...
```

The builders read a copy of what you pass and emit that copy: the `issuer` object and the
`contexts` list are new containers, and every string is an exact `str`, so a `dict`, `list`
or `str` subclass cannot be checked as one value and written as another (one whose copy
raises is a `StatusListError`). The error text itself is just as safe: it names an `int`,
`float` or `str` subclass by the number or characters it holds (cut, or named by its size,
when long, as for a plain value), never through the subclass's own `repr()`, and any other
object by its type (`an object` if even that cannot be read), so a hostile value is still a
`StatusListError` and never the exception its own method raises.

Not checked, by design: that an identifier is a URI (`"not a uri"` builds; only key
resolution, and the RDF suites at `add_proof`, refuse one), its length, the members of
an `issuer` object besides `id` and `@id`, and the members of an inline context object (a
member that is not JSON, such as `{"id": b"x"}`, builds and fails at sign), with two
exceptions: an `issuer` object or an inline context object that has a member *named*
`_sd`, `_sd_alg` or `...` at any depth (the SD-JWT markers) is a `StatusListError`, on every
lane, because the VC-JWT lane would refuse the list the builder signed, and the marker
as a *value* (`{"name": "..."}`) is fine. The same goes for nesting: the lane reads the
signed payload through a loader that stops at 100 levels, so an `issuer` object nested past
98 levels, or an inline context object past 97 (the object itself is level 1; the context
entry sits one container deeper), is a `StatusListError` at build time instead of a list
that signs and then cannot be read back. `eddsa-jcs-2022` would take one more level in each
field, and the builder holds every lane to the VC-JWT limit, as it does for the markers.
A token built without `issuer` is still allowed,
and `default_status_list_token_resolver` refuses it (`StatusListError`: no `iss` to find
the key with), so pass the issuer unless you resolve the key some other way.

This is a behaviour change in 1.33.0. These used to build and now raise: an `issuer` that
is not a non-empty string or an object with a string `id` and no `@id`; a `subject_id`,
entry `id` or token `issuer` that is not a non-empty string; `contexts` that is a string,
a `dict`, an iterator or a list with an entry that is neither a non-empty string nor an
object, or whose first entry is not a VC base context; and a falsy `subject_id` or
`contexts` that fell back to the default (pass `None`, or leave it out). Inputs that
already raised a bare `TypeError` (`contexts=5`, a `bytes` issuer) now raise
`StatusListError`. The
[CHANGELOG](https://github.com/luisgf/openvc/blob/main/CHANGELOG.md) entry for 1.33.0
has the list.

### Multi-bit statuses: `statusSize` and `statusMessage`

A Bitstring entry may carry `statusSize`, the width in bits of each credential's status
(REC §2.1; absent means 1). The credential's status is then the `statusSize`-bit value
at position `statusListIndex * statusSize`, read most-significant bit first, and for a
`revocation` or `suspension` entry any non-zero value means the status applies (REC §3.3).
openvc supports sizes **1 to 8**; `statusSize` must be an integer in that range (a string,
float, `bool`, `null`, `0` or `9` is a `StatusListError`). Above 1 the entry must also
carry `statusMessage` (an array of exactly `2 ** statusSize` `{"status": "0x1", "message": "..."}`
objects, each `status` a distinct `0x`-prefixed hexadecimal below `2 ** statusSize`), as the REC
requires;
a missing or malformed one is a `StatusListError`. A position whose last bit lies past
the decoded list is a `StatusListError` too, not a read of another credential's bit.

`check_credential_status` exposes the raw value as `StatusEntryResult.status_value` (and
the parsed width as `StatusEntry.status_size`); the REC reads the meaning of a non-zero
value from `statusMessage`, which openvc parses and validates but does not interpret.
The verdict follows the value only for the `revocation` and `suspension` purposes; for any
other purpose (`message`, `refresh`, an unknown one) a non-zero value is exposed
(`is_set`, `status_value`) but never fails verification, so read `status_value` yourself.
`StatusList2021Entry` defines neither `statusSize` nor `statusMessage`: an entry of that type
carrying either is a `StatusListError`, and it always holds a single bit.
On the issuing side, size the list with `new_bitstring(n, status_size)`, write a value with
`set_status_value(bits, index, value, size)` and stamp the credential with
`build_status_list_entry(..., status_size=2, status_message=[...])` (pass the full
`2 ** status_size` list).

## Fail-closed by default in the pipeline

`verify_credential` treats a **declared status it cannot check as a
rejection**: if the credential carries `credentialStatus` and you supplied no
resolver, it fails. Supply one of the blessed resolvers — they fetch through
the SSRF guard **and verify the fetched list's own proof before trusting a
single bit**:

<!-- docs: no-run -->
```python
from openvc import verify_credential
from openvc.resolvers import (
    default_status_list_resolver,          # W3C Bitstring status lists
    default_status_list_token_resolver,    # IETF Token Status List (JWT)
)

result = verify_credential(
    token,
    resolve_status_list=default_status_list_resolver(),
    resolve_status_list_token=default_status_list_token_resolver(),
)
```

Every `credentialStatus` entry has to be checkable, not just one of them: under
`require_status=True` an entry whose `type` is not `BitstringStatusListEntry` /
`StatusList2021Entry` raises `StatusUnavailable` **even when the credential also
carries a recognised entry**, before any resolver is called (an issuer may publish
revocation through a mechanism openvc does not implement and suspension through a
Bitstring list). With `require_status=False` the recognised entries are checked and
the others skipped, and the lower-level `check_credential_status` always skips them:
`openvc.status.unrecognised_status_entries(credential)` counts what it skipped, so
that is your call there.

Opting *out* (accepting a credential without checking its declared status) is
an explicit policy decision, not a default. To keep checking status but accept a
revoked credential anyway, set `VerificationPolicy(require_not_revoked=False)`
and read `result.status.revoked`; suspension still rejects. See
[Waiving expiry or revocation](Getting-Started#waiving-expiry-or-revocation).

### IETF status values openvc does not know

An IETF status is a number from 0 to 255, and openvc knows three: `0x00` (VALID), `0x01`
(INVALID, `CredentialRevoked`) and `0x02` (SUSPENDED, `CredentialSuspended`). The draft
leaves `0x03` and `0x0C` to `0x0F` to each application and reserves the rest (§7.1), so
openvc cannot tell what another value says about the credential, and refuses it with
`openvc.verify.TokenStatusNotAccepted`. Before 1.40.0 the credential verified, with
`revoked` and `suspended` both `False`.

If an issuer uses a value of its own and you accept it, list it:

<!-- docs: no-run -->
```python
RENEWAL_DUE = 0x03      # agreed with this issuer: still valid, ask the holder to renew

result = verify_credential(
    token,
    policy=VerificationPolicy(accepted_token_statuses=frozenset({RENEWAL_DUE})),
    resolve_status_list_token=default_status_list_token_resolver(),
)
renewal_due = result.status is not None and result.status.status == RENEWAL_DUE
```

- The list is a `frozenset` of values from `0x03` to `0xFF`; anything else is an
  `InvalidPolicy`. INVALID and SUSPENDED cannot be listed.
- `verify_vp_token` and `verify_encrypted_vp_response` take the same argument, and raise
  `OpenID4VPError` for a bad one.
- The list holds for every issuer you verify with that policy, and `0x03` can mean one thing
  to one issuer and another to the next. Use one policy per issuer if yours differ.
- When a credential also has a W3C `credentialStatus` that was checked, `result.status` is
  the result of that one, so a listed value does not show there.
- A [schema credential](Credential-Schemas#the-two-schema-types) does not inherit the list:
  a value means what its own issuer says it does. If its status resolves to such a value, the
  credential that names it is refused, whatever your policy says.
- `check_token_status` reports the value and refuses nothing. If you call it yourself,
  compare the `status` of its result with `STATUS_VALID`.

## Hardening you get for free

- **Anti-swap**: a status-list token's `sub` must equal the URI it was fetched
  from, so a valid list cannot vouch for a different one. A W3C list is bound to the entry
  that named it the same way: its `type` and `credentialSubject.type` must be the entry
  family's (`BitstringStatusListCredential` / `BitstringStatusList`, or the
  `StatusList2021` spellings for a `StatusList2021Entry`) and its `id`, when it carries
  one, must equal the entry's `statusListCredential` (a list whose `id` is another URL is
  refused); the default resolvers read a VC-JWT list's `jti` as its `id`, and a list with no
  `id` at all is bound by its issuer and types only, so publish lists whose `id` is their
  URL (the builder does). Issuers: a list whose `id` is not the URL it is served at — a
  `urn:uuid`, say — is refused, so publish each list at an `id` equal to its URL. A
  status list secured as SD-JWT is never selectively disclosable: `issue()` refuses a
  disclosable claim or a decoy on one, and `verify()` refuses one that carries an `_sd`
  digest or a disclosure, since the status host could withhold the disclosure that names
  the list.
- **Decompression bomb cap**: lists decompress incrementally with a hard
  output bound, so a tiny malicious payload cannot OOM the verifier
  (fail-closed `StatusListError`).
- **The issuer side obeys the same rules**: the builders never mint an index or a list
  the check side would refuse (see [Issue a list](#issue-a-list-stamp-a-credential-revoke-it)).
- **Strict index parsing**: a credential's `statusListIndex` must be a base-10
  string of ASCII digits (a JSON integer is tolerated); the IETF `idx` must be a
  JSON integer. A `bool`, any `float` (`NaN`, `Infinity`, `1e400`, `3.7`), a sign,
  whitespace, an underscore, a non-ASCII digit, or an index past the largest list
  openvc decodes (2^27 statuses) is a typed `StatusListError` — even under
  `require_status=False`: a malformed entry of a recognised type is never
  skipped. In `verify_many` it fails only that item.
- **No unreadable `credentialStatus` member is skipped**: an array member that is not
  an object (an array, a string reference, `null`, a number) and an entry with no
  `type` (`{"id": X}`, an `{"@list": [...]}` object) are a typed `StatusListError`,
  even under `require_status=False`, on every lane. JSON-LD treats `[S1, [S2]]` as
  `[S1, S2]` and `{"id": X}` as the bare reference `X`, so on an RDF-signed credential
  skipping either could hide an entry the issuer signed. An entry of a type openvc does
  not know is still skipped, as before.
- **Issuer binding (opt-in)**: by default a status list is authenticated but its
  issuer is unconstrained — delegation of status hosting is spec-legal. If your
  issuers self-host their status lists, set
  `VerificationPolicy(require_status_issuer_binding=True)` to require the resolved
  list's issuer to be the credential's issuer (add trusted delegates via
  `status_issuer_allowlist`); a mismatch raises `StatusListIssuerUntrusted`. See
  [ADR-0006](https://github.com/luisgf/openvc/blob/main/docs/adr/ADR-0006-status-list-issuer-binding.md).
  The binding compares the `issuer` named in the list's **body**. The default
  resolvers refuse a list whose body names an issuer other than the one its
  signature was verified for: a VC-JWT or `vc+sd-jwt` list with `ClaimsInvalid`
  (the pipeline reconciles its `iss` and `issuer` first), a `dc+sd-jwt` list with
  `StatusListError`. Before 1.31.0, an IETF
  `dc+sd-jwt` list signed by an attacker could name the victim there and clear
  the revocation bit.
  A list secured as a VC-JWT in the VCDM 1.1 JWT encoding may carry its issuer only
  in the JWT `iss`: its body has no `issuer`, or an object with no `id` such as
  `{"name": "Example University"}`. Since 1.35.0 the default resolvers fill in the
  signer the pipeline verified the list for where the body names no one (an
  `{"name": …}` object keeps its members and gains the `id`), on a copy. So a list
  the credential's own issuer signed is accepted, and one an attacker signed is
  still refused, now by `StatusListIssuerUntrusted` naming the attacker, unless the
  attacker is in `status_issuer_allowlist`. A custom `resolve_status_list` must
  uphold the same rule, and the `id` rule with it: return
  `openvc.resolvers.authenticated_status_list(result)` for the `result` of the
  `verify_credential` call that checked the list, never `result.credential` as it
  is. The helper fills in, on a copy, the authenticated `result.issuer` where the
  body names no one and the `jti` as `id` where a VC-JWT list has none. The
  pipeline does not do it for you: an issuer-less body from a custom resolver still
  fails closed (`StatusListIssuerUntrusted`, "no issuer to bind against"), and an
  id-less one is bound by issuer and types only. An issuer object that names the signer only by `@id`
  (`{"@id": "did:…"}`) is not filled in either: the binding reads `id`, so it is
  refused with the same `StatusListIssuerUntrusted`. Spell it `issuer: "did:…"` or
  `{"id": "did:…"}`.
- **SD caveat**: a selectively disclosable status pointer is one the holder can
  withhold, and a withheld one looks like no status at all. openvc's SD-JWT VC
  `issue()` refuses to make `status` or `credentialStatus` disclosable, and
  `verify()` rejects a presentation that discloses either, or a part of one. A
  third-party SD-JWT VC whose issuer made it disclosable still verifies when the
  holder withholds it — see [SD-JWT VC](SD-JWT-VC) and the
  [Security model](Security-Model). For `ecdsa-sd-2023`, keep `credentialStatus`
  among the mandatory pointers.
