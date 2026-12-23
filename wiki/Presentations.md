# Presentations & OpenID4VP

A *presentation* is what a **holder** sends a **verifier**: one or more
credentials, bound to that verifier (`aud` / `client_id`) and to a one-time
challenge (`nonce`), signed with the holder's key so it cannot be replayed
elsewhere. openvc verifies three shapes: **VP-JWT**, **OpenID4VP 1.0
`vp_token`** responses (including HAIP-encrypted ones), and Data Integrity
presentations with `challenge` / `domain`.

## VP-JWT

The holder wraps issued credentials in a signed JWT; `verify` checks the
holder signature, the `aud` + `nonce` binding, and **cascade-verifies every
embedded credential** through the pipeline:

```python
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

from openvc.keys import Ed25519SigningKey, P256SigningKey
from openvc.multibase import encode_multibase
from openvc.proof.vc_jwt import VcJwtProofSuite
from openvc.proof.vp_jwt import VpJwtProofSuite

# An issuer and a holder, each addressed by did:key so the flow runs offline.
ipriv = ec.generate_private_key(ec.SECP256R1())
iraw = P256SigningKey(ipriv, kid="_").public_key_raw(compressed=True)
imb = encode_multibase(bytes([0x80, 0x24]) + iraw)          # multicodec p256-pub
issuer, issuer_did = P256SigningKey(ipriv, kid=f"did:key:{imb}#{imb}"), f"did:key:{imb}"

hpriv = ed25519.Ed25519PrivateKey.generate()
hraw = Ed25519SigningKey(hpriv, kid="_").public_key_raw()
hmb = encode_multibase(bytes([0xED, 0x01]) + hraw)          # multicodec ed25519-pub
holder, holder_did = Ed25519SigningKey(hpriv, kid=f"did:key:{hmb}#{hmb}"), f"did:key:{hmb}"

# The issuer issues a credential ABOUT the holder.
vc = VcJwtProofSuite().sign({
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    "type": ["VerifiableCredential"], "issuer": issuer_did,
    "credentialSubject": {"id": holder_did, "role": "member"},
}, signing_key=issuer)

# The holder presents it, bound to this verifier and a one-time nonce.
vp = VpJwtProofSuite().sign(
    [vc], holder_key=holder, audience="https://verifier.example", nonce="chal-42")

# require_holder_binding also asserts the credential was issued TO this holder.
result = VpJwtProofSuite().verify(
    vp, audience="https://verifier.example", nonce="chal-42",
    require_holder_binding=True)
print(result.holder, len(result.credentials), result.credentials[0].subject)

# Or pin a holder key you already trust instead of resolving it from `iss`.
pinned = VpJwtProofSuite().verify(
    vp, audience="https://verifier.example", nonce="chal-42",
    holder_key_jwk=holder.public_jwk(), expected_holder=holder_did,
    require_holder_binding=True)
assert pinned.holder == holder_did
```

`holder_key_jwk=` pins the holder key, so it is never resolved. `resolver=`
still resolves the embedded credentials' issuers. It defaults to the pipeline's
`default_resolver()` (offline `did:key` / `did:jwk`, SSRF-guarded `did:web` /
`did:webvh`), so pass one only for other DID methods. With a pinned key, `iss`
is whatever the signer wrote. Pass `expected_holder=` before you trust
`result.holder` or ask for `require_holder_binding`.

A VP-JWT with no `verifiableCredential` is valid VCDM (DID Auth, for example):
`verify` accepts it and returns an empty `credentials` tuple, so if you need a
credential, check that one is there. `verify_vp_token` does this for you. A
`verifiableCredential` that is neither a credential nor an array (a number, a
bool, `null`) is rejected with `ClaimsInvalid`.

The VP-JWT's own `exp`, `nbf` and `iat` must each be a finite JSON number when
present (`null` included), and an `iat` more than the leeway in the future is
rejected, as on the credential lanes. `VpJwtProofSuite(leeway_s=...)` takes the same range
as the policy ([Getting started](Getting-Started#clock-skew-leeway_s)), and `verify_vp_token` checks its
`leeway_s` before it reads the response (`OpenID4VPError`). These have no waiver: a `policy` passed to
`verify` reaches only the embedded credentials, so `require_not_expired=False`
leaves the presentation's dates enforced. `aud` and `nonce` are always required.

A VP-JWT is not an SD-JWT issuer JWT. Before any holder key is resolved, `verify`
raises `MalformedToken` for a JWS typed `sd-jwt`, `*+sd-jwt` or `kb+jwt`, and for one
whose payload carries an SD-JWT marker at any depth (a member named `_sd` or
`_sd_alg`, or an array-element digest object `{"...": …}`): the
[VC-JWT lane's](VC-JWT) two tests, which the VP-JWT lane did not run before 1.34.0
(#291). The walk covers the whole payload, so an embedded Data Integrity credential
object is scanned; a nested VC-JWT is a string there and meets the same fence when the
cascade verifies it. No real presentation carries these members. The limit stated on
that page applies here too: a zero-disclosure SD-JWT issuer JWT carries none of `_sd`,
`_sd_alg`, `...`. The algorithm allow-list and the `crit` check also run before the holder
key is resolved (since 1.34.0; before, `verify_compact` ran them after the resolver), so a
VP-JWT with a disallowed `alg` or any `crit` fails with `UnsupportedAlgorithm` /
`MalformedToken` without a resolver call, where an unresolvable holder used to report
`KeyResolutionFailed` first.

A VC-JWT nested in the presentation is checked against `policy.audience`, not the
presentation's `audience`. If it carries its own `aud`, pass
`policy=VerificationPolicy(audience=...)` with a value from that `aud`, or it is
rejected (RFC 7519 §4.1.3, see
[ADR-0008](https://github.com/luisgf/openvc/blob/main/docs/adr/ADR-0008-jose-temporal-and-audience.md)).
Setting `policy.audience` makes every nested VC-JWT need that `aud`, so one
presentation that mixes VC-JWTs with and without `aud` does not verify in a single
call. `verify_vp_token` passes no `policy.audience`, so it rejects a nested VC-JWT
that carries `aud`. Most VC-JWTs carry none: VCDM's JWT encoding defines `aud` only
for presentations.

## OpenID4VP 1.0: `verify_vp_token`

For an [OpenID4VP](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html)
verifier, `verify_vp_token` checks a wallet's response **statelessly**: you
pass the `nonce` and `client_id` your Authorization Request used and the DCQL
query it carried; openvc validates the response shape against the query and
the holder binding of each presentation:

```python
from cryptography.hazmat.primitives.asymmetric import ec

from openvc import verify_vp_token
from openvc.keys import P256SigningKey
from openvc.multibase import encode_multibase
from openvc.proof.sd_jwt import SdJwtVcProofSuite

NONCE = "n-0S6_WzA2Mj"
CLIENT_ID = "x509_san_dns:verifier.example"     # the full, prefixed Client Identifier
VCT = "https://credentials.example.com/identity_credential"


def did_key_p256():
    priv = ec.generate_private_key(ec.SECP256R1())
    raw = P256SigningKey(priv, kid="_").public_key_raw(compressed=True)
    mb = encode_multibase(bytes([0x80, 0x24]) + raw)
    return P256SigningKey(priv, kid=f"did:key:{mb}#{mb}"), f"did:key:{mb}"


issuer, issuer_did = did_key_p256()
holder, holder_did = did_key_p256()

# Issuer -> holder: an SD-JWT VC bound to the holder key (cnf) …
issued = SdJwtVcProofSuite().issue(
    {"iss": issuer_did, "given_name": "Ada", "sub": holder_did},
    signing_key=issuer, vct=VCT, disclosable=["given_name"],
    holder_jwk=holder.public_jwk())
# … then holder -> verifier: a KB-JWT bound to this verifier's nonce + client_id.
presentation = SdJwtVcProofSuite().create_presentation(
    issued, holder_key=holder, audience=CLIENT_ID, nonce=NONCE)

# The OpenID4VP response: an object keyed by DCQL Credential Query id.
vp_token = {"my_credential": [presentation]}
dcql_query = {"credentials": [
    {"id": "my_credential", "format": "dc+sd-jwt", "meta": {"vct_values": [VCT]}}]}

result = verify_vp_token(vp_token, dcql_query=dcql_query,
                         nonce=NONCE, client_id=CLIENT_ID)
(p,) = result.for_query("my_credential")
print(p.format, p.holder, p.raw.claims["given_name"])
```

Each value of the `vp_token` is an **array** of Presentations. A query holds exactly
one Presentation unless it sets `"multiple": true` (OpenID4VP 1.0 §8.1); a wallet that
returns two for a single-valued query is rejected, and `for_query` returns every
Presentation of a `multiple` query. `multiple` must be a JSON boolean, and an absent
one is `false`. Anything else (`"false"`, `1`, `null`, `[]`, …) is `VpTokenMalformed`
naming the query, for **every** query of the `dcql_query`, answered or not: `"false"`
is a non-empty string and would otherwise read as `true`.
`require_cryptographic_holder_binding` is held to the same rule.

**The `dc+sd-jwt` format is the IETF SD-JWT VC, and only it.** The lane requires the
issuer JWT `typ` to be `dc+sd-jwt` (draft-ietf-oauth-sd-jwt-vc-19 §2.2.1), the same
string as the format. A Presentation whose issuer JWT is typed otherwise, or not typed
at all, raises `VpTokenMalformed`, naming the query and the `typ` it got (`None` when
there is none). So a W3C VCDM credential secured as `vc+sd-jwt`, as the draft-era
`vc+ld+json+sd-jwt`, or with no `typ`
([VC-JOSE-COSE](SD-JWT-VC#w3c-credentials-secured-as-sd-jwt-vcsd-jwt)) does not answer
a `dc+sd-jwt` query, whatever `meta.vct_values` says, or whether it sets any. Before 1.33.0 it did, reported as `format='dc+sd-jwt'`, because the pipeline
calls every SD-JWT `sd-jwt-vc` and the lane did not look at the typ (#272). A
`dc+sd-jwt` token needs a `vct` in any case ([SD-JWT VC](SD-JWT-VC)).

What `holder` means depends on the lane, because each lane authenticates the presenter
differently. For `jwt_vc_json` and `ldp_vc` it is the VP signer: the controller of the key
that signed the presentation, never a self-asserted field (see
[Holder binding on the W3C formats](#holder-binding-on-the-w3c-formats)). For `dc+sd-jwt`
it is the issuer-signed `sub` once the Key Binding JWT has proved possession of the `cnf`
key (`credentials[0].key_bound is True`); an SD-JWT VC presented with no KB-JWT, which only
a query that waived binding accepts, reports `holder=None` since 1.39.0 (it used to report
`sub`, an identifier nobody had authenticated; it stays readable as
`credentials[0].subject`), and so does one whose `sub` is the empty string. A bare W3C
credential reports `None`, since nothing authenticated a holder, and so does `mso_mdoc`:
its `DeviceAuth` is verified, but an mdoc carries no holder identifier.
`require_holder_binding=True`, the caller's own switch, enforces the binding on every lane
whatever the query says: on the W3C lanes every embedded credential's subject must be the
signer and a bare credential is refused; on `dc+sd-jwt` the SD-JWT VC must carry a KB-JWT
bound to this exchange, else `ClaimsInvalid`; `mso_mdoc` meets it by construction, because
the `DeviceAuth` over the origin-bound `SessionTranscript`, signed with the device key the
issuer sealed in the MSO, is verified for every document or the response is refused.

### Credential sets (`credential_sets`)

`credential_sets` lets a query say which of its Credential Queries must come back
(OpenID4VP 1.0 §6.2, §6.4.2). openvc enforces it, and checks its shape first.

- **Shape** (since 1.35.0). When present, `credential_sets` is a non-empty array of
  objects; each has a non-empty `options` array of non-empty arrays of Credential Query
  ids, every id naming a query in `credentials`, and an optional `required` that is a JSON
  boolean (default `true`). Anything else is `VpTokenMalformed` naming the path, for every
  set, answered or not, before any Presentation is read:
  `dcql_query.credential_sets must be a non-empty array`,
  `dcql_query.credential_sets[1].options must be a non-empty array`, `…options[0] names
  Credential Query 'zzz', which is not in dcql_query.credentials`,
  `….required must be a boolean`. `null` and `[]` are malformed too; leave the key out to
  require every query. The arrays must be lists, as `credentials` must: a tuple is
  malformed. `purpose` and unknown members are not read. Before 1.35.0 any truthy value
  (`true`, `"false"`, `[[]]`, a tuple, …) silently switched the completeness check off.
- **Completeness** (since 1.35.0). With no `credential_sets`, every Credential Query is
  required. With it, **every set whose `required` is `true` or omitted must be satisfied**:
  at least one of its `options` must have **every** id answered in the `vp_token`. A set
  that is not satisfied raises `VpTokenIncomplete` (a `VpTokenMalformed`, so an
  `except VpTokenMalformed` keeps working) naming it, `credential_sets[1]`, and the option
  that came closest. A set with `"required": false`, and a Credential Query that **no set
  references**, may be left out. Before 1.35.0 the sets were not enforced: a response that
  left a required set out verified, and a caller had to notice. The check reads the keys of
  the `vp_token` before any Presentation is verified, so an unsatisfied set is reported
  ahead of a bad Presentation; an empty `vp_token` is rejected whatever the sets say.
- **Extra answers are accepted.** A wallet that answers several options of one set, or a
  query outside every option, is not refused: each Presentation it sends is still verified
  in full. Use `for_query` to learn which option it answered and which optional queries it
  chose to answer; it returns `()` for a query that was left out.

```python
from cryptography.hazmat.primitives.asymmetric import ec

from openvc import verify_vp_token
from openvc.keys import P256SigningKey
from openvc.multibase import encode_multibase
from openvc.openid4vp import VpTokenIncomplete
from openvc.proof.sd_jwt import SdJwtVcProofSuite

NONCE = "n-0S6_WzA2Mj"
CLIENT_ID = "x509_san_dns:verifier.example"
VCT = "https://credentials.example.com/identity_credential"


def did_key_p256():
    priv = ec.generate_private_key(ec.SECP256R1())
    raw = P256SigningKey(priv, kid="_").public_key_raw(compressed=True)
    mb = encode_multibase(bytes([0x80, 0x24]) + raw)
    return P256SigningKey(priv, kid=f"did:key:{mb}#{mb}"), f"did:key:{mb}"


issuer, issuer_did = did_key_p256()
holder, _ = did_key_p256()
issued = SdJwtVcProofSuite().issue(
    {"iss": issuer_did, "sub": "did:example:alice"}, signing_key=issuer, vct=VCT,
    holder_jwk=holder.public_jwk())
presentation = SdJwtVcProofSuite().create_presentation(
    issued, holder_key=holder, audience=CLIENT_ID, nonce=NONCE)

dcql_query = {
    "credentials": [
        {"id": "pid", "format": "dc+sd-jwt"},
        {"id": "age", "format": "dc+sd-jwt"}],
    "credential_sets": [
        {"options": [["pid"]]},                          # required: `required` defaults to true
        {"options": [["age"]], "required": False}],      # optional
}

# The required set is answered, the optional one is left out: accepted.
result = verify_vp_token({"pid": [presentation]}, dcql_query=dcql_query,
                         nonce=NONCE, client_id=CLIENT_ID)
assert len(result.for_query("pid")) == 1
assert result.for_query("age") == ()                     # the wallet chose not to answer

# The required set is left out: rejected, naming the set.
try:
    verify_vp_token({"age": [presentation]}, dcql_query=dcql_query,
                    nonce=NONCE, client_id=CLIENT_ID)
except VpTokenIncomplete as exc:
    print(exc)       # vp_token does not satisfy credential_sets[0]: no option is answered ...
else:
    raise AssertionError("a required set was left out")
```

### Type constraints in the query

A Credential Query selects the credential type through its `meta`: `vct_values`
for `dc+sd-jwt`, `doctype_value` for `mso_mdoc`, and
[`type_values`](#matching-the-credential-type-metatype_values) for
`jwt_vc_json` and `ldp_vc`. The three follow one rule:

- **Absent means no constraint.** A query with no `meta`, or a `meta` without the
  key, accepts any type. OpenID4VP 1.0 marks `vct_values` and `doctype_value` as
  required; openvc keeps an absent one permissive, as it does `type_values`.
- **Present but malformed is `VpTokenMalformed`, never "no constraint".** That
  covers a `meta` that is not a JSON object (`null`, an array, a string), a key
  whose value is `null`, a `vct_values` that is not a non-empty array of strings,
  and a `doctype_value` that is not a non-empty string. The `dcql_query` is your
  own input, so this catches a bug in your verifier that would otherwise widen a
  query to any type.
- **Every query is checked before any presentation is read, answered or not.**
  A malformed constraint is `VpTokenMalformed`, naming the query, whatever
  Presentations the wallet sent and whichever alternative of `credential_sets`
  it answered. A broken alternative therefore fails on every response, not only
  on the day a wallet answers it, and an earlier query's failure never hides it.
  The `vp_token` container itself (valid JSON, a non-empty object, within the
  nesting bound) and the `nonce` and `client_id` / `expected_origins` arguments
  are checked before any query is read. After that, the constraint check comes
  before the per-query shape checks of the response (a required query or set
  left out, an unknown `vp_token` key, a presentation list that is not an array
  or is empty), which are `VpTokenMalformed` too. The shape of `credential_sets`
  ([above](#credential-sets-credential_sets)) is checked right after the queries,
  so it comes before those response checks as well. For `mso_mdoc` the constraint
  comes first: before a missing `expected_origins` or `trust_anchors` and
  before a presentation that is not a string, as for `dc+sd-jwt`. A query whose
  `format` openvc does not know is not read, and each format reads only its own
  key: a `vct_values` on an `mso_mdoc` query is ignored.
  So a `dcql_query` with a malformed `meta` on a query that no wallet ever
  answers is rejected on every response.
- **A parsed constraint is then matched.** The verified `vct`, or one of the types
  in [`aka_vcts`](#additional-types-aka_vcts), must be one of `vct_values`, else
  `ClaimsInvalid`. The mdoc `docType` must equal `doctype_value`, else
  `MdocDocTypeMismatch`.

### Additional types: `aka_vcts`

An SD-JWT VC names its type in `vct`, and its issuer can list further types that the
credential also is in `aka_vcts`. A verifier treats it as being of each of them
([draft-28](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc-28) §2.2.2.2).
So a regional PID with the `vct` `urn:example:pid:regional:1` answers a query whose
`vct_values` is `["urn:example:pid"]` when its `aka_vcts` lists `urn:example:pid`. Before
1.40.0 only `vct` was compared, and that answer was `ClaimsInvalid`.

- **`raw.vct` is the credential's own type**, so it may be one your query did not name. The
  one you asked for is then in `raw.claims["aka_vcts"]`.
- **Check the issuer against the type you asked for, not against `raw.vct`.** That an issuer
  lists a type is no proof that it may issue it (§7.7), and openvc does not check it. An
  issuer you accept for diplomas can sign a diploma that lists the PID type (example below).
- **A type the token does not list never matches**, also when the Type Metadata of its `vct`
  `extends` it. `verify_vp_token` fetches no Type Metadata.
- **`aka_vcts` counts only as part of the signed payload.** A presentation that discloses it,
  or an element of it, is refused
  ([claims that must not be disclosed](SD-JWT-VC#validity-claims-are-never-disclosable)).
- **`expected_vct` is different.** On a `VerificationPolicy` or a proof suite it is an exact pin
  of `vct`, and an additional type does not meet it.

```python
from cryptography.hazmat.primitives.asymmetric import ec

from openvc import verify_vp_token
from openvc.keys import P256SigningKey
from openvc.multibase import encode_multibase
from openvc.proof.sd_jwt import SdJwtVcProofSuite

NONCE, CLIENT_ID = "n-0S6_WzA2Mj", "x509_san_dns:verifier.example"
PID, DIPLOMA = "urn:example:pid", "urn:example:diploma"


def did_key_p256():
    priv = ec.generate_private_key(ec.SECP256R1())
    raw = P256SigningKey(priv, kid="_").public_key_raw(compressed=True)
    mb = encode_multibase(bytes([0x80, 0x24]) + raw)
    return P256SigningKey(priv, kid=f"did:key:{mb}#{mb}"), f"did:key:{mb}"


(university, university_did), (holder, _) = did_key_p256(), did_key_p256()
accepted = {PID: {"https://pid.example"}, DIPLOMA: {university_did}}    # issuers, by type

# A diploma whose issuer says that it is a PID too, sent to a verifier that asked for a PID.
issued = SdJwtVcProofSuite().issue(
    {"iss": university_did, "aka_vcts": [PID]}, signing_key=university, vct=DIPLOMA,
    holder_jwk=holder.public_jwk())
presentation = SdJwtVcProofSuite().create_presentation(
    issued, holder_key=holder, audience=CLIENT_ID, nonce=NONCE)
result = verify_vp_token(
    {"pid": [presentation]}, nonce=NONCE, client_id=CLIENT_ID,
    dcql_query={"credentials": [
        {"id": "pid", "format": "dc+sd-jwt", "meta": {"vct_values": [PID]}}]})

(answer,) = result.for_query("pid")
issuer = answer.credentials[0].issuer
assert issuer in accepted[answer.raw.vct]     # the wrong question: it may issue diplomas
assert issuer not in accepted[PID]            # the right one: it may not issue PIDs, refuse
```

## HAIP encrypted responses (`direct_post.jwt`)

Under the High Assurance Interoperability Profile the wallet encrypts the
whole response object into a JWE against the verifier's key-agreement key.
`verify_encrypted_vp_response` decrypts (ECDH-ES) and verifies in one call:

<!-- docs: no-run -->
```python
from openvc import verify_encrypted_vp_response
from openvc.keys import P256KeyAgreementKey

# The verifier's key-agreement key; publish public_jwk() (use: "enc") to wallets.
verifier_key = P256KeyAgreementKey.generate(kid="verifier#enc")

result = verify_encrypted_vp_response(
    response_jwe,                       # the wallet's direct_post.jwt body
    key=verifier_key, dcql_query=dcql_query, nonce=NONCE, client_id=CLIENT_ID)
```

The full round-trip — including a stand-in wallet encryptor — is runnable in
[`examples/09_haip_encrypted_response.py`](https://github.com/luisgf/openvc/blob/main/examples/09_haip_encrypted_response.py).
openvc only **decrypts** (a verifier act); producing JWEs for wallets is out
of scope.

## W3C Digital Credentials API (origin-bound)

CIR (EU) 2025/1569 pins remote presentation to OpenID4VP **plus the W3C Digital
Credentials API** (Chrome 141 / Safari 26 ship it). A DC-API-delivered response
binds to the **calling web origin** rather than a redirect URI, so per OpenID4VP 1.0
Appendix A its audience is always `origin:<origin>`, **never** the `client_id`. Pass
`expected_origins` (the origins your verifier serves) instead of `client_id` — a
Presentation is accepted only if its signed `aud` is `origin:<o>` for an `o` in the
list:

<!-- docs: no-run -->
```python
result = verify_vp_token(
    vp_token, dcql_query=dcql_query, nonce=NONCE,
    expected_origins=["https://verifier.example.com"])   # not client_id
```

The two response modes map to the two calls: **`dc_api`** (unencrypted) →
`verify_vp_token`, **`dc_api.jwt`** (an encrypted JWE) → `verify_encrypted_vp_response`
— both take `expected_origins`. Pass **exactly one** of `client_id` (redirect /
`direct_post`) or `expected_origins` (DC API); the `nonce` binding is unchanged. This
is stateless consume-and-verify — building the DC-API request is browser/wallet
plumbing, out of scope.

## Data Integrity presentations

A Data Integrity presentation binds with `challenge` / `domain` instead of
`nonce` / `aud`; the pipeline enforces both plus cascade verification of the
embedded credentials. See the
[API reference](https://luisgf.github.io/openvc/) for the exact call surface.

### `ldp_vc` over OpenID4VP

When a DCQL Credential Query uses `format: "ldp_vc"`, the wallet answers with a
**W3C Verifiable Presentation secured by a Data Integrity `authentication`
proof** (OpenID4VP 1.0 §B.1). `verify_vp_token` verifies it exactly like the
JOSE formats, mapping the request binding onto the Data Integrity proof:
`proof.challenge` must equal the `nonce` and `proof.domain` the full, prefixed
`client_id`, with `proofPurpose: authentication`. The holder key is resolved
from the proof's `verificationMethod` (and must be authorised for
`authentication` in its DID document), and every credential the VP embeds is
cascade-verified through `verify_credential`. All four whole-document
cryptosuites are accepted — `eddsa-rdfc-2022` / `ecdsa-rdfc-2019` (need the
`[data-integrity]` extra) and `eddsa-jcs-2022` / `ecdsa-jcs-2019` (pyld-free).
A bare string under an `ldp_vc` query is rejected, and so is a bare credential (no VP
wrapper) unless the query waives holder binding: the binding lives only on a
presentation proof (see [Bare credentials](#bare-credentials-holder-binding-waived)). A W3C
presentation under an `ldp_vc` or `jwt_vc_json` query must also embed at least
one credential, or it is rejected with `VpTokenMalformed`. When the query
carries `meta.type_values`, every embedded credential must also have the
requested type; see
[Matching the credential type](#matching-the-credential-type-metatype_values)
below. openvc never judges the issuer: any `did:key` can issue a credential
that verifies, so check each result's `issuer` against the issuers you trust.
`mso_mdoc` is verified over the Digital Credentials API flow — see
[ISO mdoc](#iso-mdoc-mso_mdoc) below.

The reported `holder` is the **authenticated** identity — the DID that controls
the `verificationMethod` that signed the proof, not a self-asserted `holder`
field (a `holder` that disagrees with the signer is rejected). Every credential the
presentation carries must also be bound to that holder, unless the query opts out — see
[Holder binding on the W3C formats](#holder-binding-on-the-w3c-formats).

### Matching the credential type: `meta.type_values`

A DCQL query for `jwt_vc_json` or `ldp_vc` lists the credential types it
accepts in `meta.type_values` (OpenID4VP 1.0 §B.1.1). The value is an array of
alternatives, and each alternative is an array of type IRIs. A credential
matches when its types contain every IRI of one alternative; order does not
matter and extra types are allowed. `verify_vp_token` checks **every**
credential the presentation embeds. If any of them matches no alternative, the
whole response is rejected with `ClaimsInvalid`. This is the W3C counterpart of
`vct_values` for `dc+sd-jwt` and `doctype_value` for `mso_mdoc`.

The comparison uses the credential's **fully expanded** types, not the strings
written in its `type`. openvc expands each credential's `type` with JSON-LD,
using that credential's own `@context`:

- **A term the context defines becomes its IRI.** Under VCDM 1.1 and 2.0,
  `VerifiableCredential` expands to
  `https://www.w3.org/2018/credentials#VerifiableCredential`. A query that asks
  for the bare `"VerifiableCredential"` therefore matches no VCDM credential.
- **A term no context defines stays as written.** The VCDM 2.0 context has no
  `@vocab`, so an undefined `UniversityDegreeCredential` matches the query
  value `"UniversityDegreeCredential"`.
- **A term the issuer maps in its own context** (for example
  `{"UniversityDegreeCredential": "https://example.org/examples#UniversityDegreeCredential"}`)
  matches that IRI and nothing else. An absolute `@base` in the context applies
  to undefined terms, as in JSON-LD.

The types are read from the credential's JSON. This works for VC-JWT and for
every Data Integrity suite. The RDF-canonicalized suites (`eddsa-rdfc-2022`,
`ecdsa-rdfc-2019`, `ecdsa-sd-2023`) have required, since 1.30.2, that the JSON
is exactly what their proof signs (context validation,
[GHSA-vrxg-57v4-85mc](https://github.com/luisgf/openvc/security/advisories/GHSA-vrxg-57v4-85mc)).
Their types must therefore be defined by a trusted context; an inline `@vocab`
is allowed.

Expanding needs the `[data-integrity]` extra (pyld), plus every context the
credential cites. openvc bundles only the VCDM 2.0 context and never fetches
one. Pass any other context through `extra_contexts`, including the VCDM 1.1
context (`https://www.w3.org/2018/credentials/v1`) that most `jwt_vc_json`
credentials use. Failures are typed and fail closed:

- An unknown context raises `DocumentLoaderError`.
- A credential whose types cannot be expanded raises `ClaimsInvalid`.
- An SD-JWT nested in the presentation never matches.
- Without pyld, an answered query that carries a well-formed `type_values`
  raises `OpenID4VPError` before its Presentation is verified. A query the
  wallet did not answer needs no pyld: its constraint is only checked for shape.
- A malformed constraint raises `VpTokenMalformed`: a `type_values` that is not
  a non-empty array of non-empty string arrays (a flat list included), or a
  `meta` that is not an object.

A query without `type_values` puts no constraint on the type.

The check selects the right **type** of credential, not a trusted issuer.
Anyone can issue a credential of any type from a `did:key`, so still check each
result's `issuer` against the issuers you trust.

<!-- docs: needs=pyld -->
```python
from cryptography.hazmat.primitives.asymmetric import ec

from openvc import verify_vp_token
from openvc.keys import P256SigningKey
from openvc.multibase import encode_multibase
from openvc.proof.errors import ClaimsInvalid
from openvc.proof.vc_jwt import VcJwtProofSuite
from openvc.proof.vp_jwt import VpJwtProofSuite

NONCE, CLIENT_ID = "n-0S6_WzA2Mj", "x509_san_dns:verifier.example"
V2 = "https://www.w3.org/ns/credentials/v2"

priv = ec.generate_private_key(ec.SECP256R1())
raw = P256SigningKey(priv, kid="_").public_key_raw(compressed=True)
mb = encode_multibase(bytes([0x80, 0x24]) + raw)               # did:key, P-256
key, did = P256SigningKey(priv, kid=f"did:key:{mb}#{mb}"), f"did:key:{mb}"


def present(types):
    """A holder presenting a credential they issued themselves, typed *types*."""
    vc = VcJwtProofSuite().sign(
        {"@context": [V2], "type": types, "issuer": did,
         "credentialSubject": {"id": did}}, signing_key=key)
    return VpJwtProofSuite().sign([vc], holder_key=key, audience=CLIENT_ID, nonce=NONCE)


dcql_query = {"credentials": [{
    "id": "degree", "format": "jwt_vc_json",
    "meta": {"type_values": [[
        "https://www.w3.org/2018/credentials#VerifiableCredential",   # defined: an IRI
        "UniversityDegreeCredential",                                 # undefined: as-is
    ]]}}]}

ok = verify_vp_token({"degree": [present(["VerifiableCredential",
                                          "UniversityDegreeCredential"])]},
                     dcql_query=dcql_query, nonce=NONCE, client_id=CLIENT_ID)
assert len(ok.for_query("degree")[0].credentials) == 1

try:                                       # the right holder, the wrong credential
    verify_vp_token({"degree": [present(["VerifiableCredential"])]},
                    dcql_query=dcql_query, nonce=NONCE, client_id=CLIENT_ID)
except ClaimsInvalid as exc:
    print("rejected:", exc)
else:
    raise AssertionError("an unrelated credential answered the query")
```

## ISO mdoc (`mso_mdoc`)

> **Experimental.** ISO 18013-5 mdoc is the second mandatory PID/QEAA format (CIR
> (EU) 2024/2977), alongside SD-JWT VC. openvc verifies a received `mso_mdoc` over the
> **W3C Digital Credentials API** flow; the surface ships behind an experimental label
> until it is interop-tested against the EUDI reference wallet (ADR-0005).

A wallet answering a `format: "mso_mdoc"` query returns a **base64url `DeviceResponse`**
(ISO 18013-5 CBOR). `verify_vp_token` checks the two authentications ISO 18013-5 §9.1
defines:

- **Issuer data authentication** — the `IssuerAuth` `COSE_Sign1` over the Mobile
  Security Object; the document-signer `x5chain` (COSE label 33) path-validated to a
  caller-provided **IACA** trust anchor, carrying the document-signer EKU, and sharing
  that anchor's subject `countryName` (and `stateOrProvinceName`, when both carry it —
  ISO 18013-5 §9.3.3; a DS issued under one country's IACA cannot vouch for another); the
  MSO `docType` and `validityInfo` window; and, for every disclosed element, the
  recomputed digest matched against the MSO `valueDigests`.
- **Device authentication (holder binding)** — the `DeviceSignature` over the
  origin-bound `SessionTranscript` (OpenID4VP 1.0 Appendix B / ISO 18013-7). openvc
  builds the transcript from your `expected_origins` and the request `nonce`, and tries
  each expected origin (the binding is cryptographic, so only the right origin verifies).

Pass `trust_anchors` (the IACA root `x509.Certificate` objects — e.g. from
[`openvc.trustlist`](Trust)) and `expected_origins`. Each verified document comes back
as an `openvc.mdoc.VerifiedMdoc` in `credentials`:

<!-- docs: no-run -->
```python
from openvc.openid4vp import verify_vp_token

result = verify_vp_token(
    vp_token,                                        # {"mdl": ["<base64url DeviceResponse>"]}
    dcql_query={"credentials": [{"id": "mdl", "format": "mso_mdoc"}]},
    nonce=NONCE,
    expected_origins=["https://verifier.example.com"],
    trust_anchors=iaca_roots)                        # IACA x509.Certificate anchors

mdl = result.for_query("mdl")[0].credentials[0]      # a VerifiedMdoc
assert mdl.device_signed                             # holder binding verified
name = mdl.elements("org.iso.18013.5.1")["family_name"]
```

Each result also carries `ds_subject` and `anchor_subject`: the `C`, `ST`, `CN` and `O`
attributes of the document-signer certificate and of the IACA anchor it validated to, as
strings (`CN` and `O` are informational — present when the certificate carries them exactly
once). openvc has already required the two countries to be equal (exact, case-sensitive);
what the *document*
claims about itself is yours to compare — ISO 18013-5 Table B.1 ties the `issuing_country`
element to the IACA's country:

<!-- docs: no-run -->
```python
elements = mdl.elements("org.iso.18013.5.1")
assert elements["issuing_country"] == mdl.ds_subject["C"]   # Table B.1 ↔ the DS certificate
```

To verify the **issuer seal alone** of an mdoc at rest (no holder binding),
`openvc.mdoc.verify_issuer_signed(document, trust_anchors=…)` returns the disclosed
elements without device authentication. **Out of scope** (unchanged): device
engagement, NFC/BLE/QR proximity, issuance/provisioning, and any COSE *signing* surface
— openvc consumes and verifies. The redirect / `direct_post` mdoc handover is not yet
wired; use the Digital Credentials API flow.

## Holder binding on the W3C formats

A `jwt_vc_json` VP-JWT or an `ldp_vc` presentation proves that *someone* signed for
this exchange: its `aud` / `domain` and `nonce` / `challenge` are yours. On its own it
says nothing about the credentials inside. A verifier that once received your
credential could wrap it in its own presentation, correctly bound to another verifier,
and present it there. OpenID4VP calls the missing link **Cryptographic Holder Binding**:
the holder proves control of the key the credential was bound to at issuance (§2). A
Credential Query requires it unless it sets `require_cryptographic_holder_binding` to
`false`; the default is `true` (§6.1, §B.1).

`verify_vp_token` enforces it on every credential a W3C presentation embeds. If any
credential fails, the whole response is rejected (`ClaimsInvalid`):

| Embedded credential | Bound to the holder when… |
|---|---|
| VC-JWT, Data Integrity VC | its subject (`sub` / `credentialSubject.id`) is the **authenticated** VP signer: the VP-JWT `iss` whose DID document holds the signing key, or the controller of the Data Integrity `verificationMethod` |
| SD-JWT VC, bare or enveloped | it carries a Key Binding JWT bound to this exchange (`key_bound=True`), signed by its `cnf` key; see the [next section](#sd-jwt-vcs-nested-in-a-w3c-presentation) |

So these are all rejected under a default query:
- another party's credential;
- a bearer credential with no subject id;
- a credential whose `credentialSubject` is an array, even when the presenter is one of
  its subjects or the issuer signed a `sub` naming them;
- an SD-JWT VC with its KB-JWT stripped, or with no `cnf` at all.

Subject and signer are compared as DID strings, never by key. A VP signed as
`did:jwk:<key>` does not bind a credential issued to `did:key:<same key>`; issue to the
DID the wallet presents with.

The VP signer never stands in for an SD-JWT's `cnf` key, even when it is the same key:
SD-JWT key binding is the KB-JWT (RFC 9901), which also covers the disclosures you
received (`sd_hash`) and the KB-JWT's freshness (`iat`). Conversely, a nested SD-JWT
with a KB-JWT bound here is accepted whoever signed the outer presentation. That is the
same guarantee the `dc+sd-jwt` format gives.

When the presenter legitimately is not the subject, opt that query out. Examples are a
bearer ticket, a parent presenting a child's credential, or a credential bound by
claims rather than by a key (§5.3). OpenID4VP §14.1.1 spells out what you accept then:
"the Holder may not be the subject of the Credential".

<!-- docs: no-run -->
```python
dcql_query = {"credentials": [
    {"id": "ticket", "format": "jwt_vc_json",
     "require_cryptographic_holder_binding": False}]}
```

The flag must be a JSON boolean; anything else is `VpTokenMalformed`, so a `null` or a
`0` cannot switch the binding off by accident. §B.1 tells a conformant wallet to answer
such a query with a bare credential and no presentation, and an opted-out query accepts
that, or a VP whose credentials are not bound to its signer, as the next section
describes.

`require_holder_binding=True` is the stricter, caller-side switch, and it ignores the
query. Every embedded credential's subject must be the authenticated holder, *including*
an SD-JWT VC's `sub`. On the `dc+sd-jwt` lane the same switch requires the KB-JWT
(`key_bound=True`), and `mso_mdoc` meets it by construction — see
[what `holder` means per lane](#openid4vp-10-verify_vp_token) above.
`VpJwtProofSuite.verify` knows nothing of DCQL. There, use
`require_holder_binding` for the subject rule and
`policy=VerificationPolicy(require_key_binding=True)` for nested SD-JWTs.

## Bare credentials: holder binding waived

OpenID4VP §B.1 says what a wallet returns for a W3C credential. When the Credential
Query requires holder binding it is a Verifiable Presentation of the credential;
otherwise it is a Verifiable Credential without holder binding. So a `jwt_vc_json` or
`ldp_vc` query that sets `require_cryptographic_holder_binding` to `false` (a cinema
ticket, a credential bound by a biometric or by claims: §5.3) is answered by a **bare
credential**, with no presentation around it. `verify_vp_token` accepts that on both
W3C lanes (1.35.0):

| The query's `require_cryptographic_holder_binding` | `jwt_vc_json` | `ldp_vc` |
|---|---|---|
| `true` or absent (the default) | a VP-JWT | a Data Integrity VP |
| `false` | a VP-JWT **or** a bare VC-JWT | a Data Integrity VP **or** a bare Data Integrity VC |

With the flag `false` a presentation is accepted exactly as before, so the change only
adds an accepted input. With the flag `true` or absent a bare credential is rejected on
both lanes, with a `VpTokenMalformed` that names the flag, and nothing is verified. That
includes a `jwt_vc_json` token that only looks bare (a `vc` object, no `vp`) and carries a
disallowed `alg` or an unknown `crit`: it was `UnsupportedAlgorithm` or `MalformedToken` in
1.34.0 and is `VpTokenMalformed` now (an `OpenID4VPError`, not a `ProofError`). With the
flag `false` the bare route verifies it as a VC-JWT and raises the suite's own class, as
before:

```python
from cryptography.hazmat.primitives.asymmetric import ec

from openvc import verify_vp_token
from openvc.keys import P256SigningKey
from openvc.multibase import encode_multibase
from openvc.openid4vp import VpTokenMalformed
from openvc.proof.vc_jwt import VcJwtProofSuite

priv = ec.generate_private_key(ec.SECP256R1())
raw = P256SigningKey(priv, kid="_").public_key_raw(compressed=True)
mb = encode_multibase(bytes([0x80, 0x24]) + raw)
issuer_did = f"did:key:{mb}"
issuer = P256SigningKey(priv, kid=f"{issuer_did}#{mb}")

# A ticket nobody is bound to: no subject id, so it is a bearer credential.
ticket = VcJwtProofSuite().sign(
    {"@context": ["https://www.w3.org/ns/credentials/v2"], "type": ["VerifiableCredential"],
     "issuer": issuer_did, "credentialSubject": {"seat": "12A"}},
    signing_key=issuer)

def query(flag):
    return {"credentials": [{"id": "ticket", "format": "jwt_vc_json",
                             "require_cryptographic_holder_binding": flag}]}

response = {"ticket": [ticket]}          # the wallet returns the VC itself, as §B.1 says
result = verify_vp_token(response, dcql_query=query(False), nonce="n-0S6_WzA2Mj",
                         client_id="x509_san_dns:verifier.example")
(p,) = result.for_query("ticket")
print(p.holder, p.credentials[0].issuer == issuer_did)    # None True

try:
    verify_vp_token(response, dcql_query=query(True), nonce="n-0S6_WzA2Mj",
                    client_id="x509_san_dns:verifier.example")
except VpTokenMalformed as exc:
    print("refused:", "requires cryptographic holder binding" in str(exc))
```

What a bare credential is, and how openvc decides, before anything is verified and
without guessing:

- **Under `jwt_vc_json`** it is a compact VC-JWT whose payload has a `vc` object and no
  `vp`, as the §B.1.3.1 example shows. The payload claim decides, because those are the
  claims the VC-JWT and VP-JWT suites read. The JOSE `typ` is a cross-check only
  (VC-JOSE-COSE says it SHOULD be `vc+jwt` / `vp+jwt`, and openvc itself signs both as
  `JWT`, so an absent or generic `typ` proves nothing). A token that carries **both** a
  `vp` and a `vc` claim, or a `typ` of `vp+jwt` on a `vc` claim (or `vc+jwt` on a `vp`
  claim), is ambiguous and is `VpTokenMalformed`. Anything that is not positively a
  credential, including a token that does not parse, goes to the presentation lane and its
  usual typed error. A bare value is verified as a VC-JWT, never as a VP-JWT or an SD-JWT: a
  string with a `~` is never routed here, and a tail-dropped SD-JWT issuer JWT that is
  typed as one, or carries SD-JWT markers, is refused by the
  [VC-JWT lane's fence](VC-JWT#what-the-verifier-enforces) as before. That fence has a
  documented **limit**: a zero-disclosure issuer JWT with no `typ`, a `vc` object and a
  `cnf` cannot be told from a VC-JWT. With the flag `false` it now verifies here as a bare
  VC-JWT (`format='vc-jwt'`, `key_bound=None`, `holder=None`), where it used to fail on the
  missing `aud`. The query waived the binding it lacks, as the `dc+sd-jwt` lane already
  allows, and the issuer had to sign the hybrid. Do not read a `key_bound` of `None` as
  "no key binding was needed".
- **Under `ldp_vc`** it is a JSON object whose `type` has `VerifiableCredential` and not
  `VerifiablePresentation`, secured with any Data Integrity suite `verify_credential`
  knows, `ecdsa-sd-2023` derived proofs included. A `type` with both is ambiguous
  (`VpTokenMalformed`), and its proof must be an `assertionMethod` proof, not a
  presentation's `authentication` one. A VC-JWT string is not an `ldp_vc` answer.
- **An `EnvelopedVerifiableCredential` is not accepted bare.** §B.1 does not mention it
  for these formats, so it stays `VpTokenMalformed` under both lanes. An `ldp_vc` object
  that is typed `VerifiablePresentation` is a presentation whatever else its `type` lists,
  an `EnvelopedVerifiableCredential` included, and goes to the presentation lane as before.

It is then verified in full, as it is anywhere else, by `verify_credential`: signature,
issuer binding, validity window, status when you pass a resolver, and `meta.type_values`
when the query has it. What it has **not** got is anything bound to this exchange:

- no `aud`, `nonce`, `challenge` or `domain`. A VC-JWT that carries an `aud` is rejected
  (`ClaimsInvalid`, RFC 7519 §4.1.3): a bare credential names no verifier, so none can
  identify itself in it. VCDM's JWT encoding defines `aud` for presentations only.
- no holder. The `VerifiedPresentation` reports `holder=None`, as the `mso_mdoc` lane
  does, with `credentials` the one verified credential and `raw` its suite's result.
  `credentials[0].subject` is what the *issuer* says, and nothing proves the presenter is
  that subject. `require_holder_binding=True` therefore cannot be met by a bare credential
  and is rejected (`ClaimsInvalid`).
- no replay protection (§14.1.1): the holder may have got the credential from a third
  party, and may not be its subject. That is the risk the opt-out accepts.

**Checking `state` is your job.** Without a key-binding proof the response carries no
`nonce` (§5.3). To tie request and response together the verifier MUST then put a
fresh, high-entropy `state` in the Authorization Request and check that the same value
comes back in the response, unless the Digital Credentials API is used. openvc keeps no
session and never sees `state`, so it cannot do this for you, any more than it can
guarantee that a `nonce` is fresh.

## SD-JWT VCs nested in a W3C presentation

A `jwt_vc_json` VP-JWT or an `ldp_vc` presentation can embed an SD-JWT VC — bare in
`verifiableCredential`, or as a VCDM 2.0 `EnvelopedVerifiableCredential`
(`data:application/dc+sd-jwt,…`). OpenID4VP 1.0 itself only defines an SD-JWT VC as
its own `dc+sd-jwt` format, where the `vp_token` value *is* the SD-JWT + KB-JWT; the
nested shape comes from the W3C data model, and openvc cascade-verifies it like any
other embedded credential. Such a nested SD-JWT may carry **its own** Key Binding
JWT, separate from the presentation's proof, and the rule for it is:

| The nested SD-JWT VC… | Result |
|---|---|
| has no KB-JWT | **rejected** under a query that requires holder binding (the default). With `require_cryptographic_holder_binding: false` it verifies, `key_bound=False` — the presentation's proof authenticates the presenter, never the credential's `cnf` key |
| has a KB-JWT bound to this exchange — same `aud` and `nonce` as the presentation | verifies, `key_bound=True` |
| has a KB-JWT bound anywhere else — another verifier, another nonce, the bare host | **the whole response is rejected** (`ClaimsInvalid`) |

"Same exchange" means the presentation's own binding. For a VP-JWT that is its `aud`
and `nonce`. For an `ldp_vc` presentation it is the proof's `domain` and `challenge`.
Over the Digital Credentials API it is the `origin:<origin>` that openvc matched this
presentation to: the first of its `aud` / `domain` values that is one of your
`expected_origins`. No other origin qualifies, even one the presentation also lists. So a nested
`key_bound=True` now means what it says. A KB-JWT signed by the credential's `cnf`
key was made for *this* verifier and *this* request, its `sd_hash` covers the
disclosures you received, and its `iat` falls within `kb_max_age_s` (see
[SD-JWT VC](SD-JWT-VC)). It passed RFC 9901 §7.3 step 5.6, which is the step that
makes a KB-JWT a binding at all. `VpJwtProofSuite.verify` applies the same rule
with its own `audience` / `nonce`, which take precedence over any `audience` / `nonce`
in a `policy` you pass to it. The rule is scoped to the KB-JWT: a nested VC-JWT is a
credential, and its own `aud` is never pinned to you.

A nested SD-JWT VC's **issuer JWT** is a separate matter. If its issuer put an `aud` in it, that
`aud` must include the **presentation's** audience (the one the KB-JWT is bound to: the VP-JWT's
`aud`, an `ldp_vc` proof's `domain`, or the `origin:<origin>` over the Digital Credentials
API), else the whole response is rejected (`ClaimsInvalid`, RFC 7519 §4.1.3, see
[SD-JWT VC](SD-JWT-VC) and
[ADR-0008](https://github.com/luisgf/openvc/blob/main/docs/adr/ADR-0008-jose-temporal-and-audience.md)
D4). That is the opposite of a nested VC-JWT, which is checked against `policy.audience`
(above): `verify_vp_token` accepts a nested SD-JWT VC addressed to your `client_id`, and one
presentation can mix SD-JWT VCs with and without `aud`. An issuer JWT without `aud` is
unaffected, which is nearly every SD-JWT VC.

**What the specs say.** No spec defines what a nested KB-JWT's `aud` and `nonce`
should be. RFC 9901 §4.3 leaves both to the protocol, and OpenID4VP 1.0 does not
support a presentation nested inside another at all (§13.2). In OpenID4VP's terms an
SD-JWT + KB-JWT *is* a presentation (Appendix B.3). openvc still accepts the nesting,
because VCDM 2.0 and VC-JOSE-COSE use it to envelope an SD-JWT. But it holds a nested
KB-JWT to the only values OpenID4VP defines for any KB-JWT (§B.3.6): the Client
Identifier, or `origin:<origin>` over the DC API, and the request `nonce`. Those are
exactly what the presentation itself is bound to.

**Why reject rather than report `key_bound=False`.** Earlier releases checked a nested
KB-JWT's signature and `sd_hash` but had no `aud` / `nonce` to check it against, so
they reported `key_bound=True` for a KB-JWT minted for another verifier.
That flag vouched for a holder proof made for someone else. Downgrading the result to
`key_bound=False` would have been the wrong fix, for three reasons:

- A KB-JWT is minted per presentation, so one bound elsewhere, arriving inside a
  response to you, is a replayed or relayed holder proof. That is evidence of an
  attack, not a weaker binding.
- The specs treat a failed binding as fatal. Under RFC 9901 §7.3, a KB-JWT that fails
  any step makes the presentation invalid, and "processing MUST be aborted".
  OpenID4VP 1.0 §14.1.2 rejects the whole response when any presentation in it lacks
  the right nonce.
- A lenient mode inside a signature check is surface we would rather not add.

Refusing nested SD-JWTs altogether would break legitimate VCDM 2.0 enveloped
credentials, whose specification examples carry no KB-JWT.

**A stripped KB-JWT is rejected by default.** Without a KB-JWT, nothing proves that the
presenter holds the credential's `cnf` key, and anyone who cannot satisfy the binding
can simply drop the KB-JWT. So the decision is the query's, made before anything
arrives (RFC 9901 §9.5): under the default `require_cryptographic_holder_binding`, a
nested SD-JWT with no KB-JWT fails the response, exactly as a bare `dc+sd-jwt` one
does. Only a query that opts out accepts it, with `key_bound=False`. Earlier releases
accepted it under every query (see the [CHANGELOG](https://github.com/luisgf/openvc/blob/main/CHANGELOG.md),
1.29.0). With `VpJwtProofSuite.verify`, which takes no query,
`policy=VerificationPolicy(require_key_binding=True)` enforces the same for every
nested SD-JWT.

This holds only for credentials nested in a presentation, where you have no way to
pass the binding yourself. At the top level — `verify_credential`,
`verify_credential_async` or `SdJwtVcProofSuite.verify` — the KB-JWT's `aud` /
`nonce` are checked against the values *you* pass, and a KB-JWT checked against only
one of them is rejected (see [SD-JWT VC](SD-JWT-VC)). A nested `key_bound=True` also does
not mean that the presentation's signer controls the credential's `cnf` key. To
require that the presenter is also the credential's `sub`, use `require_holder_binding`.

**A W3C query does not choose what is nested.** A `jwt_vc_json` or `ldp_vc` query without
`meta.type_values` puts no constraint on the type (see
[Type constraints](#type-constraints-in-the-query)), so a presentation that embeds an IETF
SD-JWT VC (`dc+sd-jwt`) answers it, and so does one that embeds a W3C VCDM credential
secured as `vc+sd-jwt`. That is by design, not a gap: the nesting is part of the W3C data
model, and openvc cascade-verifies every embedded credential the same way. To require a
W3C credential type, set `type_values`. A nested SD-JWT never satisfies it, because its
holder could reshape the `type` by withholding disclosures, so openvc reads no types from
one. The `dc+sd-jwt` lane is the strict one: it answers only an issuer JWT typed
`dc+sd-jwt` (see above).

A nested `vc+sd-jwt` (or draft-era, or untyped) credential still has to be a conforming
W3C credential: one whose first `@context` entry is not a VCDM base context, or whose
`type` does not say credential, raises `SdJwtError` for the whole `verify_vp_token` call,
not for that item alone ([SD-JWT VC](SD-JWT-VC#w3c-credentials-secured-as-sd-jwt-vcsd-jwt),
#275).

## Replay: what the bindings buy you

`aud`/`domain` pins the presentation to *your* verifier; `nonce`/`challenge`
pins it to *one run* of your protocol. Always generate the nonce server-side,
one per authorization request, and reject reuse — openvc checks the binding,
but only you can guarantee freshness. A response with no key-binding proof, such as a
[bare credential](#bare-credentials-holder-binding-waived), carries no `nonce`; there the
request and response are tied by the `state` parameter (§5.3), which is yours to
generate and check.
