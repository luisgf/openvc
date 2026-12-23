# Trust anchors: X.509, EU Trusted Lists, EBSI

A verified signature only proves *someone* signed — trust is deciding **who
may vouch**. openvc keeps that decision **caller-pinned**: you hand it the
anchors; it never ships an implicit root.

## X.509 (`x5c`) anchors

For tokens that carry their certificate chain, pass the roots you trust;
openvc validates the path and **binds the leaf's SAN to the `iss`**, so a
valid-but-unrelated certificate cannot vouch for an arbitrary issuer:

<!-- docs: no-run -->
```python
result = verify_credential(token, x5c_trust_anchors=my_trusted_roots)
```

## EU Trusted Lists (eIDAS / EUDI)

`openvc.trustlist` turns the European Commission's **List of Trusted Lists**
and the national Trusted Lists it points at (ETSI TS 119 612) into X.509
anchors for that same `x5c` path — closing the gap between *"the chain is
internally valid"* and *"the chain roots in an **EU-recognised** anchor,
granted now, for the right service type"*:

<!-- docs: no-run -->
```python
from openvc import verify_credential
from openvc.trustlist import verify_xades_enveloped, walk_lotl   # [trustlist] extra

anchors = walk_lotl(
    LOTL_URL,
    lotl_signer_certs=commission_certs,       # caller-pinned: the Commission's keys
    verify_signature=verify_xades_enveloped,  # XAdES check on every list (fail-closed)
)
result = verify_credential(token, x5c_trust_anchors=anchors.certificates)
```

Properties worth knowing:

- **Trust is caller-pinned** — you supply the LOTL signer certificates; there
  is no implicit root.
- **Fail-closed** — a national TL that cannot be fetched, verified, or is
  expired — or is **closed** (a null `NextUpdate`, TS 119 612 §5.3.15) —
  contributes **zero** anchors and is recorded in `anchors.problems`, never
  silently trusted; a closed or expired LOTL stops the walk. A `NextUpdate` that
  is not a UTC date-time of the `YYYY-MM-DDThh:mm:ssZ` form §5.1.3 mandates
  (`+00:00` is accepted for `Z`, a fraction is tolerated; any other offset, a
  tz-naive value or another layout is never read as UTC) is a parse failure, not
  unbounded validity.
- **Six-month update window** — §5.3.15 also bounds `NextUpdate − ListIssueDateTime`
  to six calendar months. A list (the LOTL included) that exceeds it, or whose
  `ListIssueDateTime` is absent or not a UTC date-time, contributes **zero** anchors and is
  recorded as an `expired` problem — otherwise a far `NextUpdate` would never expire. The
  LoTE lane applies the same ceiling under a profile (below). The recorded real EU LOTL and
  ES TL are both inside the window.
- **Selective** — the default selection keeps `granted` qualified-CA services
  (the ones that issue EUDI issuer certs); pass `select=None` for everything, or a
  `Select(service_types=…)` over `ServiceType`. Beyond `CA_QC`, the named types cover
  the qualified trust services **TLv6** national lists carry (`EDS_Q`, `PSES_Q`,
  `QES_VALIDATION_Q`, `REMOTE_QSIGCD_MANAGEMENT_Q`, `REMOTE_QSEALCD_MANAGEMENT_Q`,
  `TSA_QTST`, …). `Select` matches the `ServiceTypeIdentifier` **verbatim**, so the
  EUDI-wallet trust services v2.4.1 adds (issuance of QEAA / EAA / PuB-EAA, qualified
  electronic ledgers) are selectable by their URI as national lists start carrying them.
- **TLv6** — since **29 Apr 2026** the LOTL and every national TL are ETSI TS 119 612
  **v2.4.1** (TLv6) only. The parser reads `TSLVersionIdentifier` (`TrustList.version`
  — `6` for TLv6) and tolerates the new optional elements (e.g. `ServiceSupplyPoints`);
  the `[trustlist]` XAdES verifier accepts the mandated **XAdES-BASELINE-B** signatures
  (document + `SignedProperties` references) and is pinned by golden fixtures recorded
  from the real Commission-signed EU LOTL and the Spanish national TL.
- **Hardened XML** — stdlib parsing with DTD/DOCTYPE rejected (no XXE, no
  entity-expansion bombs), size-bounded input, and the XML declaration's `encoding`
  allow-listed to UTF-8 / US-ASCII (TS 119 612 Annex B.0 requires UTF-8). The declaration
  is outside the XAdES signature, and a UTF-16 / UTF-32 body is refused too, so a
  re-labelled list is a typed `TrustListParseError` — a per-TL `parse` problem in
  `walk_lotl` — never a bare exception. XAdES verification lives behind the `[trustlist]`
  extra (`signxml`) and pins the signer to the certs the parent list vouched for.

Design rationale: [ADR-0003](https://github.com/luisgf/openvc/blob/main/docs/adr/ADR-0003-eu-trusted-lists.md).

## EU Lists of Trusted Entities (LoTE, TS 119 602)

**ETSI TS 119 602** is the successor trusted-list data model: the same
information as a TS 119 612 list, serialized as **JSON** and signed as a
**compact JAdES baseline-B** JWS whose payload is the list. Its EU profiles are
the EUDI wallet anchor lists — **Annex F**: providers of relying-party *access*
certificates (WRPAC), **Annex G**: providers of relying-party *registration*
certificates (WRPRC, the registrar anchors
[`verify_rp_registration_certificate`](Relying-Party-Certificates) consumes).
One interface, two encodings — `walk_lote` distils into the same
`TrustAnchorSet` as `walk_lotl`:

<!-- docs: no-run -->
```python
from openvc.rp_registration import verify_rp_registration_certificate
from openvc.trustlist import EU_WRPRC_PROVIDERS_PROFILE, walk_lote

anchors = walk_lote(
    WRPRC_PROVIDERS_LOTE_URL,                  # the Commission's Annex G list
    lote_signer_certs=commission_certs,        # caller-pinned: no implicit root
    profile=EU_WRPRC_PROVIDERS_PROFILE,        # Annex G conformance gate, fail-closed
)
reg = verify_rp_registration_certificate(wrprc, trust_anchors=anchors.certificates)
```

Properties worth knowing:

- **JOSE, no extra needed** — a LoTE verifies on the library's own JWS
  primitives: the `{ES256, ES384, EdDSA, Ed25519}` allow-list runs **before**
  any crypto, `crit` is allow-listed (`{alg, typ, x5c, iat}`, the JAdES stance the
  WRPRC lane started from; the WRPRC lane has since added `sigT` and `b64: true`
  for the registrars that emit them, a widening the LoTE verifier does **not**
  share), and the signer comes from `x5c`, authenticated against the
  pinned certificates byte-for-byte or by path validation to them.
- **Clause 6.8 DN binding** — the signing certificate's `organizationName`
  must match a `SchemeOperatorName` value and its `countryName` the
  `SchemeTerritory`, so a certificate pinned for one scheme cannot vouch for a
  list claiming another operator.
- **Strict, fail-closed parsing** — unknown structural members reject (the
  official JSON schema is `additionalProperties: false` throughout), date-times
  must be the UTC `Z` form, an unrecognised **critical** scheme/service
  extension rejects the list (clause 6.3.17), and a certificate blob that does
  not load is skipped, never silently trusted.
- **Profiles are conformance gates** — `EU_WRPAC_PROVIDERS_PROFILE` /
  `EU_WRPRC_PROVIDERS_PROFILE` enforce Tables F.1–G.3: the registered
  `LoTEType` / StatusDetn / schemerules URIs, territory `EU`, the exclusive
  service-type pair, `ServiceStatus` / `StatusStartingTime` /
  `HistoricalInformationPeriod` **absent** (under these profiles, *listing* is
  the status — removal is revocation), and the ≤ 6-month update window.
  Note: the WRPRC StatusDetn URI is spelled `…/WRPRCrovidersList/StatusDetn/EU`
  (sic) in the spec and the EUDI reference implementation; the profile accepts
  both that literal and the corrected spelling.
- **Same walk discipline, least privilege by default** — pointed lists verify
  against the certificates their pointer vouched for (one hop, like LOTL→TL);
  in a *profiled* walk a pointer is only followed when its qualifier `LoTEType`
  matches the profile, and the pointed list must conform to the **same**
  profile — a foreign list type can never leak anchors in. A list that cannot
  be fetched, verified, or is expired — or is **closed** (`NextUpdate` null) —
  contributes zero anchors and lands in `problems`. Under a profile, `select`
  defaults to the profile's **issuance** service type only: a provider's
  *revocation* service is a legitimate list entry, but its certificates must
  not anchor credential verification (pass an explicit `Select`, or
  `select=None` for every admitted anchor, to widen deliberately). With no
  profile the default keeps everything — the EU profiles forbid
  `ServiceStatus`, so the 119 612 lane's granted-status default would drop
  every anchor.

The Commission had not yet published the EU LoTE instances when this lane
shipped; conformance is pinned by self-made vectors against TS 119 602 V1.1.1,
and the real lists become golden fixtures when they go live.

## EBSI (read-only plugin)

`openvc_ebsi` resolves `did:ebsi` and reads the **Trusted Issuers Registry**,
then checks that the issuer holds an accreditation whose `issuerType` is a live role
(exactly `RootTAO`, `TAO` or `TI`; `Revoked`, `undefined`, an absent member or any other
spelling is set aside, never read as live). Passing `trust_anchors=`
verifies the full accreditation chain — TI → TAO → RootTAO — recursively instead, with
per-hop delegation scoping over the credential's specific types and revocation of the
accreditations themselves. This example
is the single-level check:

<!-- docs: no-run -->
```python
from openvc.proof.vc_jwt import VcJwtProofSuite
from openvc_ebsi.http import for_ebsi
from openvc_ebsi.versioning import DidEbsiResolver
from openvc_ebsi.verify import verify_ebsi_badge

suite = VcJwtProofSuite()
with for_ebsi("legacy-pilot") as http:
    resolver = DidEbsiResolver(http.get_json, decode_jwt=suite.peek_claims)
    result = verify_ebsi_badge(token, resolver=resolver, proof_suite=suite,
                               expected_types=["VerifiableAttestation"])
    print(result.trusted, result.issuer)
```

`for_ebsi()` (the default `legacy-pilot`; the older spelling `"pilot"` is deprecated, see
below) is the **legacy pilot lane**
(`api-pilot.ebsi.eu`, the per-service `v5` paths): the lane the recorded fixtures and the weekly live
smoke test cover. On EBSI Core API v1 the recursive walk (`trust_anchors=`) needs one more
argument, as of 2026-10-16: the prod and preprod RootTAO accreditations are signed `ES256K`, which
the default JOSE allow-list rejects (`UnsupportedAlgorithm`), so the walk fails closed unless the
suite is `VcJwtProofSuite(allow_es256k=True)` (a verification-only opt-in, see
[Keys & HSM](Keys-and-HSM#es256k-ebsi-interop-opt-in); the preprod RootTAO verifies with it).
Single-level trust (no `trust_anchors`) never checks that signature and is unaffected. The one seeded
prod root has a DID document with no verification method, so a prod chain cannot close with or
without the keyword. Where reads go on Core v1, and whom to believe, is on
[EBSI node trust](EBSI-Node-Trust).

On the Core API v1 the node is yours to choose (and to verify), so the lane is built
explicitly:

<!-- docs: no-run -->
```python
from openvc.proof.vc_jwt import VcJwtProofSuite
from openvc_ebsi.http import EbsiHttpClient, HttpError
from openvc_ebsi.versioning import DidEbsiResolver, DidRegistryCoreV1, TirCoreV1

suite = VcJwtProofSuite()
# `node_origin` is one verified node's bare origin ("https://<host>"), `node_host` its host
with EbsiHttpClient(allowed_hosts={node_host}) as http:
    resolver = DidEbsiResolver(
        http.get_json, decode_jwt=suite.peek_claims, base=node_origin,
        didr=DidRegistryCoreV1(), tir=TirCoreV1())
    try:
        record = resolver.issuer_record(issuer_did)
    except HttpError as exc:
        print(exc.status, exc.problem_type)   # e.g. 404 and an opaque `type`, or None
```

- **Read-only by design**: resolve DIDs, read the registries. Onboarding /
  writing (JSON-RPC + OID4VP) is out of scope.
- **SSRF-guarded**: the EBSI HTTP client is https-only with an origin
  allow-list (a listed host **and port 443**), short client-side TTL caching, and bounded retries
  ([ADR-0001](https://github.com/luisgf/openvc/blob/main/docs/adr/ADR-0001-ebsi-http-client.md)).
  A listed host on any other port (`:80`, `:8443`, `:0`), a URL that carries userinfo
  (`https://user@host/`), a URL that is not visible ASCII, and one that does not parse (port
  included) are refused as `HttpForbiddenHost` before any request. An absent or empty port,
  `:443` and `:0443` are 443. `allowed_hosts` still holds host names, so a caller on 443
  changes nothing. The DID itself is checked before it is put in a registry URL: anything but `did:ebsi:z` plus 22 or 23 base58btc
  characters (a path, a `..`, a query, a fragment, a percent escape, another method) is a
  `DidResolutionError` from `resolve` / `issuer_record`, so an unsigned token's `iss`
  cannot choose the request path (`verify_ebsi_badge` reports `EbsiVerificationError`).
  The client keeps no cookies: a `Set-Cookie` from a node is dropped and nothing is sent
  back, so consecutive reads may reach different backends of one node.
  Never resolve `did:web` through it — `did:web` has its own guarded fetch
  (see [Resolving issuer keys](Resolving-Issuer-Keys)).
- **Optional resolved-address guard** (v1.37.0): the allow-list matches a *name* and, by
  default, trusts DNS for it. Pass `address_guard=AddressGuard()` to `EbsiHttpClient` or
  `for_ebsi` and every request that misses the cache resolves the host, refuses it with
  `HttpForbiddenAddress` if **any** address is not globally routable (the rules
  `openvc.fetch` applies to `did:web`: private, loopback, link-local, cloud metadata,
  multicast, CGNAT, site-local `fec0::/10`, NAT64, 6to4, Teredo and the rest), and
  connects to one validated
  address while the TLS name, the certificate check and `Host` stay the host name. It is
  **off by default** on `EbsiHttpClient` and `for_ebsi` (a deployment with split-horizon DNS
  or a private mirror would break) and **on by default** in `for_nodes` (opt out with
  `address_guard=None`), it sends `Connection: close` (no keep-alive: a reused connection would answer
  for a second name with no certificate check for it), it rotates through the validated
  addresses on a retry (one address per attempt, so under the default `RetryPolicy` only
  the first three addresses of an answer are ever tried; set `RetryPolicy(attempts=...)`
  to at least the number of addresses you must reach), and it refuses to be built behind an
  environment proxy
  (`HttpAddressGuardUnavailable`) because the proxy would resolve and connect by itself.
  It does not stop an attacker who also holds a valid certificate for a public address, a
  dishonest listed node, or anything about registry content. There are no exemptions: to
  reach an internal mirror, build a second client without the guard. Use it as
  `for_ebsi("legacy-pilot", address_guard=AddressGuard())`, with `AddressGuard` from
  `openvc_ebsi.http`.
- **The document must be for the DID asked**: `DidEbsiResolver.resolve(did)` raises
  `DidResolutionError` unless the registry document's `id` is exactly `did`, as `did:web`
  does (a missing, empty, non-string or differently-cased `id`, and a DID URL such as
  `did:ebsi:zX#key-1`, are refused). The Trusted Issuers Registry record is held to the
  same rule: `issuer_record(did)` raises `MalformedRegistryResponse` unless the response
  names exactly `did` (another DID, or an absent, `null`, non-string or empty `did`, on
  every API version), before any `attributes` page or revision is fetched, so
  `IssuerRecord.did` is the DID the registry answered for. The `attributes` / `href` path
  is still pinned to the registry's origin, not to the issuer.
- **The scalars it copies are typed**: the TIR adapters (v4, v5 and Core v1) check the JSON
  type of every scalar they copy into `Accreditation` and `IssuerRecord`, and a wrong one
  raises `MalformedRegistryResponse`, with the value shown bounded. `hasAttributes` must be
  `true` or `false` (the string `"false"` is not read as `true`, nor `0` as `false`); `id`
  and `issuerType` must be strings (`null` is wrong), and so must `hash` where it is the
  value copied: always on v4, and on v5 and Core v1 only when the listing item's `id` is
  absent or empty (otherwise the `id` is the attribute id and the `hash` is not read);
  `tao`, `rootTao` and `body` a string or `null`. An absent member keeps its default (`""`,
  `None`, `false`), and one bad accreditation rejects the whole record. A node that sends
  what its schema says is unaffected. The shape is checked as well: on v4, `attributes`, when
  present, must be a list of objects (an absent one means no attributes); on every lane (v4, v5
  and Core v1), a `vc` or `credentialSubject` that an accreditation token sends must be an
  object, its `accreditedFor` a list of type strings or objects with a list of strings as
  `types` (an absent one means no types, which authorises nothing, see below), its `vc.type`
  a string or a list of strings, and the token itself a compact JWS the proof
  suite can read (its `MalformedToken` is reported as `MalformedRegistryResponse`, the suite's
  error as `__cause__`); one accreditation that is not rejects the whole record rather than
  being skipped or read as an accreditation of another scope.
- **The role is an exact allow-list** (#358, 1.38.0): an accreditation is eligible, on every
  lane and in both trust modes, only if its `issuerType` is exactly `RootTAO`, `TAO` or `TI`
  (`openvc_ebsi.models.TRUST_ROLES`), and the accreditation read from an accreditor's record
  above the leaf only if it is `RootTAO` or `TAO` (`DELEGATING_ROLES`): a TI attests, it does
  not accredit. `Revoked` (the spelling the legacy v5 and the Core v1 OpenAPI documents both
  use), `undefined` (Core v1's value for an unset type), an absent or empty member, another
  case or any other string is set aside before the type rule runs, so it authorises nothing.
  The "has no valid accreditation" messages name the rule that set each accreditation aside,
  bounded. The anchor's own record is not read (the caller pins the anchor).
- **The type match is made on the specific types, and the leaf must cover every one of them**
  (#367, 1.38.0): the generic base types `VerifiableCredential`, `VerifiableAttestation` and
  `VerifiableAccreditation` (`openvc_ebsi.models.GENERIC_TYPES`) say nothing about what an
  issuer may issue and are ignored on both sides; every specific type of the credential must
  be listed by the leaf accreditation's `accreditedFor` (until 1.38.0 one shared type was
  enough, and on real EBSI data the shared type was always a generic one, so an issuer
  accredited for `OtherType` was accepted for anything). The delegated scope is the
  credential's specific types, and every accreditor above the leaf must be accredited for all
  of them. A credential carrying only generic types has nothing to be accredited for and is
  refused; so is an accreditation listing only generic types. Not read yet: an entry's
  `schemaId` and `limitJurisdiction` (the types of all of a token's `accreditedFor` entries
  are matched together, [#375](https://github.com/luisgf/openvc/issues/375)), and a generic
  type is recognised by its exact name only
  ([#374](https://github.com/luisgf/openvc/issues/374)).
- **An accreditation authorises only what it lists, and must be the kind of the hop** (#368,
  1.38.0): there is no unrestricted accreditation. One whose `accreditedFor` lists no type
  (absent, empty, an entry without `types`, a misspelt member) authorises **nothing**, in both
  trust modes and on every lane, which is what EBSI's own schema for the accreditation record
  says (`accreditedFor` is required there, each entry with `schemaId` and `types`); and the
  token's `vc.type` must name `VerifiableAccreditationToAttest` at the leaf and
  `VerifiableAccreditationToAccredit` for the accreditation read from an accreditor's record
  above it, the two kinds EBSI's trust model issues. So a RootTAO- or TAO-signed credential
  for the *same* DID that is not an accreditation (an onboarding authorisation, say), placed
  in that DID's record, is set aside rather than read as the widest accreditation there is.
  One eligibility function (`openvc_ebsi.trust.accreditation_ineligibility`) serves the walk
  and the single-level policy, so the two never disagree.
- **Every accreditation on a chain is bound to the DID it was read for** (`trust_anchors=`
  mode): the JWT `sub` and the credential's `credentialSubject.id`, each one that is sent, must
  be exactly the accredited DID, and at least one must be sent, else `AccreditationInvalid`. A
  RootTAO's or TAO's accreditation that names nobody, carries an empty `sub`, or names another
  DID is refused however well it is signed, so a registry answer cannot replay it into another
  issuer's record. Single-level trust (no `trust_anchors`) checks no accreditation signature
  and no binding: it trusts what the registry says about the issuer, under the same
  eligibility rules.
- **Environment-aware**: `for_ebsi(environment)` seeds the allow-list from the host of a
  named EBSI environment, `"legacy-pilot"` by default. The names mean this, as measured and
  recorded on 2026-10-16
  ([ADR-0009](https://github.com/luisgf/openvc/blob/main/docs/adr/ADR-0009-ebsi-core-api-v1-and-node-trust.md)):
  - `legacy-pilot` is `api-pilot.ebsi.eu`, the legacy per-service lane (the v5 adapters), and
    the only place the recorded fixtures and the weekly smoke test are valid.
  - `pilot` is the same host and the same lane, **deprecated since 1.37.0**:
    `for_ebsi("pilot")` emits a `DeprecationWarning` that names `legacy-pilot`, and builds the
    same client (the identical allow-list), so nothing breaks today. EBSI now also uses "pilot"
    for its Core API pilot, which is a different ledger that this name does not reach (the
    legacy DID answered 404 on the two nodes of it that ADR-0009 tried on 2026-10-16).
    **`pilot` will change meaning at the next MAJOR release**
    (2.0, [#74](https://github.com/luisgf/openvc/issues/74)), so a caller that keeps the name
    would then read the other ledger. Use `legacy-pilot`, which says which one you mean. Only
    `for_ebsi` warns: a lookup of `EBSI_HOSTS["pilot"]` or `EBSI_BASE["pilot"]` cannot, so move
    those too. A name you read from your own configuration (an environment variable, say) and
    pass to `for_ebsi` warns the same way. Python hides a `DeprecationWarning` raised outside
    `__main__` unless you ask (`python -W default`, `-X dev`, or pytest), so run your tests
    with one of them.
  - `conformance` (`api-conformance.ebsi.eu`) and `production` (`api.ebsi.eu`) are kept as
    they were, with the same allow-list rule, and without a warning or a refusal (the
    maintainer's decision of 2026-10-19: documentation only). There is no replacement
    name for either: the node-based client, `for_nodes` (#324), takes a verified node list,
    not an environment name. A client built from either is not
    known to complete a request today. One 12-second probe of the conformance host (a single
    attempt from one place, so possibly transient) completed no TCP connection; the
    certificate the production host presented did not cover its name, and none of the 45 node
    URLs in version 4 of the Trusted Nodes List is under `ebsi.eu`. A request through such a
    client fails closed. `api.ebsi.eu` is not a node: no HTTP response could be obtained from
    it.
  - `preprod` and `prod` are the names of EBSI Core API v1, whose hosts are the nodes of a signed
    list rather than a name, so they have **no fixed host** and `for_ebsi` refuses them with
    `NodeDerivedEnvironment` (an `UnknownEbsiEnvironment`, so also a `ValueError`) before it
    builds a client. The message says where to go instead: verify the list with `verify_node_list`
    and build the client with `for_nodes`, as [EBSI node trust](EBSI-Node-Trust) explains. They
    are not `production` (`api.ebsi.eu`), and `EBSI_HOSTS` / `EBSI_BASE` do not hold them.
  - Any other name (another case, an empty string, a value that is not a string) raises
    `UnknownEbsiEnvironment`, which is also a `ValueError`.

  Pass `extra_hosts` (host names, port 443 only) to also permit an issuer's status-list host; a
  status list on another port is refused. The v5 Trusted Issuers
  Registry `/attributes` listing is paginated, and openvc walks every page (bounded, and
  immune to EBSI's self-referential `next` cursor) so an issuer with many accreditations is
  read in full.
  EBSI Core API v1 has no fixed production host: a client picks a node from a signed list, as
  [EBSI node trust](EBSI-Node-Trust) explains.
  The Trusted Nodes List host (`tnl.ebsi.eu`, below) is a second, separate allow-list that
  is never merged with this one.
- **Two lanes, selected together**: the legacy pilot (one API per service,
  `"v5"`, the default of `did_registry_adapter()` / `tir_adapter()`, host
  `api-pilot.ebsi.eu`) and the **EBSI Core API v1** (`"core-v1"`:
  `DidRegistryCoreV1` and `TirCoreV1`, paths `/v1/did-registry/...` and
  `/v1/issuers-registry/...` on the answering *node's own origin*, so every
  `self`, `links` and `href` names that node). A Core v1 caller passes the node's
  bare origin as `base` and `didr` and `tir` **together**, over a client whose
  allow-list holds that node's host; nothing infers one from the others, and
  `for_ebsi(...)` still builds a client for the legacy hosts. The allow-list should come from a
  node list you have *verified* (the Trusted Nodes List is signed), not from
  hostnames pasted off a web page: [EBSI node trust](EBSI-Node-Trust) has the recipe, and
  [ADR-0009](https://github.com/luisgf/openvc/blob/main/docs/adr/ADR-0009-ebsi-core-api-v1-and-node-trust.md)
  the reasoning (a signed list authenticates the *operator*, not the content a node
  serves). `contract_address="0x..."` on either adapter selects a registry instance
  (each registry has its own address, published on its `/details`); a walk
  configured with one stays on it.
- **Core v1 error types**: an error answer of `application/problem+json` (RFC 9457)
  puts its `type` on `HttpError.problem_type` (`None` for any other answer, a
  `text/html` firewall page included, and for a `type` that is not 1 to 256 visible
  ASCII characters). It is opaque: match on it, never on a message, and do not
  expect a `urn:ebsi:problems:` slug on every error (the recorded 406 says
  `about:blank`). An error body is read at most 16 KiB, on the wire and once decoded (one `gzip` or
  `deflate` coding; any other is not read); a larger one is dropped with its connection.
- **Bounded body reads and bounded waits** (v1.37.0): `get_json` reads a 200 body through the
  reader `get_bytes` uses. The size cap (`max_response_bytes`, 5 MiB by default) holds on the
  wire size **and** on the decoded size before a chunk is held, and one `gzip` or `deflate`
  coding is decoded with `zlib` asked for no more than the room left, so a 260 KB gzip body
  that inflates to 256 MiB is refused at a peak of about twice the cap (about 10 MiB at the
  default 5 MiB, about 2 MiB under a 1 MiB cap) instead of 557 MiB. The client
  asks for `Accept-Encoding: gzip, deflate`; any other coding (`br`, `zstd`, a list of
  codings) is `HttpUnexpectedEncoding`, and bytes after the end of a compressed stream are
  `MalformedRegistryResponse`. A node's `Retry-After` is read as one to nine ASCII digits or
  an HTTP date; anything else (`²`, `nan`, `-1`, a 400-digit run) is ignored and your own
  backoff applies. **No sleep between attempts is longer than `RetryPolicy.retry_after_max_s`**
  (`None`, the default, means `backoff_max_s`: 5 s), so a listed node cannot hold a walk for the time it asks;
  with the defaults a node that asks for 60 s is waited for 5 s, and after the last attempt
  the call fails as `HttpTransientExhausted`. Raise the ceiling when you want to be more
  patient with a rate-limiting node:

```python
from openvc_ebsi.http import RetryPolicy

assert RetryPolicy().retry_after_max_s is None       # None: the ceiling is backoff_max_s
assert RetryPolicy().backoff_max_s == 5.0              # so 5 s by default
patient = RetryPolicy(attempts=4, retry_after_max_s=30.0)    # up to 30 s per sleep
assert patient.retry_after_max_s == 30.0
# EbsiHttpClient(allowed_hosts={...}, retry=patient), or for_ebsi(retry=patient)
```

- **Exact bytes and the Trusted Nodes List host**: `EbsiHttpClient.get_bytes(url)` returns a
  response body verbatim as a `BytesResponse(body, etag)` (no JSON parse, no cache, no text
  decoding), under the same host guard, redirects-off and retry rules as `get_json`. The
  body is read raw against a hard cap on the wire size **and** on the decoded size of a
  single `gzip` / `deflate` coding (any other coding is `HttpUnexpectedEncoding`); the body
  of a non-200 response is never read; and an `etag` you pass is sent as `If-None-Match`
  (a 304 comes back as `BytesResponse(None, etag)`, which means "re-use what you stored").
  `deadline_s` (up to a day) is a budget over the attempts, the sleeps and the body read; it
  is **not** a ceiling on the wait for one response's headers, which only `timeout_s` bounds,
  per socket operation, so run the call under your own timeout if you need a hard limit. The
  EBSI client is synchronous: there is no async twin.
  `for_tnl()` builds a client that allow-lists `tnl.ebsi.eu` **alone**, and
  `get_tnl_files()` fetches the four signed Trusted Nodes List documents through it. **The
  bytes are unauthenticated**: the helper verifies nothing, polls nothing, stores nothing
  and never fetches the pinned seal certificate; keep the bytes and the ETags yourself and
  hand the bytes to a verifier ([ADR-0009](https://github.com/luisgf/openvc/blob/main/docs/adr/ADR-0009-ebsi-core-api-v1-and-node-trust.md)
  D4). Since 1.40.0 the second document is `trusted-keys.p7s`, the seal, and no longer
  `trusted-keys.json.sig`, which EBSI has retired: an ETag you stored under the old name is
  refused (`HttpError`), so drop it.

<!-- docs: no-run -->
```python
from openvc_ebsi.http import get_tnl_files

files = get_tnl_files()                      # four GETs to https://tnl.ebsi.eu/, nothing verified
# ... verify files["tnl.json"].body against files["tnl.json.sig"].body, keep them, then
# on the next refresh ask only for what changed:
etags = {name: r.etag for name, r in files.items() if r.etag}
files = get_tnl_files(etags=etags)           # a 304 is BytesResponse(None, <the etag sent>)
```

- **Version drift, contained**: every EBSI API version specific lives behind
  one adapter in `openvc_ebsi.versioning` and the two TIR lanes share one walk, so
  the origin pin and the caps are written once; the trust logic never sees wire
  formats. Conformance is pinned by recorded fixtures for both lanes: the pilot
  (`tests/fixtures/ebsi/`) and the Core API v1 (`tests/fixtures/ebsi/core-v1/`, two
  preprod nodes and the one-issuer production seed, with a hash manifest), plus three
  opt-in live checks, none of them part of the release gate. They need the network and
  a real clock; run them all with `OPENVC_EBSI_LIVE=1 pytest`, or let the
  scheduled workflow `live-ebsi.yml` run them as one job each, so a red job names its
  cause:
  - **legacy pilot** (`test_live_resolve`): one DID document from `api-pilot.ebsi.eu`,
    the host the recorded v5 fixtures come from.
  - **Core v1 preprod** (`tests/test_ebsi_live.py`): from the *verified* Trusted Nodes
    List, two healthy preprod nodes of different operators; one DID document and one
    issuer record read from each through the `"core-v1"` adapters; red if a read fails
    or the two parsed results differ. A node that does not answer is passed over.
  - **Trusted Nodes List watch** (same file): verifies the live list with the shipped
    seal certificates and floors and no stored state, and is red when the list is within 14
    days of its `expires` (a daily schedule, so the warning arrives within a day of that
    mark), when `tnl.json` or `trusted-keys.json` is at a version other than the one last
    seen, when the served `seal-cert.pem` is not a certificate openvc pins, or when the pin that
    made the served seal has 45 days left. A red run changes nothing by itself: a new version
    needs a test-only PR and new fixtures, a new certificate needs a release.

### Which node? Verifying the Trusted Nodes List

EBSI no longer publishes a host to call. A client picks a *node* from the **Trusted Nodes
List (TNL)** at `https://tnl.ebsi.eu`: a JSON document signed with OpenPGP by a threshold of
*custodians*, whose keys are in a second document that carries Europeum's **qualified electronic
seal**. `openvc_ebsi.nodes.verify_node_list` checks that chain **offline**, from the four files
exactly as served, and returns the nodes of **one** environment (`"pilot"`, `"preprod"` or
`"prod"`, the list's own names). It fetches nothing, reads no clock, opens no socket and
keeps nothing
([ADR-0009](https://github.com/luisgf/openvc/blob/main/docs/adr/ADR-0009-ebsi-core-api-v1-and-node-trust.md)).
It needs only `cryptography`, so it works without the `ebsi` extra.

<!-- docs: no-run -->
```python
from datetime import datetime, timezone

from openvc_ebsi.errors import NodeListError
from openvc_ebsi.http import EbsiHttpClient
from openvc_ebsi.nodes import verify_node_list

# the four files, byte for byte as tnl.ebsi.eu served them: do not decode, re-save or
# re-format them (a str is refused)
try:
    result = verify_node_list(
        tnl=tnl_bytes, tnl_sig=tnl_sig_bytes,
        keys=keys_bytes, keys_seal=keys_seal_bytes,       # trusted-keys.json, trusted-keys.p7s
        environment="prod",
        now=datetime.now(timezone.utc),            # required: the function reads no clock
        last_accepted_list=saved_list,             # Accepted(version, sha256), None on a first run
        last_accepted_keys=saved_keys,             # the same for trusted-keys.json
    )
except NodeListError:
    ...  # keep using the last list you accepted until its own `expires`, and alert

saved_list, saved_keys = result.accepted_list, result.accepted_keys   # persist once YOU accept
print(result.version, result.expires, [node.origin for node in result.nodes])
with EbsiHttpClient(allowed_hosts=set(result.hosts)) as http:   # lower-case hosts, ONE environment
    ...
```

A client built that way has no lifetime of its own: it keeps trusting that node set after the
list's `expires`. `openvc_ebsi.node_client.for_nodes` builds the client from the result instead,
binds it to `result.expires` with a clock you inject (a read at or after it is
`NodeListExpired`, before any socket), checks `GET /v1/alive`, and runs a registry walk on **one**
node from start to end, restarting it on the next node when that one fails (a 404 is one node's
answer, not a reason to move on). Rebuild it before `expires`: there is no grace and no refresh.
[EBSI node trust](EBSI-Node-Trust#keep-using-the-nodes-for_nodes) has the rules and the failure
table.

<!-- docs: no-run -->
```python
from openvc.proof.vc_jwt import VcJwtProofSuite
from openvc_ebsi.node_client import for_nodes
from openvc_ebsi.verify import verify_ebsi_badge

suite = VcJwtProofSuite(allow_es256k=True)       # a Core v1 root is signed ES256K
with for_nodes(result, clock=lambda: datetime.now(timezone.utc),
               decode_jwt=suite.peek_claims) as nodes:      # `result` from verify_node_list above
    badge = nodes.run(lambda session: verify_ebsi_badge(
        token, resolver=session.resolver, proof_suite=suite, trust_anchors={ROOT_TAO}))
```

The chain, in the order it is checked (a stage never reads bytes the previous one did not
authenticate):

1. the arguments and the size caps (the seal is capped at 16 KiB, `tnl.json.sig` at 4 KiB);
2. `trusted-keys.p7s` must be a valid seal over `trusted-keys.json`, made with one of the
   **pinned certificates** (`seal_anchors`), and that certificate must be inside its validity
   period at `now`; only then is `trusted-keys.json` parsed (its version is checked against the
   floor and your `last_accepted_keys`; `threshold` must be between 1 and the number of
   custodians);
3. each custodian's key block is read and its v4 fingerprint is **recomputed** and compared
   with the listed one (a duplicate custodian is refused, by fingerprint and by key);
4. `tnl.json.sig` must carry valid signatures by at least `threshold` **distinct custodian
   primary keys**; a signature is attributed to its signer by the *hashed*
   issuer-fingerprint subpacket only (the unhashed area is not covered by the signature, so
   anyone can edit it: it is walked for structure only and never used to identify the signer,
   and a malformed one, or a critical-bit subpacket in it, rejects the file), a signature by
   an unknown key or by a custodian's *subkey* is ignored, one invalid signature by an
   allowed key rejects the whole file, and the same custodian twice counts once;
5. only now is `tnl.json` parsed and checked by hand against the published schema (exactly
   five members; `version` / `keysVersion` integers of at least 1; `Z` timestamps;
   `expires` after `issued` and at most 90 days later; every node `url` a bare `https://`
   origin, ASCII, unique, starting with its environment's prefix; two-letter upper-case
   `country`; a non-empty `organisation` without leading or trailing whitespace), then the
   version against its floor and your `last_accepted_list`, `keysVersion` against the key
   list's own `version`, and the time rules.

**What it gives, and what it does not.**

- The list authenticates the **operator** of each node, not the **content** it serves: a
  dishonest listed node can still serve another key for a DID or a forged accreditation,
  and openvc will verify what it is given. The real root of the chain is one key, the one in
  the pinned seal certificate.
- **Persistence is yours.** `last_accepted_list` and `last_accepted_keys` are required
  arguments so the obligation is in the signature, but `None` ("first run") is always
  passable, so the function cannot tell an honest `None` from a convenient one. What bounds
  a caller that persists nothing is two version floors shipped in the wheel
  (`LIST_VERSION_FLOOR`, `KEYS_VERSION_FLOOR`), the optional `max_age`, and `min_threshold`
  (default **2**, the live value; pass `None` for no minimum, or a lower number for a key
  list whose threshold is 1). A floor can only reject, so it is raised to the newest
  version EBSI has published **at each openvc release**; one that falls behind only weakens
  the replay bound of a stateless caller.
- **The list expires, at most 90 days after it was issued.** `now` at or after `expires` is
  `NodeListExpired`; a client that outlives its list must re-verify (a list issued more than
  300 s in the future is `NodeListNotYetValid`). Keep fetching about every hour, with
  `If-None-Match`; that part is yours too.
- **The pin, and its expiry date.** `EUROPEUM_SEAL_ANCHORS` holds Europeum's seal certificate as
  served on 2026-12-23 (SHA-256
  `1E753EE0BE8AB9B09C78F5BB21D8277FA7119B6BF53482F61663261783DD5A2D`), valid until
  **2027-10-29T13:18:03Z**. From that instant a release that pins only this certificate verifies
  no list at all: one still sealed with it is `NodeListSealExpired`, and one sealed with its
  successor is `NodeListSignatureError`. Upgrade to a release that pins the successor, or pass it
  yourself in `seal_anchors` (below). Any one pin is enough, so both can be pinned ahead of the
  change. A client that `for_nodes` built before that instant keeps working until its list's own
  `expires`. Pin only a certificate you obtained and checked out of band, never one downloaded at
  run time.
  [EBSI node trust](EBSI-Node-Trust#getting-the-nodes) says what the shipped pin was checked
  against, and that one of Europeum's own pages prints another fingerprint.
- **What pinning leaves out.** The pin replaces the certification path, so openvc does not check
  whether the certificate was **revoked**, nor its CA, nor the EU Trusted Lists, nor that the seal
  is a *qualified* one. A time-stamp or a certificate inside the seal is not covered by the
  signature: it is skipped and never believed. Of the pinned certificate only the key is judged:
  RSA of 2048 to 8192 bits, not restricted to RSASSA-PSS, with an odd exponent of at least 3.
- **A narrow seal profile, on purpose.** `trusted-keys.p7s` must be detached CMS `SignedData` in
  DER at the CAdES baseline level B-B: one signer, SHA-256, RSA PKCS #1 v1.5, and the signed
  attributes content-type, message-digest, signing-time and signing-certificate-v2, once each.
  Anything else (another digest or algorithm, RSA-PSS, indefinite lengths, a second signer,
  content inside the seal) is `CmsError`. A signed attribute of another type is ignored. If
  Europeum changes the profile, strict clients fail closed until a release reads the new one.
- **A narrow OpenPGP profile, on purpose.** OpenPGP v4, ECDSA over NIST P-256, SHA-256,
  binary signatures, old-format packet headers. Anything else (another curve or hash, a
  v5/v6 packet, a new-format header, an armored `.sig`) is `OpenPgpError`. In a signature
  file, a signature without exactly one hashed creation-time subpacket, one carrying an
  expiration subpacket or an unknown critical hashed subpacket, and one with a critical-bit
  subpacket in its unhashed area are refused rather than ignored. In a key block, a
  revocation or an expiration subpacket is refused; a self-signature or subkey binding is
  otherwise not interpreted (not verified, and an unknown critical subpacket in one is not
  refused), because the key list's seal is what vouches for the custodian keys.
  GnuPG 2.5.24 agrees with the reader on the recorded chain, but this is not an equivalence:
  it also rejects a signature dated before its key was created and a custodian key whose
  self-signature lacks the signing flag, which the reader accepts. The cases are listed in
  [docs/audit/assurance.md](https://github.com/luisgf/openvc/blob/main/docs/audit/assurance.md)
  section 4.

Watch the date of the pins you run with, and add a successor of your own when you need one
before a release has it:

```python
from datetime import datetime, timezone

from openvc_ebsi.nodes import EUROPEUM_SEAL_ANCHORS, SealAnchor

last = max(EUROPEUM_SEAL_ANCHORS, key=lambda pin: pin.not_after)
assert last.sha256 == "1e753ee0be8ab9b09c78f5bb21d8277fa7119b6bf53482f61663261783dd5a2d"
assert last.not_after == datetime(2027, 10, 29, 13, 18, 3, tzinfo=timezone.utc)   # alert before

# verify_node_list(..., seal_anchors=(*EUROPEUM_SEAL_ANCHORS, SealAnchor.from_certificate(pem)))
```

The errors are all `openvc_ebsi.errors.NodeListError` (an `EbsiError`):

| Raised | When |
|---|---|
| `NodeListConfigError` | a bad argument: unknown environment, `now` missing, a `str` instead of bytes, a malformed `Accepted`, `SealAnchor`, floor, `max_age` or `min_threshold`, not exactly one of `keys_seal` and `keys_sig` |
| `NodeListMalformed` (`CmsError`, `OpenPgpError`) | a size cap, JSON or schema rule, a duplicate or mislisted custodian; `CmsError` for a seal outside the profile, `OpenPgpError` for anything outside the OpenPGP one |
| `NodeListSignatureError` | the key list is not sealed by a pinned certificate, or the seal is over other bytes; or a custodian's signature does not verify |
| `NodeListSealExpired` / `NodeListSealNotYetValid` | the seal is genuine, but the pinned certificate had expired at `now`, or starts more than 300 s after it. If your copy of the list is old, fetch it again first; if that does not help, upgrade or pin the successor |
| `NodeListThresholdError` | fewer distinct custodians signed than `threshold`, or `threshold` is below `min_threshold` |
| `NodeListRollback` | a version below its floor or your last accepted one, the same version with different bytes, or a `keysVersion` above the key list's version |
| `NodeListExpired` / `NodeListNotYetValid` / `NodeListStale` | `now` at or after `expires`; `issued` more than 300 s ahead; `issued` older than `max_age` |
| `NodeListEnvironmentMissing` | the verified list has no node for the requested environment |

**Key lists signed with OpenPGP (deprecated).** Until December 2026 an OpenPGP key, the *key-list
key*, signed `trusted-keys.json`. `verify_node_list` still takes such a signature, `keys_sig=` in
place of `keys_seal=`, for an archived chain or a list of your own. It works only with an explicit
`anchor=` (`Anchor.from_public_key_block(armored)`), emits a `DeprecationWarning`, and will be
removed at the next MAJOR release together with `Anchor` and `EUROPEUM_KEY_LIST_ANCHOR`, the
former default. The shipped floors still apply: to verify EBSI's own chain of October 2026 again
you also need `list_floor=4` and `keys_floor=1`. Nothing falls back from the seal to this lane.
