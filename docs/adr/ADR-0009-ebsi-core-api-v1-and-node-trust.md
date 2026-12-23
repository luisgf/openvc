# ADR-0009 — EBSI Core API v1, and how `openvc_ebsi` trusts a production node

**Status:** Accepted in part (2026-10-16) — direction C (D2: a pure, stateless verifier on
an ECDSA-only OpenPGP reader; it vendors an anchor, never the list), the ES256K opt-in
(open question 3) and, on 2026-10-19, the names and compatibility decision (open question 4:
`pilot` deprecated, `conformance` and `production` kept) are accepted. Open question 1 is
answered by the first. Open question 7 was answered on 2026-12-23, after Europeum replaced its
key-list key by a qualified electronic seal: the seal certificate is pinned (D9). Open
questions 2, 5, 6 and 8 stay open. This ADR ships no code and
changes nothing under `src/`; the ES256K opt-in it accepted was implemented afterwards, as #323
(v1.37.0), see D8, and the answer to question 4 as #325 (v1.37.0), see "Open questions".
**Implemented so far:** D1 (the origin allow-list, #318), D4's fetch half (#320), the
Core v1 adapters, the `legacy-pilot` name and the deprecation of `pilot` (D6 in part: #321,
#325 parts 1 to 3; part 3, the node-derived `preprod` and `prod` rows, landed after #324), D8 (#323) and,
in [#319](https://github.com/luisgf/openvc/issues/319) (merged as #334), D2 (the pure verifier
`openvc_ebsi.nodes.verify_node_list` over a minimal ECDSA-only OpenPGP reader) and D3's anchor
and two version floors (the list itself is not vendored). #319's decisions 1 to 4 were taken
as its stated defaults (P-256 and SHA-256 only; the pin justified by consistency across
Europeum's channels only; required `last_accepted_*` pairs; `min_threshold` default 2; the
extra reject rules), each listed under "Defaults pending maintainer confirmation" in the
CHANGELOG. D5 is implemented (#324: `node_client.for_nodes`, `EbsiHttpClient(valid_until=,
clock=)`, `NodeListExpired`; its acceptance and open question 5 stay with the maintainer), and
D7's text is written in `wiki/EBSI-Node-Trust.md`, threat-model R12 and the `nodes` /
`node_client` docstrings. D9 is implemented in
[#464](https://github.com/luisgf/openvc/issues/464).
**Date:** 2026-10-16 (revised the same day after review: D2, D3, D5 and the measured facts);
2026-12-23 (the qualified seal: a Context section, D9, and the dated notes that point to them)
**Context owner:** `openvc_ebsi.http`, `openvc_ebsi.versioning` (and
`openvc_ebsi.nodes`, `openvc_ebsi.node_client`)
**Milestone:** [Conformance & production readiness](https://github.com/luisgf/openvc/milestone/11)
— refs [#113](https://github.com/luisgf/openvc/issues/113)
**Extends:** ADR-0001 (HTTP client, host allow-list, TTL cache). **Applies:** the splitting
rule of ADR-0007 — attacker-controlled bytes that must be verified fail-closed are
openvc's; anything with a lifetime, a socket or a deployment policy is the consumer's.

## Summary

EBSI replaced nine per-service pilot APIs with one **EBSI Core API v1** and, in the same
move, stopped publishing a host to call. A client now picks a *node* from a **Trusted Nodes
List (TNL)**: a JSON document signed with OpenPGP. That moves the question #113 asked
("add the production hostname to the allow-list") to a different one: **what makes a
hostname trustworthy, and who decides?**

What the investigation found, in order of weight:

1. **The wire format barely moved; the trust model did.** The Core v1 read shapes for the
   DID document, issuer, attribute list and attribute match the v5 shapes openvc_ebsi
   parses today; the sampled bodies differ by one field the recorded v5 fixtures lack
   (`parentAttributeId`). The recorded v1 bodies parse through the existing `TirV5` /
   `DidRegistryV5` logic when fed from memory. What changed is the URL layout, a per-node
   host, the error `type`, and **where the host comes from**.
2. **The TNL is fully specified, and verifiable with what is already installed.** Every
   signing key and every signature in the chain is v4 OpenPGP ECDSA over NIST P-256 with
   SHA-256 (the only other key type, an ECDH encryption subkey on one custodian, never signs).
   A throwaway verifier (about 180 uncompressed lines, standard library plus
   `cryptography`'s ECDSA) accepted the real chain in 8 ms and rejected every tampered
   variant. No PGP library is needed.
3. **A signed list authenticates the operator, not the data.** EBSI registry responses are
   unsigned JSON served by whichever node you reach. The TNL narrows "any host on the
   internet" to "one of 45 approved nodes"; it does not make a dishonest node's DID
   document true. This is a residual risk the library cannot close and the ADR says so.
4. **Two measured facts stop the "just re-point" plan.** The TNL's `pilot` nodes behave as a
   different ledger from the legacy pilot (`did:ebsi:zZeKyEJf…`, the DID every recorded
   fixture uses, answers 404 on them), and the RootTAO accreditations served by prod and
   preprod are signed `ES256K`, which the JOSE allow-list rejects, so **recursive trust
   cannot verify a Core v1 root with a default suite**. The second was a maintainer
   decision, not an ADR decision, and it is taken: an explicit opt-in (D8, #323).

**Recommendation (details in D1–D8):** keep the explicit allow-list as the primitive
(Option A); add a **pure, stateless TNL verifier** to `openvc_ebsi` built on a hand-rolled,
ECDSA-only OpenPGP reader (Option C), vendoring **only the Europeum anchor and two version
floors, never the list** (rejecting B); defer a PGP-library extra (D) and reject pattern allow-lists (E);
leave fetch, refresh and persistence to the consumer, with an optional thin helper, and bind a
client built from a verified list to its `expires`; add
`DidRegistryCoreV1` / `TirCoreV1` adapters and a distinct `legacy-pilot` environment, and keep
the v5 lane until EBSI retires it. Eight open questions need the maintainer.

**Since December 2026 the key list is sealed, not signed with OpenPGP.** The text above and most
of the Context were written in October and are kept as they were. What changed is in "The
qualified seal, December 2026", and what was decided about it is D9.

## Context

Marking used below: **[doc]** = stated in EBSI's published documentation or specification
file; **[measured]** = observed on 2026-10-16, in the investigation or in the later re-check
round (both are listed in the appendix); **[inference]** = a reading, not a fact.

### What changed at EBSI

- **[doc] One API.** The hub's migration guide
  (<https://hub.ebsi.eu/api/migration-guide>, read 2026-10-16; its source is the public GitLab
  project `europeum/public/hub`, `website/docs/api/migration-guide.mdx`) maps nine
  separately versioned services to a single **EBSI Core API v1**, version `1.0.0`. The
  newest changelog entry, dated 2026-10-01, is the only one that mentions it and describes
  an update to the Core API v1 contract, so v1 probably existed earlier **[inference]**
  (`website/docs/api/changelog.mdx`; the published changelog page itself was not fetched).
  The published migration guide matches the repository source (spot check).
- **[doc] Machine-readable spec exists, and is public.** OpenAPI 3.1, `info.version` 1.0.0,
  licence field EUPL-1.2:
  <https://gitlab.com/europeum/public/hub/-/blob/main/website/api/core/openapi.yaml>
  (generated from `openapi.source.yaml` beside it; its `servers` list names pre-production
  only). It was read for the spec and nothing was copied. A copy hosted on hub.ebsi.eu was
  not looked for.
- **[doc] URL layout.** Base is `https://api-<env>.ebsi.<node operator's domain>/v1`
  (pilot, preprod) with the operator's own domain; paths lose the per-service version and
  the `trusted-` prefix. The reads openvc_ebsi uses:

  | openvc_ebsi call | Legacy pilot (v5) | Core API v1 (under `/v1`) |
  |---|---|---|
  | DID document by DID | `/did-registry/v5/identifiers/{did}` | `/did-registry/identifiers/{did}` (+ `contractAddress`, `valid-at`) |
  | Issuer record | `/trusted-issuers-registry/v5/issuers/{did}` | `/issuers-registry/issuers/{did}` |
  | Attribute list (the `attributes` link in the issuer body) | `…/issuers/{did}/attributes` | same suffix under `/issuers-registry` |
  | Attribute (the `href` of each list item; latest revision) | `…/attributes/{id}` | same suffix under `/issuers-registry` |
  | Not used today | `…/attributes/{id}/revisions[/{rev}]`, `/issuers` list | same suffixes; plus `/alive`, `/<registry>/details` |

  `TirV5.parse_issuer` never builds a `/revisions` path; it follows each item's `href`.
- **[doc] Behaviour changes that touch a reader.**
  - `self` and `links` URLs now carry `/v1/` and no per-service version. **[measured]** they
    also carry the *answering node's own host*, not a canonical one (11 responses, 8 hosts).
  - `page[after]` stays a 1-based page number; `page[size]` is capped at 50.
  - `contractAddress` now really selects a registry instance (the pilot ignored it). Omitted,
    the environment default is used; a wrong one is `400 Invalid Contract Address`.
  - DID content negotiation is kept: only an `Accept` of exactly `application/did+json`
    returns the `@context`-free form; anything else acceptable, `*/*` included, returns
    `application/did+ld+json`; an unsatisfiable `Accept` is 406. **[measured]** the client's
    existing `Accept` (ADR-0001 D10) got `application/did+ld+json` and no 406 on every v1
    read, so D10 holds unchanged.
  - Errors are RFC 9457 Problem Details with a stable `type` of the form
    `urn:ebsi:problems:<slug>`, replacing `about:blank`; callers should match on `type`, not
    `title` or `detail`. **[measured]** `urn:ebsi:problems:identifier-not-found` on a 404.
    405 and 406 are documented on every path.
  - Rate limit: 20 requests per second per client IP (`website/docs/api/rate-limit.mdx`).
    `GET /v1/alive` returns `{"health_global":1}` (200) or `{"health_global":0}` (503) and is
    cached by the node for up to five minutes.
- **[doc] Environments** are `pilot`, `preprod`, `prod`. The nine old APIs are listed on the
  hub as legacy, "available on the Pilot environment only". No retirement date appears in
  the migration guide, the API index or the changelog.
- **[measured, re-check round] The other endpoints.** Three things first reported only in
  the task brief were re-checked with ten more requests (appendix, "Re-check round").
  - `api.ebsi.eu`, the `production` entry of `EBSI_HOSTS`, offers no endpoint a verifying
    client can use today. The name resolves to four AWS addresses; two did not accept a
    connection in about 3 s and 6 s, and the one that answered presented a certificate for a
    `*.…eu-west-3.cs.amazonlightsail.com` wildcard that does not cover `api.ebsi.eu`, so
    verification stops at the handshake (curl exit 60) and no HTTP response was obtained. The
    brief's "self-signed" was **not** observed. A reviewer's separate run the same day saw a
    different message (an unknown issuer) and a client-certificate request in the handshake,
    which this run did not reproduce; the four addresses may not be identical backends
    **[inference]**. Whether any address serves a certificate valid for the name is not
    established.
  - `api-conformance.ebsi.eu` resolves (0.05 s), but no TCP connection completed within 12 s
    (curl exit 28).
  - The ebsi.eu home page carries an announcement bar for the **EBSI Ecosystem Roadshow &
    Business Launch** in Bucharest on 22 October 2026, linking to an events page on ebsi.eu.
    It is the organiser's own page; the earlier web search found no second source, and it
    announces an event, not that a production API goes live.

  No SLA, pricing or onboarding document has been found. For the earlier state see #113's
  2026-07 comments.

### What the Trusted Nodes List is

Sources: the public repository <https://gitlab.com/europeum/public/trusted-nodes-list> (README,
`public/`), the files served at <https://tnl.ebsi.eu>, and the hub's build-time loader
`website/scripts/tnl.mjs` (JavaScript, `openpgp` npm library; read, not copied).

**[measured] The loader is not a shape oracle.** As read on 2026-10-16 (its last commit is
2026-10-01) it types each environment item as a plain URL string and calls
`node.startsWith(prefix)`, whereas the README schema and the live version 4 list (built
2026-10-06) use `{url, country, organisation}` objects. By its code, that script would reject
the live list at the schema step. This ADR follows the README schema and the served bytes, and
treats the loader as a cross-check of the *signature rules* only; the mismatch is a drift to
watch (below).

```text
Europeum key-list key  (pinned out of band; the only thing a verifier trusts up front)
      | signs trusted-keys.json.sig            (covers the 1811 bytes of trusted-keys.json)
      v
trusted-keys.json      (version, threshold, custodian public keys)
      | the custodians sign tnl.json.sig       (covers the 7068 bytes of tnl.json)
      v
tnl.json               (version, keysVersion, issued, expires, nodes per environment)
```

Publisher rules **[doc]** (README "Verify the list"): a signature counts only if it is valid,
by an allowed key identified by its *primary* fingerprint, ECDSA with SHA-256/384/512, over
a binary document; any invalid signature rejects the file; unknown signers are ignored; a key
signing twice counts once; at least `threshold` distinct custodians are needed. The list must
validate against a published JSON Schema, `expires` must be in the future and at most 90 days
after `issued`, `issued` may not be in the future (5 minutes of skew), `keysVersion` must not
exceed the key list's `version`, `version` must exceed the last accepted one (equal only if the bytes are identical), and every node
URL must be a bare `https://` origin (no path, port or credentials) that starts with its
environment's prefix (`https://api-pilot.ebsi.`, `https://api-preprod.ebsi.`,
`https://api.ebsi.`) and appears once. Fail closed; keep the last accepted list until its own
`expires`; refresh about hourly with `If-None-Match`. Never download the pinned key at runtime.
The README says the key-list key is a stopgap until Europeum's qualified electronic seal
replaces it, at which point "only Steps 1 and 3 change".

**[measured] The live chain, 2026-10-16:**

| Artifact | Facts |
|---|---|
| `tnl.json` | version 4, `keysVersion` 1, issued 2026-10-06T13:33:18Z, expires 2027-01-04T13:33:18Z (exactly 90.0 days); pilot 23, preprod 12, prod 10 nodes (45 URLs, none under `*.ebsi.eu`); 27 distinct operator domains; 4 operators appear in all three environments, 1 in prod only |
| `tnl.json.sig` | two v4 signature packets, type 0x00 (binary), ECDSA / SHA-256, created 2026-10-06T13:36:43Z and 13:40:05Z, by the two custodians' primary keys |
| `trusted-keys.json` | version 1, `threshold` 2, two custodians: unanimity, no redundancy |
| custodian keys | v4, ECDSA over NIST P-256; created 2026-09-27 and 2026-09-30; primaries carry certify+sign; one block also has an ECDSA authentication subkey and an ECDH subkey (ignored); user IDs are named-person identities at a europeum.eu address (not reproduced here) |
| `trusted-keys.json.sig` | one v4 binary signature, ECDSA / SHA-256, created 2026-09-30T09:21:20Z, by the key-list key |
| `keylist-key.asc` | v4 ECDSA P-256, created 2026-09-30T09:13:54Z, fingerprint `ACCC82E5FC8902F114929481747CB65CFB7574F9`; the hub repo pins the same bytes and fingerprint |
| Expiry and rotation signals | **none inside OpenPGP**: no key-expiration or signature-expiration subpacket on any key or signature (the hashed subpacket types present are 2, 11, 20, 21, 22, 23, 27, 30, 33 and 34; neither 3 nor 9 occurs, checked again in the fix round across every self-signature). Rotation is visible only as a new `trusted-keys.json` `version`; a change of the key-list key is out of band |
| Headers on the TNL | `cache-control: public, max-age=300, must-revalidate`, `etag`, `vary: Origin`, `application/pgp-signature` for `.sig` |

Every file served by `tnl.ebsi.eu` was byte-identical to the copy in the GitLab repository
(`cmp`). That shows the publisher is consistent across two channels; both are Europeum's, so it
is not independent authentication of the pin.

**[measured] Verification with standard-library parsing plus `cryptography`.** A scratch script
(not committed) parsed the packet framing (old-format headers, tags 2, 6, 13 and 14, v4
signature and key bodies, MPIs, subpackets), recomputed each custodian's v4 fingerprint
from its key material (all matched the listed ones), reproduced the signed digest per
RFC 4880 section 5.2.4, and verified with `ec.ECDSA` on the SEC1 point. Result: the pinned key
verified `trusted-keys.json.sig`; both custodians verified `tnl.json.sig`; 2 of 2 meets the
threshold; **accepted, 7.9 ms wall time**. Negative controls, all rejected: a changed host name
in `tnl.json`, one flipped bit, an appended newline, one flipped bit inside a signature's `s`
MPI (rejected by ECDSA itself, past the 16-bit hash-prefix check), a signature checked against
the wrong key, `tnl.json.sig` offered for `trusted-keys.json`, and only one of two signatures
(below threshold). The same signature twice counts as one signer. Editing the *unhashed*
issuer key ID changed nothing, because the script identifies the signer only from the hashed
issuer-fingerprint subpacket (type 33) and never from the attacker-editable unhashed area.
The parsing and verifying functions measured 142 + 41 lines, uncompressed, with comments and
diagnostics; a production version of the narrow profile below is estimated at 150 to 250
lines, plus tests **[inference]**.

### The qualified seal, December 2026

**[measured]** on 2026-12-23 unless marked otherwise. This section replaces the first link of the
chain described above; the rest of that description still holds.

**What the publisher changed.** `trusted-keys.json` carries Europeum's qualified electronic seal,
`trusted-keys.p7s`, in place of the OpenPGP signature. `trusted-keys.json.sig` and
`keylist-key.asc` answer 404, and `seal-cert.pem` is new. The custodians still sign `tnl.json`
with OpenPGP.

| Document | Published | Facts |
|---|---|---|
| key list version 1 | 2026-09-30 | the only one signed with OpenPGP |
| key list version 2 | 2026-12-14 | the same two custodians, sealed |
| key list version 3 | 2026-12-15 | a third custodian, `threshold` still 2, sealed |
| `tnl.json` version 5 | 2026-12-17 | `keysVersion` 3, expires 2027-03-17T13:03:22Z; 23 pilot, 13 preprod and 11 prod nodes (47, none under `*.ebsi.eu`); signed by the two custodians of version 1 |

**It broke openvc 1.39.0 twice, independently.** There was no signature file left to check, and
the third custodian's key block has two empty lines after its BEGIN line, where the armor reader
accepted exactly one. Adding the seal alone would have left the list refused. Both failures were
closed (typed errors, no list returned), and the daily watch has been red since 2026-12-15.

**The seal, exactly.**

| Part | Value |
|---|---|
| Container | CMS `SignedData` version 1 (RFC 5652), DER throughout, 2812 bytes |
| Content | detached: content type id-data, no content |
| Level | CAdES baseline **B-B** (ETSI EN 319 122-1): no time-stamp and no other unsigned attribute, no revocation data |
| Signer | one, named by issuer and serial number; one embedded certificate |
| Algorithms | SHA-256; `rsaEncryption` with NULL parameters, that is RSA PKCS #1 v1.5 (PSS does not verify); a 4096-bit key |
| Signed attributes | content-type, signing-time (2026-12-15T14:18:28Z), message-digest, S/MIME Capabilities, signing-certificate-v2 (the SHA-256 of the certificate) |

The seal over key list version 2 has the same profile and was made with the same certificate.
OpenSSL 3.5.9 and 4.1.0 accept both, with and without `-cades`.

**The certificate** (`seal-cert.pem`, and the one inside the seal): subject EUROPEUM BIPO,
`organizationIdentifier` `VATBE-1011199165`; issuer `GlobalSign GCC E45 Qualified QSCD Signing CA
2020`; serial `57DB01CBFCAA64EE629D135E`; key usage contentCommitment only; valid from
2026-10-28T13:18:03Z to **2027-10-29T13:18:03Z**; SHA-256
`1E753EE0BE8AB9B09C78F5BB21D8277FA7119B6BF53482F61663261783DD5A2D`.

**How the publisher says to check it [doc].** The README pins the certificate: check the seal with
that certificate as the only trust anchor, then require the signer to be that certificate. It
says never to download it automatically at runtime, that revocation is not checked, and that
Europeum will publish a new certificate before this one expires, until which "verification fails
closed". Europeum's JavaScript library (`@europeum-ebsi/trusted-nodes-list` 1.0.0-rc.3, read, not
copied) does the same with a *list* of pinned certificates.

**What the fingerprint was checked against.**

- *Europeum's channels agree, with one exception.* The served file, the repository's copy, the
  hub's guide (2026-12-21), the library's pin and the hash signed inside both seals agree. **The
  README of the list's repository prints another fingerprint**
  (`D3CF33FBEF19B1F3825C73457E4573952A39AFF5C434CB4502CA1BC49A7DABD6`, commit `3f71f50b`), which
  is the SHA-256 of nothing Europeum serves. Every other value it prints for the certificate is
  right. A mistake in the README is the likely reason **[inference]**; until Europeum corrects
  or explains it, that README is not evidence for the pin.
- *Evidence that is not Europeum's.* The EU List of Trusted Lists (sequence 400) leads to the
  Belgian list (sequence 85), which lists the issuing CA as a granted CA/QC service; that CA's
  key verifies the certificate, and its CRL of 2026-12-22 does not list the serial number. This
  is a check by hand on one day, not something the library does.

**The sealed document names no environment and no purpose.** `tnl-test.ebsi.eu`, a test host of the
publisher, served the same bytes as production. If the same certificate ever seals a key list
meant for testing, that file will be a valid key list for production too, and only the version
rules would stand in its way.

### What `openvc_ebsi` does today

- `EBSI_HOSTS` maps `pilot -> api-pilot.ebsi.eu`, `conformance -> api-conformance.ebsi.eu`,
  `production -> api.ebsi.eu`; `for_ebsi(env)` seeds an https-only allow-list from it, and the
  wiki (`Trust.md`) and `tests/test_ebsi_verifier.py` pin those names.
- The guard matches the **host name only** (no port, no address check); the TIR adapter
  compensates by pinning `attributes`, each `href` and `links.next` to the listing's exact
  `scheme://host:port` (`_origin`, #172, #253). Redirects are off. A registry walk therefore
  cannot leave its node, and nothing in it needs changing for Core v1.
- Adapters live behind `versioning.py`: `DidRegistryV5`, `TirV4`, `TirV5`.
- The accreditation JWTs inside TIR records are read two ways: `peek_claims` (no signature
  check) in single-level mode, and `VcJwtProofSuite.verify` per hop in recursive mode
  (`trust_anchors=`).
- The weekly smoke (`live-ebsi.yml`, `OPENVC_EBSI_LIVE=1`, `test_live_resolve`) resolves a DID
  document, by default `did:ebsi:zZeKyEJf…` through `for_ebsi("pilot")`, i.e. on
  `api-pilot.ebsi.eu`; the environment and DID can be overridden by two environment
  variables. It does not read the TIR.

### What a probe of the live Core API showed

25 GET requests, the whole budget of the first round (a later ten-request re-check round is cited where it matters); the complete lists are in the appendix. TLS verification
passed on all of them, no redirects were followed, no credentials were sent, nothing was
written.

| Question | Result **[measured]** |
|---|---|
| Which environments serve `/v1`? | Pilot (2 of 23 nodes tried), preprod (3 of 12), prod (4 of 10): every node tried answered `/v1` reads |
| Is the TNL `pilot` the legacy pilot? | **Evidently not.** `GET /v1/did-registry/identifiers/did:ebsi:zZeKyEJfUTGwajhNyNX928z` is a 404 `urn:ebsi:problems:identifier-not-found` on both pilot nodes tried, and one of them lists `total: 2` identifiers; the legacy host `api-pilot.ebsi.eu` still answers 200 for that DID on `/did-registry/v5/…` |
| What does each environment hold? | Preprod: 244 issuers, DID documents with real keys (a `secp256k1` and a `P-256` key). Prod: **one** issuer, `did:ebsi:z262SoSjWAqmXpaGmzqGnJoc`, whose DID document has an **empty `verificationMethod`** |
| Are nodes consistent? | The first-page issuer list was identical on 4 of 4 prod and 3 of 3 preprod nodes once each node's own host name was normalised |
| Shapes vs v5 | Issuer `{attributes, did, hasAttributes}`, attribute page `{items[{id, href}], links, pageSize, self, total}` with `links.next` pointing at the same page on the last page (the existing `seen` guard covers it), attribute `{attribute{body, hash, issuerType, parentAttributeId, rootTao, tao}, did}`. Fed from memory through the **unmodified** `DidEbsiResolver` + `TirV5` with the v1 URLs, the prod issuer produced a correct `IssuerRecord` (RootTAO, `VerifiableAuthorisationForTrustChain`) and the DID document parsed |
| `id` vs `hash` | The list item `id` differs from `attribute.hash` in both v1 attributes sampled (prod and preprod). The adapter must not assume they are equal |
| Algorithm of the roots | Both the prod and the preprod RootTAO accreditation JWTs are `alg: ES256K`. `VcJwtProofSuite.verify` on the preprod one raised `UnsupportedAlgorithm: algorithm 'ES256K' is not permitted` |
| Hosts inside accreditations | `credentialSchema.id` names `api-prod.ebsi.eu` (prod) and `api-test.ebsi.eu` (preprod): hosts in **no** TNL environment. openvc does not follow them today |
| Cache validators | None on any node response (no `Cache-Control`, `ETag`, `Last-Modified`), so ADR-0001 D1 and D2 still hold. Only the TNL and the docs site send them |
| Latency | Mostly 0.13 to 0.4 s; outliers of 6.5 s (the first request to one prod node) and 3.4 s (a prod issuer read). The 6.5 s case is not attributable to that node: a reviewer's re-run saw 6.4 to 6.5 s on first contact with three hosts (`tnl.ebsi.eu`, `hub.ebsi.eu`, `api.ebsi.edelivery.lt`) while DNS took 0.04 to 0.2 s, and the ten-request re-check round saw none (first contact 0.14 to 0.34 s, repeat requests on the open connection 0.04 to 0.07 s). A name with several addresses can also cost seconds when the first address does not answer (seen on `api.ebsi.eu`), so a first-connection effect of the measuring environment is as likely as a slow node. ADR-0001 D5's 10 s timeout stays right |
| Failover hazards | `api.ebsi.stsisp.ro` answers curl's default User-Agent with a 403, for `Accept: application/json` and for `*/*` alike: an HTML page titled "Web Application Firewall" (35 059 bytes, `text/html`), not Problem Details. The same URL answers `openvc-core/1.35.1` with 200 JSON. **[measured]** A node's front can refuse a client on its User-Agent, so a 403 is a reason to fail over, not to abort, and its body must not be parsed as `urn:ebsi:problems:*`. (`EbsiHttpClient` sends `openvc-core/<version>` by default; the hazard reaches a consumer that overrides `user_agent`.) Two hosts under one operator (`edelivery.lt`, prod and preprod) set a `SRV_ID` cookie, i.e. a load balancer sits behind that host name |

## Decision drivers

From `CLAUDE.md` and the earlier ADRs; each option is judged against them.

1. **EBSI stays read-only.** Nothing here may add a write path.
2. **SSRF guards stay.** https-only, an allow-list on every request including links and
   redirects. Whatever builds the allow-list becomes part of the trust root.
3. **No state, no transport (ADR-0007).** Replay protection needs state; the obligation must
   appear in a signature, not in prose.
4. **Version specifics live behind adapters.** No `if version ==` ladders; a new API
   version is a new adapter plus a golden fixture.
5. **Dependency-light.** Core is `cryptography` + `pyjwt`; CBOR/COSE is already hand-rolled;
   anything heavier sits behind an extra.
6. **Fail closed, and golden fixtures are the drift alarm.** Conformance is pinned by
   recorded real vectors, not synthetic shapes.
7. **Do not widen the JOSE algorithm allow-list casually.**
8. **Public API stability.** `EBSI_HOSTS` / `for_ebsi` names are documented; breaking them is
   2.0 work (#74).

## Options considered

### A — Caller-supplied explicit allow-list (today), plus documentation and a helper

`EbsiHttpClient(allowed_hosts=…)` stays the primitive. Add a recipe for choosing nodes
(the README's `gpg` procedure, or `openpgp` in the consumer's own stack) and, optionally, a
helper that turns a list of origins into a client.

- *Security:* the trust decision stays with the operator, who is best placed to make it.
  No new parser in openvc.
- *Cost:* every integrator re-implements the verification, or skips it and pastes hostnames
  from a web page; nothing stops them from pasting `api.ebsi.<anything>`. The TNL's
  protections (threshold, expiry, rollback) are then only as good as each integrator.
- *Verdict:* necessary, not sufficient. It is the primitive the other options feed.

### B — A node snapshot vendored in the package, refreshed per release

- *Security:* trusts the wheel (PyPI) for a security-relevant list, with no signature check at
  use, unless the signatures are verified too, which is Option C with extra steps.
- *Cost:* the list **expires in at most 90 days** (this one on 2027-01-04). openvc releases on
  no fixed cadence, so a release older than 90 days ships an expired list; strict expiry makes
  the plugin fail closed for every user who has not upgraded, and lax expiry reintroduces the
  stale-list attack. Nodes join and leave; a pinned snapshot is wrong the day after release.
- *Verdict:* **rejected.** The only parts worth vendoring are things that do not expire (the
  anchor, version floors; D3).

### C — Runtime fetch of the list with signature verification, hand-rolled minimal OpenPGP

- *Security:* the chain is verified from a pinned anchor on every acceptance; the server,
  DNS and network path are untrusted (the publisher's own advice). Zero new dependencies:
  `cryptography` is already core.
- *Parser surface, honestly:* the narrow profile is v4 only; packet tags 2, 6, 13 and 14
  only; public-key algorithm 19 (ECDSA) only; curves P-256/P-384/P-521; hash algorithms
  SHA-256/384/512; signature type 0x00; no partial lengths; every length bounded; any other
  construct is a typed error. Bytes parsed *before* any authentication are just the two
  detached-signature files (a few hundred bytes each; cap them at 4 KiB). The custodian key
  blocks are parsed only after `trusted-keys.json` has verified against the pinned key, so
  they are authenticated bytes. This is smaller than the CBOR/COSE the project already
  hand-rolls, and it can be fuzzed with the existing hostile-input harness.
- *Deliberately not done* (and what each omission costs): self-signature and binding checks,
  user IDs, subkeys, trust models, key expiry and revocation inside the key block, text
  signatures, v5/v6 packets. The reference JavaScript verifier uses a full OpenPGP library
  and presumably honours an expiry or revocation packet inside a custodian block; a minimal
  reader would ignore it **[inference]**. The TNL protocol's own revocation path is a new
  `trusted-keys.json`, and none of the current blocks carries such a packet, so the gap
  should not matter in practice; a cheap rule closes it anyway: **reject** any key block
  that contains a revocation-type signature or a key-expiration subpacket, rather than
  ignoring it.
- *Verdict:* the target.

### D — The same, with an optional extra on a PGP library

Candidates, from PyPI metadata read 2026-10-16 (no code audit):

| Package | Latest (upload) | Licence | Note |
|---|---|---|---|
| PGPy | 0.6.0 (2022-11-24) | BSD-3-Clause | Beta; no release in nearly four years; forks `pgpy13` 0.6.1rc1 (2025-03) and `pgpy-dtc` 0.1.1 (2024-12, EUPL-1.2, alpha) exist, the first with the stated aim of Python 3.13 compatibility |
| pysequoia | 0.1.35 (2026-08-30) | Apache-2.0 | Beta; active; native Rust extension over Sequoia-PGP |
| python-gnupg | 0.5.7 (2026-09-29) | BSD | Wraps the system `gpg` binary through subprocesses; needs GnuPG 2.2+ on the host; stateful keyrings |

- *Benefit:* tolerance to an OpenPGP profile change (v6 keys, new algorithms).
- *Cost:* the whole OpenPGP universe becomes attack surface to verify three ECDSA signatures;
  a native wheel or a system binary becomes a deployment requirement; the one pure-Python
  option is stale. The publisher already fixes the profile in prose and in its own code
  (ECDSA, three hashes, binary), so a profile change would be announced and would also change
  the anchor step.
- *Verdict:* **defer.** Revisit if EBSI changes the profile, or if Europeum's qualified-seal
  step (open question 7) needs a library anyway.

### E — A pattern allow-list such as `api.ebsi.*`

- *Why it is tempting:* every node name starts `api.ebsi.` (prod), `api-pilot.ebsi.` or
  `api-preprod.ebsi.`, which is what the publisher's own content rules check.
- *Why it fails:* the part after `ebsi.` is whatever domain the operator owns, so the pattern
  authenticates nothing. `api.ebsi.attacker.example` needs only a domain the attacker
  controls, a public certificate for it (domain validation), and a registry response; the
  allow-list would admit it. A suffix rule fails the other way: **none of the 45 node hosts
  is under `ebsi.eu`**, and the 27 operator domains include second-level and
  third-party zones (`gov.ro`, `node1.nask.pl`, and one pilot node under
  `trafficmanager.net`, a shared cloud zone with a different takeover profile from an
  operator-owned domain; **[inference]**, not tested).
- *Verdict:* **rejected.** The prefix check is useful only *after* a list has been
  authenticated, where the publisher uses it so that a node cannot pose as another
  environment (D2 keeps it for that reason).

### At a glance

| Option | What authenticates the node set | New code in openvc | New dependency | Expiry hazard | Verdict |
|---|---|---|---|---|---|
| A explicit allow-list | the operator's own decision | none (docs, optional helper) | none | none | primitive, keep |
| B vendored snapshot | the wheel | small | none | **ships expired within 90 days** | rejected |
| C fetch + minimal OpenPGP | pinned anchor, custodian threshold | one pure function, ~150-250 lines | none | handled (typed error) | **target** |
| D fetch + PGP library | the same | less parser, more glue | one heavy extra | handled | defer |
| E pattern | nothing | tiny | none | none | rejected |

## Decision

Proposed; each item stands or falls separately so the maintainer can take part of it.

**D1 — Keep A as the primitive, and tighten it later.** `EbsiHttpClient` keeps taking an
explicit set of hosts; everything else in this ADR produces such a set. Document the recipe for
integrators who want to do the verification elsewhere. A follow-up should make the guard
match the origin (host and port 443), because the TNL guarantees bare `https://host` URLs.

**D2 — A pure, stateless TNL verifier in `openvc_ebsi`, not in core.** Bytes in, frozen
result out, no I/O. By ADR-0007's rule the verification of attacker-influenced bytes is
openvc's; fetching, refreshing and persisting are the consumer's. The inputs are the four
byte strings, the pinned anchor, an injected `now`, the environment wanted, and **required
keyword arguments for what must persist**: `last_accepted_list` and `last_accepted_keys`,
each an `Accepted(version, sha256)` pair or `None`. A pair rather than a bare integer,
because the publisher's rule is "`version` higher than the last accepted, equal only if the
file is byte-identical": higher passes; equal with the same SHA-256 passes (an hourly
re-verify of the list already held); equal with different bytes, and lower, raise a rollback
error. `None` means "first run: nothing to compare", and a caller can always pass it, so the
signature makes the choice visible but cannot make it honest (open question 6). What bounds a
stateless caller is the two shipped floors (D3) and two optional parameters: `max_age`
(reject a list whose `issued` is older than `now - max_age`; **off by default**, because the
publisher's reissue cadence is not published: versions 3 and 4 were built a day apart, yet a
list is valid for 90 days, so a short `max_age` can reject a legitimate list) and
`min_threshold` (reject a key list below it; the live value is 2, the README's own example
uses 1, so its default is a maintainer decision). The output carries the version, `issued`,
`expires`, and the nodes of the **one** requested environment as validated origins. A node set
and every client built from it are bound to that environment, never a union: the three
environments are different ledgers (Context), and a pilot host answering a prod resolution is
the mix-up the publisher's prefix rule exists to stop. It lives in `openvc_ebsi` because only
EBSI uses it and the dependency rule forbids core importing upward; it adds no dependency. It
enforces the publisher's rules exactly as listed in the context, and additionally:

- authenticates before it parses: a signature file is read under a size cap, the key list is
  parsed only after the pinned key has verified it, and `tnl.json` only after the threshold
  is met;
- validates the published JSON Schema **by hand**, without the `jsonschema` extra (a bounded
  explicit check, not a library): exactly the five top-level keys; `environments` with one to
  three of `pilot`/`preprod`/`prod` and nothing else; each environment a non-empty list of
  nodes with exactly `url`, `country` and `organisation`; `version` and `keysVersion`
  integers of at least 1 (a JSON boolean is not an integer); `issued` and `expires` matching
  the `Z` timestamp pattern and parsing as such; `url` matching `^https://[a-z0-9.-]+$`;
  `country` matching `^[A-Z]{2}$`; `organisation` 1 to 200 characters with no leading or
  trailing whitespace. Two Python traps for the implementer: match with `fullmatch` and ASCII
  classes (`$` accepts a trailing newline, `\d` accepts other scripts' digits). The README
  prints the schema, so a publisher change to it is visible there, and the real list is a
  fixture;
- refuses duplicate or non-ASCII hosts, and any URL that is not a bare origin (consistent
  with the ASCII-only host policy, v1.31.2);
- applies rollback protection to the **key list as well as the node list**, with the same
  pair rule against `trusted-keys.json`'s own `version`. `trusted-keys.json` carries no
  expiry (no expiration subpacket anywhere in its chain), so a stale, validly signed key list
  from before a custodian rotation could otherwise be replayed together with an old,
  compromised custodian key. The check reads the key list's own `version`, which the key-list
  key signs, never the node list's `keysVersion`, which the custodians sign and a holder of
  retired custodian keys can set freely **[inference; the README rolls back only
  `tnl.json`]**;
- treats a custodian key block containing a revocation signature or a key-expiration
  subpacket as invalid (Option C, last bullet);
- raises typed errors under `EbsiError` (signature, threshold, expiry, not-yet-valid, rollback,
  malformed, environment-missing) and never returns a partially verified list.

**D3 — Vendor the anchor and two version floors, never the list.** The wheel carries the
key-list key's public point and its v4 fingerprint (pinning the *key material*, not only the
SHA-1 fingerprint) and, optionally, two integer **floors**, raised at each release: the
minimum node-list `version` and the minimum key-list `version`. They do different jobs. The
list floor bounds replay of an old `tnl.json` that current custodians signed. The key-list
floor is the only bound on replay of an old `trusted-keys.json`, with its retired custodian
set, for a first-run or stateless caller, because neither the key list nor its signature
expires. It is checked against `trusted-keys.json`'s own `version` (authenticated by the
key-list key), never against `tnl.json`'s `keysVersion`, which the attacker would be signing.
Only key-list version 1 exists today, so that floor is 1 and its protection is latent until
the first rotation; the field exists so the first rotation can raise it. A floor gives a
stateless caller a rollback bound without any list to expire, and it can only reject, never
admit (so it must never exceed a version EBSI has really published). The anchor must be
overridable by the consumer: the README announces a change of the root (a qualified seal) and
it is out of band. The ceremony that makes the shipped pin trustworthy is a maintainer
decision (open question 2).

*Note, 2026-12-23:* the change of root happened, and with it the first rotation. The anchor the
wheel ships is now the seal certificate (D9), and the floors are 5 for the node list and 3 for the
key list. The replay they bound is no longer latent. `tnl.json` version 4 has not expired, and its
two signers are custodians in key list version 3 as well, so for a caller that stored nothing the
node-list floor is the only thing that refuses it.

**D4 — Fetching and refreshing: a thin, optional helper; persistence stays with the consumer.**
Two additions to `openvc_ebsi.http`: a bytes-returning GET (the signature files are binary;
`get_json` would reject them) with the same caps, deadline and host guard, and a helper that
fetches the four documents from `tnl.ebsi.eu` using a client allow-listing **that host alone**,
never the node set, so a poisoned node list cannot widen where the list itself is fetched.
It honours `ETag`/`If-None-Match` and the publisher's hourly guidance; it keeps nothing. A
deployment that wants a daemon, a database or a sidecar writes it.

**D5 — From verified nodes to a client bound to the list's lifetime, with single-node
walks.** A constructor takes the verified result and returns clients or resolvers per node,
for that result's one environment. **The result's `expires` travels into every client it
returns, with an injected `clock` (a required callable, as `now` is for the verifier): a
request at or after `expires` raises a typed `EbsiError` subclass (`NodeListExpired`) before
any socket is opened.** Without this the verifier's expiry check is a one-time gate, and a
long-lived service that verifies once and keeps its client would trust that node set
indefinitely. `EbsiHttpClient` today has a static, lower-cased host set and no clock
(`_guard_host` is the only gate), so the guard gains an optional `valid_until` and `clock`
pair, both or neither. A client built by hand from an explicit allow-list (D1) has no such
bound, and re-verifying is then entirely the consumer's job; the library offers no grace past
`expires`. Node choice is an injected policy (default: random among nodes that answer
`/v1/alive`), and failover happens **between** resolves and never inside a registry walk. The
existing `_origin` pin already refuses a walk that tries to leave its node; failover must
restart the walk on the next node. Treat transport errors, 429, 5xx and 403 as node failures
to fail over from (a 403 body may be a firewall page, not Problem Details); treat a 404 as
authoritative for that node only (open question 5).

**D6 — Core v1 adapters and an honest environment table** (names only; next section).

**D7 — Say what the TNL does not give.** In the wiki and the threat model: the list
authenticates the *operator*, not the *content*. A dishonest listed node can serve another key
for a DID and forged accreditations, and openvc would verify them. The mitigation that exists
is cross-node comparison of the trust-critical reads, which is a policy with a cost (twice the
requests against a 20 requests/second/IP limit); it belongs to the consumer, with a documented
helper at most. The chain's real root is the single key-list key: with it, an attacker can
substitute `trusted-keys.json` (custodians and threshold) and then sign any list; the
two-custodian threshold only protects against compromise of the custodians. (Since December
2026 that single root is the key of the pinned seal certificate, D9.)

**D8 — ES256K is an explicit opt-in on `VcJwtProofSuite`** (open question 3, decided by the
maintainer on 2026-10-16; implemented in #323, v1.37.0). The ADR did not decide it, and now
records the answer: `VcJwtProofSuite(allow_es256k=True)` verifies `alg: ES256K` (RFC 8812), as
`allow_pq=True` admits ML-DSA, and the default allow-list `{ES256, ES384, EdDSA, Ed25519}`
is unchanged. The opt-in is verification only, VC-JWT only (every other lane keeps refusing the
name), pinned to a secp256k1 key by openvc before PyJWT loads it, independent of `allow_pq`, and
not labelled experimental, because a real vector exists (the recorded RootTAO). Without the
keyword, single-level trust (which reads the accreditation without verifying its signature, the
registry being the trust anchor) works on Core v1 data and recursive trust (`trust_anchors=`)
fails closed on an `ES256K` root; with it, the preprod RootTAO verifies. On the prod seed a
chain cannot close either way, because the root's DID document carries no verification method.
One suite serves the leaf badge and the chain hops (no new parameter on `verify_ebsi_badge`),
so an opted-in suite also accepts an `ES256K`-signed leaf badge.

**D9 — The root of the chain is Europeum's seal certificate, pinned whole** (open question 7,
decided by the maintainer on 2026-12-23; implemented in
[#464](https://github.com/luisgf/openvc/issues/464)). Three roots were considered:

| Root | In favour | Against | Verdict |
|---|---|---|---|
| (a) The issuing CA, plus a required `organizationIdentifier` and the QC statements | survives a renewal by the same CA with no new release | trusts every certificate the CA issues to that identifier, for any purpose; the identifier is then all that separates Europeum from the CA's other customers; a change of CA breaks it; without a revocation check there is no way to stop trusting a lost key | rejected |
| (b) **The certificate itself** | what the publisher's instructions and its own library do; one key and no path building, so the least code | it expires on 2027-10-29, and every installed version fails closed then unless the successor is pinned | **taken** |
| (c) A chain to the EU Trusted Lists, through `openvc.trustlist` | qualified status and withdrawal come from the lists | needs the lists (a network or a store) and the `[trustlist]` extra; still needs the identity rule of (a); `openvc.trustlist` does not model the qualifier that tells a service for seals from one for signatures | rejected |

What was built:

- **Several pins, any of which is enough** (`seal_anchors`, 1 to 8 `SealAnchor` certificates; the
  default is `EUROPEUM_SEAL_ANCHORS`). A successor can therefore ship before the current
  certificate expires, and a caller can pass its own without waiting for a release.
- **The whole certificate is pinned**, not a name or a key hash. The copy inside the seal is never
  read. The certificate's validity period is enforced at the injected `now`: from 300 seconds
  before its start (the skew the publisher allows for `issued`) until its `notAfter`, strictly.
- **A pin that protects nothing is refused**: a key that is not RSA of 2048 to 8192 bits, one
  restricted to RSASSA-PSS, or an exponent that is even or below 3. With an exponent of 1 anyone
  can make a seal, and `cryptography` 45 to 49, which openvc supports, load such a key.
- **A CMS reader for exactly the measured profile** (`openvc_ebsi._cms`, private): DER only,
  SHA-256 and `rsaEncryption` only, one signer, detached. It checks the signature over the signed
  attributes with the pinned key first, and only then reads them: content-type, message-digest,
  signing-time and signing-certificate-v2, each required once. A time-stamp or another unsigned
  attribute is stepped over: it is not signed, so it is not believed.
- **Not checked, on purpose:** the certification path, revocation, the EU Trusted Lists and the
  certificate's extensions. The pin replaces them. The consequence to know is that a seal
  certificate revoked by its CA keeps verifying until a release drops the pin, the caller
  overrides it, or it expires.
- **Not `openvc.x5c`.** Its leaf rules are for certificates that sign JOSE objects. A seal
  certificate asserts contentCommitment and not digitalSignature, and must not pass for one.

**The OpenPGP key-list lane is deprecated, not removed** (the maintainer's second decision of the
same day). `keys_sig=` works only with an explicit `anchor=`, emits a `DeprecationWarning`, and
goes at the next MAJOR. There is no default anchor for it any more, and nothing falls back from
the seal to it: a missing or bad seal is an error. Key list version 1, the only one it can verify,
is below the default floor, so replaying the October chain takes four deliberate arguments.

**It ships in a MINOR, 1.40.0, as an exception to the versioning policy** (the maintainer's third
decision of the same day). The policy calls a default that changes a security decision MAJOR, and
`anchor=` goes from `EUROPEUM_KEY_LIST_ANCHOR` to `None` here. The exception has one reason: the old
default can no longer verify anything that EBSI serves. The alternative was to keep it, with a
`DeprecationWarning`, until 2.0.
The exception is recorded in `wiki/Versioning-and-Deprecation.md`, which keeps the rule itself.

### Security properties this gives, and does not

| Gives | Does not give |
|---|---|
| The node set comes from a list signed by a threshold of known custodians under a pinned anchor | Honesty of a listed node; authenticity of registry content |
| Fail-closed on any malformed, expired, not-yet-valid, rolled-back or under-signed list; a client built from a verified result stops at its `expires` (D5) | Revocation of a node between list versions (bounded by the refresh interval and the 90-day maximum, for clients built by D5; a hand-built allow-list has no bound but its integrator's) |
| Replay of the list and of the key list bounded by persisted `(version, sha256)` pairs, or by the two shipped floors when nothing is persisted | Protection for a stateless caller beyond the floors (and the optional `max_age`); an honest `last_accepted_*` value (a caller can always pass `None`) |
| Hosts constrained to ASCII bare origins, one per row, with the environment prefix as a sanity check | Defence against DNS or certificate compromise of one listed host name |
| Offline and deterministic: `now` is injected, nothing is fetched by the verifier | A defence if the root key is compromised or the pin is wrong (the seal certificate since D9, the key-list key before) |
| Zero new dependencies; the only bytes parsed before authentication are two small signature files | Anything about EBSI operators' availability or SLA (none published) |

## Where each design can be attacked

| Mechanism | Attack | Outcome | Mitigation in this proposal |
|---|---|---|---|
| Allow-list built from the list (C) | Forged list pointing at attacker hosts | Needs the key-list key or, today, both custodian keys; an attacker holding only retired custodian keys must also replay an old `trusted-keys.json` | Signature chain; rollback protection on both versions (persisted pairs, or the two floors) |
| Same | Stale list replayed to a stateless client | Old nodes trusted until that list's `expires` (at most 90 days) | Persisted pair, shipped list floor, optional `max_age`, strict `expires` |
| Same | Old `trusted-keys.json` replayed after a custodian rotation | Retired custodian keys (threshold many of them) sign a fresh `tnl.json` with a version above the list floor and a `keysVersion` of their choosing; a stateless caller accepts it. Latent today: only key-list version 1 exists | Key-list floor and persisted key-list pair (D3, D2); `min_threshold` covers only a replayed list with a lower threshold; nothing else bounds it, since neither the key list nor its signature expires. Not latent since December 2026: versions 2 and 3 exist |
| Same | Compromise of the key-list key | Total: substitute the custodians and threshold, then sign anything | Out of scope for openvc; keep the pin overridable; watch the qualified-seal switch |
| Same | Custodian threshold of 2 of 2 | One lost custodian key blocks publication; no verifier risk | Publisher problem; noted for the maintainer (2 of 3 since key list version 3) |
| Qualified seal (D9) | Compromise of the seal key, or its certificate revoked | Total, as for the key-list key; a revocation is not seen | Out of scope for openvc; `seal_anchors` can be overridden at once, and a release drops the pin |
| Same | The seal certificate expires (2027-10-29) before its successor is pinned and the key list sealed with it | Every installed version fails closed: `NodeListSealExpired` for the old seal, `NodeListSignatureError` for one by a certificate it does not pin | Several pins at once, `seal_anchors`, and a watch that turns red 45 days before the pin that made the served seal expires |
| Same | The same certificate seals a key list meant for something else (a test list) | It is a valid key list here: the document names no environment and no purpose | Only the version rules; to watch |
| Same | A seal made by another customer of the same CA | Refused: the pin is the certificate, not its issuer | The reason (a) was rejected in D9 |
| Same | Edited unsigned parts of the seal (the embedded certificate, unsigned attributes) | Nothing changes: they are never read | The signature is checked with the pinned key |
| Same | The sealer signs, *without* signed attributes, a file that an attacker chose: the encoded attributes of another key list | That signature reads as a seal over the other key list | Nothing in the format tells the two apart (RFC 5652 section 5.4). CAdES requires the signed attributes, so it takes a sealer that breaks it; pinned by a test as a known limit |
| Pattern allow-list (E) | Any registrable domain shaped `api.ebsi.<x>` | Fully attacker-controlled "node" | Rejected |
| Node set across environments | A pilot or preprod host in a prod allow-list, or the reverse | A host that is not a prod node answers prod resolutions; the environments are different ledgers | One environment per result and per client (D2, D5); the list's prefix check stops a node posing as another environment *inside* the list |
| Redirects | A node 30x-ing to another host | Followed only if the client follows; it does not | `follow_redirects=False` stays; a 3xx is a node failure |
| DNS rebinding | A listed host name re-pointed at a private address | The guard is host-name only, no address check (threat model R4); the registry paths are fixed and DID-validated, so reach is a fixed GET, but it is still a GET from inside a network | Optional resolved-address guard reusing `openvc.fetch`'s rules, shipped opt-in in v1.37.0 (#322, `AddressGuard`; refuses a host with any non-public address and connects to the validated address); it cannot stop an attacker who can also obtain a valid certificate |
| Dishonest node | Substitutes a DID document or accreditation | Verification proceeds on forged data | D7: cross-node comparison as consumer policy; not solvable by the list |
| Port on an allowed host | `https://listed-host:9200/…` | Host-only guard admits it | `_origin` pins links today; D1 follow-up to guard on origin |
| Node selection | Always the first listed node | Load concentration, one point of failure | Random among healthy; policy injected |
| 90-day expiry | Publisher stops reissuing | Every client built from the list (D5) fails closed at the expiry instant; a hand-built allow-list keeps trusting its nodes | Typed `NodeListExpired` and a watch job; no grace in the library, so the consumer re-verifies or accepts the risk of a hand-built allow-list |
| Node consistency | A lagging node 404s a new DID or serves an older key | A just-rotated key may be accepted briefly | Existing short TTL (ADR-0001 D2); 404 not treated as global |
| Cookie jar | `SRV_ID` sticky-routing cookie on the pooled `httpx.Client` | Harmless state; makes consecutive reads sticky to a backend | Note only; follow-up to disable the jar (#317) |
| Links inside accreditations | `credentialSchema.id` on `api-prod.ebsi.eu` / `api-test.ebsi.eu` | A future schema fetch must not assume node hosts | Keep schema fetching out of the node allow-list |

## Core v1 adapters and the environment table

Names only; no code is proposed in this ADR.

- `DidRegistryCoreV1` (a `DidRegistryAdapter`): the identifiers URL under `/v1/did-registry`;
  parsing is the shared W3C parser, unchanged. Optional `contractAddress` pass-through;
  never accepted from a response or a token, only from configuration.
- `TirCoreV1` (a `TirAdapter`): the issuer URL under `/v1/issuers-registry`; the `attributes`
  and `href` follow-ups carry over from `TirV5` (same shapes, same origin pin); reads
  `parentAttributeId` onto the model if the maintainer wants it; does not equate list `id`
  and `attribute.hash`.
- Registered as `"core-v1"` in `DID_REGISTRY_ADAPTERS` and `TIR_ADAPTERS` (not `"v1"`, which
  would collide with the older per-service `trusted-contracts-registry/v1` vocabulary). `TirV5`
  and `DidRegistryV5` stay as the legacy lane. `DidEbsiResolver.base` already takes a
  per-node base, so the resolver and the trust logic need no change.
- Problem Details: map `type` (`urn:ebsi:problems:*`) onto `HttpError`; ADR-0001 D7 asked for
  body detail and `http.py` still maps by status alone.
- **Environment table** (the `EBSI_HOSTS` successor): `legacy-pilot` (`api-pilot.ebsi.eu`,
  fixed host, the only place the recorded fixtures and the weekly smoke are valid),
  and `pilot`, `preprod`, `prod` as **node-derived** environments with no fixed host. The
  existing `conformance` is outside the TNL's scope (its host accepted no connection in the re-check). The existing `pilot` key and
  `production -> api.ebsi.eu` are the compatibility question: `pilot` today means the legacy
  lane under a name EBSI has since reused, and `production` names a host where a verifying
  client cannot connect today (the certificate served does not cover the name; Context).
  Open question 4, decided by the maintainer on 2026-10-19: see "Open questions".
  **Part 3 shipped** (#325, v1.37.0), narrower than the sentence above: the table holds
  `EbsiEnvironment("preprod", None)` and `EbsiEnvironment("prod", None)` (the TNL's own
  spellings), which are in neither `EBSI_HOSTS` nor `EBSI_BASE`, and `for_ebsi` refuses both
  with `NodeDerivedEnvironment` (an `UnknownEbsiEnvironment`) before any client exists, its
  message pointing at `verify_node_list` and `for_nodes`. The rows carry **no adapter
  names**: `for_nodes(..., didr="core-v1", tir="core-v1")` owns and validates them, and a
  copy in the table would be a second source of truth. There is **no node-derived `pilot`
  row**: the name stays the deprecated alias of `legacy-pilot` until the MAJOR (2.0, #74),
  when it changes meaning and refuses like these two. Open question 4 is unchanged.

## Migration plan

1. **Now, no code needed (A).** Publish the recipe; correct #113's checklist: there is no
   production hostname to add; the unit is a verified node list.
2. **Stage 1 (additive, one minor release).** Adapters plus golden fixtures; the pure
   verifier and `_openpgp` with fuzzing and fixed-clock tests; the `legacy-pilot` name.
3. **Stage 2.** Bytes-GET, the `tnl.ebsi.eu` helper, the node-based constructor and
   failover, the weekly workflow extended to the TNL and Core v1 preprod.
4. **Stage 3.** ES256K: decided as an explicit opt-in and shipped as #323 (see D8);
   environment-table clean-up with the 2.0 window (#74): the `pilot` deprecation shipped in
   v1.37.0 (open question 4, decided 2026-10-19), the re-meaning of `pilot` and any removal wait
   for the MAJOR.
5. **The v5 lane stays** until EBSI retires it. The migration guide gives no date and the
   legacy host still serves; the lane costs nothing to keep and the recorded fixtures remain
   its drift alarm. Re-check at each hub changelog entry.

## Fixtures plan

Golden fixtures are the drift alarm (invariant 6); the data to record exists now.

- **TNL chain, real vector.** `tnl.json`, `tnl.json.sig`, `trusted-keys.json`,
  `trusted-keys.json.sig`, `keylist-key.asc` as served on 2026-10-16 (public artifacts), plus
  derived negative vectors (tampered, single signature, wrong key, duplicate signer, appended
  byte). **Trap:** this list expires 2027-01-04; every test must inject a fixed clock inside its
  window or the suite goes red that day. *Recorded again on 2026-12-23*, with the seal and its
  certificate; the October chain and the sealed key list version 2 stay as real replay vectors
  (`tests/fixtures/ebsi/tnl/README.md`).
- **Shape and synthetic chain.** Nodes are `{url, country, organisation}` objects; the served
  list, not the hub loader's string-typed expectation, is the fixture. Rollback, floors,
  `max_age`, `min_threshold` and the expiry-bound client need a **synthetic chain**, with
  throwaway keys the test builds using `cryptography`, because the real chain has exactly one
  version of each document.
- **Core v1, preprod is the verifying fixture.** Record, from two nodes (for example
  `api-preprod.ebsi.grnet.gr` and `api-preprod.ebsi.incm.pt`, to prove cross-node identity):
  the issuers page, `did:ebsi:zmaEptEHQRAmkJnFV6ki3io` (DID document with `secp256k1` and
  `P-256` keys), its issuer record, attribute list and attribute `0dc6a111…`.
- **Core v1, prod is a shape fixture only.** One seeded issuer, `did:ebsi:z262SoSjWAqmXpaGmzqGnJoc`,
  with an empty `verificationMethod`; the content will change when real operators onboard, so
  mark the fixture as a seed snapshot and expect to replace it at launch.
- **Errors.** The 404 problem document from a pilot node (observed in this investigation,
  to be re-recorded); one 400 `invalid-contract-address`, one 405 and one 406 to record
  before the adapter lands (not measured here).
- **Legacy.** Keep `tests/fixtures/ebsi/*` untouched.
- **Do not** hand-edit recorded bodies to make a test pass; ids, hrefs and hosts are part of the
  evidence.

## Consequences

- openvc_ebsi becomes usable against production without a hard-coded host that is wrong,
  and the trust decision becomes inspectable: one function, one anchor, a known failure list.
- A small hand-written OpenPGP reader is new security-relevant code in the repository. It
  is bounded, fuzzable and fails closed, but it is ours to maintain; the alternative is a
  heavy dependency for three signatures.
- A release carries stale knowledge in only two places, the anchor and the two floors. None
  runs on a clock, but each can go stale: the TNL README announces that the key-list key is to
  be replaced by Europeum's qualified electronic seal (it says only its Steps 1 and 3
  change), and from then on a shipped anchor cannot verify a new `trusted-keys.json`, so every
  strict client fails closed until it upgrades or the consumer overrides the anchor (D3, open
  question 7). A floor that falls behind only weakens a stateless caller's replay bound; one
  set above a version EBSI really published is an outage. *It happened in December 2026*, and the
  shipped root now does run on a clock: the seal certificate expires on 2027-10-29 (D9). Pinning
  the successor before then is a release, not a test-only change.
- A second small hand-written reader, for the CMS seal, is security-relevant code of ours to
  maintain (D9). It is smaller than the OpenPGP one and reads one fixed profile, so another
  signature algorithm, digest or container from Europeum is a typed refusal and a code change.
- Consumers who ignore the persistence arguments get replay protection only up to the floors
  (and `max_age`, if set); the signature makes that choice visible, but cannot make them pass
  the right value, since `None` is always available.
- A client built from a verified result stops at that result's `expires`, so a long-lived
  service must re-verify at least that often. The schema is validated by hand, so a
  publisher change to it is a code change here, signalled by the README.
- The weekly smoke can no longer be "re-pointed": the legacy lane keeps its job and a second
  job (TNL + Core v1 preprod) is added, which needs a clock-aware verification step in CI.
- Recursive trust on a Core v1 root needs `VcJwtProofSuite(allow_es256k=True)` (open question 3,
  decided: #323); with a default suite it fails closed on an `ES256K` root.
- Dishonest-node risk is documented, not removed.

## What to watch

- **2026-10-22:** the EBSI Ecosystem Roadshow & Business Launch in Bucharest, announced on the
  ebsi.eu home page (the organiser's own page; no second source; it names an event, not a
  production-API go-live). Look for SLA, pricing, onboarding and access terms for automated
  readers, a prod announcement that changes the 20 requests/second limit, and a working
  certificate for `api.ebsi.eu` (it would bear on the `production` row, which open question 4
  kept as it was).
- **2027-03-17:** `tnl.json` version 5 expires (version 4, which was to expire on 2027-01-04, was
  replaced on 2026-12-17). Expect a new version before then; if none appears, every strict client
  fails closed. The daily watch warns at 14 days.
- **2027-10-29T13:18:03Z:** the pinned seal certificate expires (D9). Europeum says it will publish
  the next one before then. The daily watch turns red as soon as the served `seal-cert.pem` is not a
  shipped pin, and in any case 45 days before the pin that made the served seal expires
  (2027-09-14). The work is to check the new certificate out of band, pin it **next to** the current
  one, release early enough for users to upgrade, and see the key list sealed again with it: a
  successor that is only pinned does not stop the old seal from expiring.
- **The fingerprint in the README of the list's repository**, which matches no certificate
  Europeum serves (Context). If it is corrected, note it here; if Europeum serves a certificate
  with *that* fingerprint, find out why before pinning anything.
- **`tnl-test.ebsi.eu`:** it served production's files on 2026-12-23. If it starts to serve a key
  list of its own sealed with the same certificate, D9's test-list row stops being theoretical.
- **hub.ebsi.eu changelog** (<https://hub.ebsi.eu/api/changelog>) for Core API v1 amendments, a
  legacy retirement date, and anything touching DID Registry content negotiation.
- **TNL repository and `trusted-keys.json`:** a new `version` (raise the key-list floor at each
  rotation), a change of threshold or custodians, and a change in the seal's profile. Until the
  reader learns it, it refuses other seals that are valid CMS: another digest or signature
  algorithm, two signers (one way to overlap two certificates), a signer named by key identifier,
  or revocation data and archive time-stamps added later (CAdES B-LT and B-LTA). The switch from
  the key-list key to the seal happened in December 2026.
- **The hub's `website/scripts/tnl.mjs`:** it types environment items as strings while the
  README and the live list use objects (last commits 2026-10-01 against 2026-10-06). One of
  them will change; the verifier follows the README schema and the served bytes, and the
  fixture is the served list. Re-read the script and the README at each TNL version.
- **Prod content:** the single seeded issuer and its empty DID document; `ES256K` in the roots.
- **Wider EU context:** the EUDI timeline already tracked in the ROADMAP.

## Open questions (maintainer)

1. **Which parts of this proposal do you want?** Option C as a library function (D2), or
   documentation only (A), leaving the verification to each consumer for now?
2. **The pin.** Do you want a default anchor in the wheel (D3)? If so, what ceremony makes it
   trustworthy: the key's fingerprint agrees across the hub repository, the TNL repository and
   the served file, but all three are Europeum's. An out-of-band confirmation from
   Europeum, for example from the EBSI Support Office address in the OpenAPI contact block,
   would be stronger.
   *Note, 2026-12-23:* the question now applies to the seal certificate, and it stays open. The
   evidence is better than it was for the key-list key: a qualified CA that the EU Trusted Lists
   name issued the certificate to Europeum's identifier, and neither the CA nor the lists are
   Europeum's channels. It is also less tidy: one of Europeum's own pages prints a fingerprint
   that matches nothing (Context, "The qualified seal"). A word from Europeum would settle both.
3. **ES256K (RFC 8812) in the JOSE allow-list.** Options: admit it behind an explicit opt-in on
   `VcJwtProofSuite`, as ML-DSA is; or keep it out and document that recursive trust is
   unavailable on Core v1. It is a `CLAUDE.md` invariant ("do not widen it casually"), `cryptography`
   supports secp256k1, and the DID documents sampled carry secp256k1 keys alongside P-256.
   **Decided (2026-10-16): the explicit opt-in. Implemented in #323 (v1.37.0), see D8.**
4. **Names and compatibility.** `for_ebsi("pilot")` means the legacy lane and the wiki documents
   it; `production` names a host that presents no certificate valid for its name. Alias and deprecate now, or leave until
   2.0 (#74)? Is a `ValueError` on `for_ebsi("production")` acceptable as a bug fix?
   **Decided by the maintainer on 2026-10-19**, on the three switches of
   [#325](https://github.com/luisgf/openvc/issues/325): *switch 1*, add `legacy-pilot` and make
   it `for_ebsi`'s default (unconditional, shipped as Part 1); *switch 2, option 2b*:
   `for_ebsi("pilot")` emits a `DeprecationWarning` (`stacklevel=2`) that names `legacy-pilot`
   and says `pilot` will change meaning at the next MAJOR, to the Core API pilot (#74), and it
   still seeds exactly `{"api-pilot.ebsi.eu"}`; *switch 3, option 3a*: `production` and
   `conformance` are kept unchanged and documented, with no warning and no refusal, so a
   `ValueError` on `for_ebsi("production")` is **not** taken. The decision states no reasons;
   the issue's own reading is that a warning needs a replacement name to put in it, and there
   is none for either row until the node-based client (#324) exists, and that a refusal would
   move a failure to construction time for code that builds clients at startup. Shipped as
   Part 2 of #325 in v1.37.0 (a MINOR under the versioning policy). Two consequences, in the
   CHANGELOG: the Core API pilot that the TNL calls `pilot` has no `for_ebsi` spelling in 1.x
   (the node-based constructor takes the list's own); and at the MAJOR a caller that ignored
   the warning reads a different ledger, where the legacy DID answered 404. Implementation
   note, not part of the decision: no library code reads `OPENVC_EBSI_ENV` (the live smoke test
   passes it to `for_ebsi`), so a value of `pilot` from it warns through `for_ebsi` like any
   other source of the name. The "What to watch" item about a working certificate for
   `api.ebsi.eu` still applies to the `production` row.
5. **Multi-node agreement.** A documented consumer pattern, a helper in the plugin, or nothing?
   And is a 404 on one node authoritative?
6. **The shape of persistence, and the stateless defaults.** Required `last_accepted_list` /
   `last_accepted_keys` keyword arguments holding an `Accepted(version, sha256)` pair or `None`
   (the proposal), or an injected store callable in the style of the OID4VCI nonce store?
   Neither can force an honest value: `None`, or an empty store, is always passable, so the
   type signature makes the obligation visible, not binding. A store callable would at least
   let the library own the order "verify, accept, then persist". What bounds a caller that
   passes `None` is the two shipped floors (D3) and the optional `max_age` and `min_threshold`
   (D2). Decide also whether `min_threshold` defaults to the live value 2 (a legitimate
   threshold of 1 then fails closed until the caller lowers it) or stays unset.
7. **The qualified-seal switch.** Stay out until Europeum publishes the signature format, or
   design the anchor interface now so it can take a second kind of root?
   **Answered.** The library stayed out, Europeum made the switch in December 2026, and the
   maintainer decided on 2026-12-23: *(1)* the root is the seal certificate itself, pinned, with
   several pins allowed at once; *(2)* a key list signed with OpenPGP is accepted only with an
   explicit anchor, and that lane is deprecated until the next MAJOR; *(3)* the change ships in a
   MINOR, 1.40.0, as an exception to the versioning policy. The options and the reasons are in
   D9. Implemented in [#464](https://github.com/luisgf/openvc/issues/464).
8. **Scope of the live smoke.** Add Core v1 preprod and TNL verification to the weekly workflow
   now, or after the prod launch? (Preprod is public, read-only and holds 244 issuers; the TNL
   pilot nodes hold almost nothing.) #347 added both now, as a default pending confirmation.

## Proposed follow-up issues

Titles with one line each; filed as #316 to #326 on 2026-10-16 and shipped in 1.37.0 (#319 as
#334, #324 as #349, #326 as #347).

- `docs(ebsi): correct the #113 checklist and publish the node-trust recipe` — there is no
  production host to add; document the TNL verification for consumers (Option A).
- `feat(ebsi): DidRegistryCoreV1 and TirCoreV1 adapters with golden fixtures` — URL layout,
  `parentAttributeId`, Problem Details `type`; preprod two-node vectors. Filed as
  [#321](https://github.com/luisgf/openvc/issues/321).
- `feat(ebsi): pure Trusted Nodes List verifier with a minimal ECDSA-only OpenPGP reader` —
  `(version, sha256)` rollback pairs for the list and the key list, the two floors, `max_age` and `min_threshold`, by-hand schema validation, fixed-clock tests, fuzzing, the narrow profile, key-block rejection rules.
- `feat(ebsi): bytes GET and a tnl.ebsi.eu fetch helper` — separate one-host allow-list,
  `ETag`, size and deadline caps.
- `feat(ebsi): node-based client constructor with health check and single-node failover` —
  injected selection policy; walks never mix nodes; clients carry the list's `expires` and an injected clock; one environment per client.
- `fix(ebsi): environment table — legacy-pilot, node-derived pilot/preprod/prod` — resolves
  open question 4 (#325: parts 1 and 2 done, decided 2026-10-19; part 3 done after #324: the
  node-derived `preprod` and `prod` rows, refused by `for_ebsi`; the node-derived `pilot` waits
  for the MAJOR).
- `security(ebsi): allow-list on origin (host and port 443), not host name` — the TNL
  guarantees bare origins.
- `security(ebsi): optional resolved-address guard for list-derived hosts` — reuse
  `openvc.fetch`'s address rules; threat-model R4.
- `feat(jose): ES256K opt-in for EBSI accreditation chains` — decided (open question 3);
  implemented in #323.
- `ci(ebsi): weekly Core v1 preprod smoke and TNL expiry/version watch` — keeps the legacy
  v5 smoke; warns 14 days before `expires`.
- `docs(audit): update threat model R4 wording when the adapters land` — the allow-list
  line stays true until then.
- `feat(ebsi): disable the cookie jar on the pooled client` (#317) — sticky-routing cookies are
  state the client does not need.
- `bug(ebsi): the Trusted Nodes List verifier fails on production since the qualified seal`
  ([#464](https://github.com/luisgf/openvc/issues/464), filed 2026-12-23) — D9.

## Appendix — what was called, and how to reproduce

Network use for this ADR, 2026-10-16, in two rounds: **25 GET requests to EBSI hosts** in the
investigation (the cap of that round, first table) and **10** in a later re-check round (second
table), all over https with certificate verification on and never bypassed, no redirects
followed, no credentials, no writes. In the first table, requests 1 to 5 used curl's default
User-Agent; the other twenty sent `openvc-core/1.35.1`, with
`Accept: application/json, application/did+ld+json, */*;q=0.1` on all but the last
(`text/html`). Responses were treated as data and parsed, never executed. Specification and
documentation were read from the public GitLab API (`gitlab.com`, not an EBSI host, so not
counted), library metadata from the PyPI JSON API, and one web search found no corroboration
of the launch event (the event was later read on the ebsi.eu home page, R1).

| # | Host and path | Status |
|---|---|---|
| 1-5 | `tnl.ebsi.eu` `/tnl.json`, `/tnl.json.sig`, `/trusted-keys.json`, `/trusted-keys.json.sig`, `/keylist-key.asc` | 200 each |
| 6 | `api.ebsi.edelivery.lt/v1/issuers-registry/issuers?page[size]=1` | 200 |
| 7 | `api.ebsi.iti.gr` same path | 200 |
| 8 | `api.ebsi.stsisp.ro` same path | 200 |
| 9 | `api.ebsi.incm.pt` same path | 200 |
| 10 | `api-preprod.ebsi.grnet.gr` same path | 200 |
| 11 | `api-preprod.ebsi.edelivery.lt` same path | 200 |
| 12 | `api-preprod.ebsi.incm.pt` same path | 200 |
| 13 | `api.ebsi.iti.gr/v1/issuers-registry/issuers/did:ebsi:z262SoSjWAqmXpaGmzqGnJoc` | 200 |
| 14 | `api.ebsi.iti.gr/v1/did-registry/identifiers/did:ebsi:z262SoSjWAqmXpaGmzqGnJoc` | 200 |
| 15 | `api.ebsi.iti.gr/v1/issuers-registry/issuers/<prod seed>/attributes` | 200 |
| 16 | `api-preprod.ebsi.grnet.gr/v1/issuers-registry/issuers/did:ebsi:zmaEptEHQRAmkJnFV6ki3io/attributes` | 200 |
| 17 | `api-preprod.ebsi.grnet.gr/v1/did-registry/identifiers/did:ebsi:zmaEptEHQRAmkJnFV6ki3io` | 200 |
| 18 | `api.ebsi.iti.gr/v1/issuers-registry/issuers/<prod seed>/attributes/<id>` | 200 |
| 19 | `api-preprod.ebsi.grnet.gr/v1/issuers-registry/issuers/<preprod root>/attributes/<id>` | 200 |
| 20 | `api-pilot.ebsi.grnet.gr/v1/did-registry/identifiers/did:ebsi:zZeKyEJfUTGwajhNyNX928z` | 404 |
| 21 | `api-pilot.ebsi.iti.gr` same path | 404 |
| 22 | `api-pilot.ebsi.grnet.gr/v1/did-registry/identifiers?page[size]=1` | 200 (`total` 2) |
| 23 | `api-pilot.ebsi.eu/did-registry/v5/identifiers/did:ebsi:zZeKyEJfUTGwajhNyNX928z` | 200 |
| 24 | `api.ebsi.iti.gr/v1/alive` | 200 |
| 25 | `hub.ebsi.eu/api/migration-guide` | 200 |

Re-check round (a fix round on this ADR, the same day; curl with TLS verification on):

| # | Host and path | User-Agent / `Accept` | Result |
|---|---|---|---|
| R1 | `ebsi.eu/` | curl default | 200 HTML; announcement bar read |
| R2 | `api.ebsi.stsisp.ro/v1/issuers-registry/issuers?page[size]=1` | curl default / `application/json` | 403, `text/html`, 35 059 bytes, "Web Application Firewall" |
| R3 | same | curl default / curl default | 403, same page |
| R4 | same | `openvc-core/1.35.1` / `application/json` | 200 JSON |
| R5 | `api.ebsi.eu/v1/alive` | curl default | no HTTP response: certificate does not cover the name (curl exit 60) |
| R6 | `api-conformance.ebsi.eu/` | curl default | no connection in 12 s (curl exit 28) |
| R7-R8 | `tnl.ebsi.eu/tnl.json.sig`, then `/trusted-keys.json.sig`, on one connection | curl default | 200, 200 |
| R9-R10 | `api.ebsi.edelivery.lt/v1/alive` twice, on one connection | curl default | 200, 200 |

Download the chain (the same URLs, no authentication):

```bash
for f in tnl.json tnl.json.sig trusted-keys.json trusted-keys.json.sig keylist-key.asc; do
  curl -fsS --proto =https -o "$f" "https://tnl.ebsi.eu/$f"
done
gpg --show-keys --with-fingerprint keylist-key.asc     # expect ACCC 82E5 FC89 02F1 1492  9481 747C B65C FB75 74F9
```

*Since December 2026* two of those five files answer 404. The chain of today, and an independent
check of its seal with OpenSSL 3 or later (`/usr/bin/openssl` on macOS is LibreSSL and cannot do
it); `seal-cert.pem` must be the certificate you pinned, not the copy you have just downloaded:

```bash
for f in tnl.json tnl.json.sig trusted-keys.json trusted-keys.p7s seal-cert.pem; do
  curl -fsS --proto =https -o "$f" "https://tnl.ebsi.eu/$f"
done
openssl x509 -in seal-cert.pem -noout -fingerprint -sha256     # compare it with your pin
openssl cms -verify -binary -cades -inform DER -in trusted-keys.p7s -content trusted-keys.json \
  -CAfile seal-cert.pem -partial_chain -purpose any -out /dev/null
```

Re-run the structural probe by parsing the packet framing (RFC 4880 section 4.2) of the two
`.sig` files and the armored blocks in `trusted-keys.json`, and the verification with
`cryptography.hazmat.primitives.asymmetric.ec` on the SEC1 point; expect two custodian
signatures at `threshold` 2. The probe scripts were scratch files and are deliberately not
committed.

The expiry-signal claim (no key-expiration or signature-expiration subpacket) can be re-run
with the same framing parser: list the hashed subpacket types of every signature packet,
including each key block's self-signatures and binding signatures. The hashed types present are 2, 11,
20, 21, 22, 23, 27, 30, 33 and 34; types 3 and 9 do not occur.

### The seal round (2026-12-23)

Plain GET requests, https with verification on, no redirects followed, no credentials: the index and
seven files of `tnl.ebsi.eu` (five answered 200; `trusted-keys.json.sig` and `keylist-key.asc`
answered 404), the same files on `tnl-test.ebsi.eu`, eight requests to record the response headers
through `for_tnl()`, and the runs of the live tests. The publisher's repositories were read through
the public GitLab API. For the check of the pin, the EU List of Trusted Lists, the Belgian list and
the issuing CA's CRL were fetched from their published addresses. All of it was treated as data.

### Recording round for #321 (2026-10-16)

The Core v1 vectors of the Fixtures plan were recorded for
[#321](https://github.com/luisgf/openvc/issues/321) and vendored byte for byte in
`tests/fixtures/ebsi/core-v1/` (`MANIFEST.json`: request URL, status, media type, node,
retrieval time, headers sent and SHA-256 per file; `README.md`: provenance). 24 plain GET
requests to EBSI hosts, `User-Agent: openvc-core/1.36.0` and the client's own `Accept`
(except where noted), TLS verification on, no redirects followed, no credentials, about
0.6 s apart. The error results the fixtures plan left to record:

| Request | Result |
|---|---|
| `api-pilot.ebsi.grnet.gr/v1/did-registry/identifiers/did:ebsi:zZeKyEJfUTGwajhNyNX928z` | 404, `application/problem+json`, `type` `urn:ebsi:problems:identifier-not-found` (the pilot-node 404, re-recorded) |
| `api-preprod.ebsi.grnet.gr/v1/did-registry/identifiers/did:ebsi:zmaEptEHQRAmkJnFV6ki3io?contractAddress=0x0000000000000000000000000000000000000001` | 400, `application/problem+json`, `type` `urn:ebsi:problems:invalid-contract-address`, `detail` "No contract is deployed at address ..." |
| the same path without `contractAddress`, `Accept: application/xml` | 406, `application/problem+json`, **`type` `about:blank`** (not a `urn:ebsi:problems:` slug), `detail` names the two media types supported |
| 405 | **not recorded**: it needs a non-GET request to a read path, which neither the library nor these probes sent |

Also recorded, and what the adapters rely on: every error answer above is
`application/problem+json; charset=utf-8`, so the media-type gate of `HttpError.problem_type`
needs no widening; a valid `contractAddress` is **not echoed** in `self`, `links`,
`attributes` or `href` (the DID document, issuer, attribute list and attribute read with it
are byte-identical to the bare reads), and the DID Registry and the Issuers Registry publish
**different** addresses on their `/details` (`0x` and 40 hexadecimal digits each); both
`attribute.body` JWTs of the preprod and prod RootTAOs are `ES256K` with a `kid` naming the
DID document's `secp256k1` method; and `parentAttributeId` is `0` x 64 on a RootTAO. The
OpenAPI contract could not be read for the same issue: `gitlab.com` answered 503 to three
attempts, so the `contractAddress` format comes from the values the nodes publish.
