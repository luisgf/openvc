# EBSI node trust: where reads go and whom to believe

`openvc_ebsi` is read-only: it resolves `did:ebsi` and reads the EBSI registries through an
https-only host allow-list (see [Trust anchors](Trust)). Which hosts belong on that
allow-list stopped being obvious. **EBSI Core API v1 has no fixed production host.** A
client picks a *node* from a signed **Trusted Nodes List** (TNL), a JSON document served at
<https://tnl.ebsi.eu>. This page says where reads go today, how to
obtain and verify the list, how to turn a verified list into an explicit allow-list, and
what a signed list does **not** prove.

Every dated statement below was measured or read on the day it gives: **2026-10-16** for the
registries, **2026-12-23** for the signed list. They come from
[ADR-0009](https://github.com/luisgf/openvc/blob/main/docs/adr/ADR-0009-ebsi-core-api-v1-and-node-trust.md),
which records the requests behind them. A dated statement is an observation, not a guarantee,
and this ecosystem is moving. Where the ADR gives no measurement, the text says *to be
measured*.

This page ships no node list, and ADR-0009 rejects vendoring the list in the library: a list
expires in at most 90 days. The library does ship both halves of the work. The fetch half is
`openvc_ebsi.http.get_tnl_files()`, which returns the four signed documents as unauthenticated
bytes through a client that allow-lists `tnl.ebsi.eu` alone. The verify half is
`openvc_ebsi.nodes.verify_node_list` ([#319](https://github.com/luisgf/openvc/issues/319)): a
pure, offline check of the chain with Europeum's seal certificate pinned, described under
[Trust anchors](Trust). The sections below say what that verification entails, so you can judge
it, or do it yourself in your own stack.

## Where reads go today

There are two lanes, and `openvc_ebsi` reads one of them.

**The legacy pilot lane.** `api-pilot.ebsi.eu`, with per-service `v5` paths. It is the only
place the recorded fixtures and the weekly live smoke test are valid, and it is what
`for_ebsi()` reaches (its default, `legacy-pilot`; the older spelling `pilot` reaches it too and is deprecated). On 2026-10-16 it still answered 200 for
`did:ebsi:zZeKyEJfUTGwajhNyNX928z` on `/did-registry/v5/identifiers/…`. The hub lists
the nine old APIs as legacy, "available on the Pilot environment only"; **no retirement
date** appears in the migration guide, the API index or the changelog as of 2026-10-16.

**EBSI Core API v1.** One API replaces the nine services, under a per-node base:

| Environment | Base URL |
|---|---|
| pilot | `https://api-pilot.ebsi.<operator domain>/v1` |
| preprod | `https://api-preprod.ebsi.<operator domain>/v1` |
| prod | `https://api.ebsi.<operator domain>/v1` |

`<operator domain>` is the domain of a node operator, taken from the TNL. The reads
`openvc_ebsi` makes:

| Read | Legacy pilot lane (v5) | Core API v1 (under `/v1`) |
|---|---|---|
| DID document | `/did-registry/v5/identifiers/{did}` | `/did-registry/identifiers/{did}` |
| Issuer record | `/trusted-issuers-registry/v5/issuers/{did}` | `/issuers-registry/issuers/{did}` |
| Attribute list | `…/issuers/{did}/attributes` | the same suffix under `/issuers-registry` |
| One attribute | `…/attributes/{id}` | the same suffix under `/issuers-registry` |

What ADR-0009 found on Core v1 nodes: the sampled response bodies match the shapes
`openvc_ebsi` parses for v5, apart from one field the recorded v5 fixtures lack,
`parentAttributeId`; the list item `id` differs from `attribute.hash` in both attributes
sampled; the `self` and `links` URLs carry the *answering node's own host*. EBSI documents
errors as RFC 9457 Problem Details with a `type` of the form `urn:ebsi:problems:<slug>`, and a
limit of 20 requests per second per client IP.

**`openvc_ebsi` reads both layouts, selected together.** The default adapters are the v5 ones.
For a Core v1 node, pass the node's bare origin as `base` and the Core v1 adapters as `didr` and
`tir`, over a client whose allow-list holds that node's host (`"core-v1"`: `DidRegistryCoreV1` and
`TirCoreV1`; [Trust anchors](Trust) has the example). What a Core v1 node answers to a v5 path
was not measured (*to be measured*), and nothing should rely on mixing the two.

The TNL's `pilot` environment is **not** the legacy pilot. On 2026-10-16 the legacy DID
`did:ebsi:zZeKyEJfUTGwajhNyNX928z` answered 404 (`urn:ebsi:problems:identifier-not-found`) on both
TNL pilot nodes tried, while `api-pilot.ebsi.eu` answered 200 for it. They behave as different
ledgers, so the recorded fixtures say nothing about them.

## The names today

`for_ebsi(environment)` seeds the allow-list from one fixed host per name, `legacy-pilot` by
default. As of 2026-10-16:

| Name | Host | What it is |
|---|---|---|
| `legacy-pilot` | `api-pilot.ebsi.eu` | The **legacy pilot lane** above, and the default. |
| `pilot` | `api-pilot.ebsi.eu` | The same host and lane as `legacy-pilot`, **deprecated since 1.37.0**: `for_ebsi("pilot")` warns (`DeprecationWarning`, naming `legacy-pilot`) and builds the same client. Not the TNL's `pilot` environment, and it will change meaning at the next MAJOR release (2.0, [#74](https://github.com/luisgf/openvc/issues/74)). |
| `conformance` | `api-conformance.ebsi.eu` | The name resolves, but no TCP connection completed within 12 s (curl exit 28). It is outside the TNL's scope. |
| `production` | `api.ebsi.eu` | **Not a node.** No HTTP response was obtained: of four addresses, two did not accept a connection in about 3 s and 6 s, and the one that answered presented a certificate for an Amazon Lightsail wildcard that does not cover `api.ebsi.eu`, so verification stops at the handshake (curl exit 60). Whether any address serves a certificate valid for the name is not established. |
| `preprod`, `prod` | none | The TNL's own names for Core API v1: **no fixed host**, so `for_ebsi("preprod")` and `for_ebsi("prod")` raise `NodeDerivedEnvironment` (an `UnknownEbsiEnvironment`) and point at `verify_node_list` and `for_nodes`, below. `prod` is not `production`. |

Production nodes are `api.ebsi.<operator domain>` hosts taken from the TNL: 11 of them in list
version 5. The names stay as they are for now (an unknown name is `UnknownEbsiEnvironment`), by
the maintainer's decision of 2026-10-19 on
[#325](https://github.com/luisgf/openvc/issues/325): `pilot` is deprecated in favour of
`legacy-pilot`; `conformance` and `production` are kept, documented here and silent (no
warning, no refusal). The reasons are #325's reading, not part of the decision. EBSI now also
calls its Core API pilot "pilot", and the name will mean that ledger at the next MAJOR release;
a warning can name `legacy-pilot` as the replacement. `for_ebsi` has no name to point
`conformance` and `production` at: the node-based client, `for_nodes` (#324, below), takes its
nodes from the verified list instead, and the recipe below is how to reach a node by hand. A request through a client built from `production` or `conformance` is not known to
complete today, as the table says.

## Getting the nodes

The TNL is a short chain: one pinned certificate, a key list sealed with it, and the node list
itself, signed by the keys in the key list. It is served at <https://tnl.ebsi.eu> and published
in the public repository <https://gitlab.com/europeum/public/trusted-nodes-list> (its README and
`public/` directory):

```text
Europeum's seal certificate   (pinned out of band; the one thing a verifier trusts up front)
      | seals trusted-keys.json: trusted-keys.p7s, a qualified electronic seal (CMS / CAdES)
      v
trusted-keys.json             (version, threshold, the custodians' public keys)
      | the custodians sign tnl.json: tnl.json.sig (OpenPGP)
      v
tnl.json                      (version, keysVersion, issued, expires, nodes per environment)
```

**The first link changed in December 2026.** Until then a "key-list key" signed
`trusted-keys.json` with OpenPGP (`trusted-keys.json.sig`, `keylist-key.asc`). Those two files
now answer 404. openvc 1.37.0 to 1.39.0 only knows the old link, so it refuses every current list
([#464](https://github.com/luisgf/openvc/issues/464)): upgrade.

Four files make up the chain: `tnl.json`, `tnl.json.sig`, `trusted-keys.json` and
`trusted-keys.p7s`. A fifth, `seal-cert.pem`, is the certificate to pin; the seal carries a copy
of it, which proves nothing by itself. To look at them:

```sh
for f in tnl.json tnl.json.sig trusted-keys.json trusted-keys.p7s seal-cert.pem; do
  curl -fsS --proto =https -o "$f" "https://tnl.ebsi.eu/$f"
done
openssl x509 -in seal-cert.pem -noout -subject -issuer -serial -dates -fingerprint -sha256
```

The live chain on 2026-12-23: list version 5 with `keysVersion` 3, issued 2026-12-17T13:03:22Z
and expiring 2027-03-17T13:03:22Z (90.0 days); 11 prod, 13 preprod and 23 pilot nodes (47 URLs,
27 distinct operator domains); a key list at version 3 with `threshold` 2 and three custodians,
so one custodian key can be lost without blocking the next list. The files are served with
`cache-control: public, max-age=300, must-revalidate` and an `etag`.

**The one thing you pin.** The seal certificate names EUROPEUM BIPO
(`organizationIdentifier` `VATBE-1011199165`), was issued by the qualified CA `GlobalSign GCC E45
Qualified QSCD Signing CA 2020`, and is valid from 2026-10-28 to **2027-10-29T13:18:03Z**. On
2026-12-23 its SHA-256 fingerprint read
`1E753EE0BE8AB9B09C78F5BB21D8277FA7119B6BF53482F61663261783DD5A2D`. **Read that as a dated
observation, not as a value to copy from here**: a wiki page is not a channel to trust a
fingerprint from. What ADR-0009 found when it checked it:

- the file served at `tnl.ebsi.eu`, the TNL repository, the hub's guide and Europeum's own
  JavaScript library agree on it;
- **the README of the TNL repository prints a different fingerprint** (it starts with `D3CF33FB`),
  which matches no file that Europeum serves. Its other values are right, so it is most likely a
  mistake, but if you follow that README literally your check fails;
- the EU Trusted Lists name the CA that issued it, which is evidence that is not Europeum's own.

An out-of-band confirmation from Europeum would be stronger still (ADR-0009, open question 2).
openvc ships the certificate in `EUROPEUM_SEAL_ANCHORS` (`openvc_ebsi.nodes`). Never download it
at verification time. **It expires**: every pin of it stops working at that instant, so whoever
pins it, openvc included, has to pin its successor before then.

## What verifying it entails

The publisher's own rules (the README's "Verify the list", as ADR-0009 summarises them) are a
checklist. Fail closed on any item that does not hold.

- [ ] `trusted-keys.p7s` is a valid seal over the exact bytes of `trusted-keys.json`, made with the
  **pinned** certificate, and that certificate is inside its validity period. A valid seal made
  with any other certificate does not count, whoever issued it and whatever name it carries.
- [ ] A signature on `tnl.json` counts only if it is valid, made by a custodian key identified by
  its **primary** fingerprint, ECDSA with SHA-256, SHA-384 or SHA-512, over a **binary** document.
- [ ] **Any invalid signature rejects the file.** Signers that are not allowed are ignored. A key
  that signs twice counts once.
- [ ] At least `threshold` **distinct** custodians signed `tnl.json`.
- [ ] `tnl.json` validates against the JSON Schema the README prints.
- [ ] `expires` is in the future and at most 90 days after `issued`; `issued` is not in the
  future (the publisher allows 5 minutes of skew).
- [ ] `keysVersion` does not exceed the key list's `version`.
- [ ] `version` exceeds the last one you accepted; equal only if the bytes are identical (next
  section).
- [ ] Every node URL is a bare `https://` origin (no path, port or credentials) that starts with
  its environment's prefix (`https://api-pilot.ebsi.`, `https://api-preprod.ebsi.`,
  `https://api.ebsi.`) and appears once.
- [ ] Keep the last accepted list until its own `expires`; refresh about hourly with
  `If-None-Match`.
- [ ] Never download the pinned certificate at runtime.

**Method.** The TNL README (2026-12-17) gives the publisher's procedure: OpenSSL 3 or later for
the seal, `gpg` in a throw-away keyring for the custodians' signatures. Authenticate before you
parse: read the custodians' key blocks only after the seal over `trusted-keys.json` has verified,
and `tnl.json` only after the threshold is met. For the seal, this is an independent check of
what `verify_node_list` does:

```sh
# pinned.pem is the certificate YOU pinned, not the copy you have just downloaded
openssl cms -verify -binary -cades -inform DER -in trusted-keys.p7s -content trusted-keys.json \
  -CAfile pinned.pem -partial_chain -purpose any -out /dev/null
```

Measured on 2026-12-23 with OpenSSL 3.5.9 and 4.1.0: exit code 0 for the live files, and 4 for
each of these: one flipped bit in the document, an appended newline, one flipped bit in the
signature, the seal of another version, and a seal by another key whose certificate carries the
same names. It uses the system clock for the certificate's dates and does not look at revocation.
(`/usr/bin/openssl` on macOS is LibreSSL, whose `cms` command cannot do this.)

Whatever you use for the custodians' signatures, run it against tampered copies before you rely
on it. ADR-0009 reports that its (uncommitted) scratch verifier rejected each of these, and a
verifier of yours should too:

- a changed host name in `tnl.json`, one flipped bit, an appended newline;
- one flipped bit inside a signature's `s` value;
- a signature checked against the wrong key;
- only one of the two custodian signatures (below the threshold).

It also found that the same signature presented twice counts as one signer.

## Persist what you accepted

A stateless verifier cannot protect itself from replay: an old list that was validly signed
still verifies, until its own `expires` (at most 90 days later). So persist, for the node list
**and** for the key list, the last accepted `(version, sha256)` pair, and apply one rule to
each:

| Candidate | Decision |
|---|---|
| `version` higher than the pair | accept, then store the new pair |
| `version` equal, same SHA-256 | accept (an hourly re-verification of the list you already hold) |
| `version` equal, different bytes | reject: rollback |
| `version` lower | reject: rollback |

The key list needs its own pair: `trusted-keys.json` carries no expiry, so a stale, validly
signed key list from before a custodian rotation could otherwise be replayed together with an old
custodian key. The key list's own `version` is what to compare, never the node list's
`keysVersion`, which the custodians sign. (As far as ADR-0009 could tell, the README rolls back
`tnl.json` only; treating the key list the same way is ADR-0009's reasoning, not a publisher
rule.) Store the pair only after the
whole chain has been accepted. Nothing can force a caller to store an honest value: starting
again from no stored pair is always possible, and then only a version floor bounds replay:
`verify_node_list` ships two (ADR-0009 D3), and it takes your stored pairs as required arguments.

This is not theoretical. List version 4 is valid until 2027-01-04, and the two custodians who
signed it are still custodians in key list version 3, so under today's key list every signature on
it is good. Only your stored pair, or a floor of 5, refuses it.

## From a verified list to an explicit allow-list

`EbsiHttpClient(allowed_hosts=…)` takes host names, and it stays the primitive. Build the set
from a list you have **already verified**, with these rules:

- **One environment per client, never a union.** The three environments are different ledgers,
  and a pilot host answering a prod resolution is the mix-up the publisher's prefix rule exists
  to stop.
- **Host names only**: strip the `https://`. Re-check that each URL is a bare `https://` origin,
  ASCII, once in the list, with its environment's prefix.
- **Refuse a node URL with a port.** The client's guard admits an origin: `https` on a listed
  host at port 443 only, and no userinfo, so a request to `https://host:9200/…` or
  `https://user@host/…` is `HttpForbiddenHost` before any I/O. The allow-list still holds host
  *names*, so a listed `https://host:9200` stripped to `host` would silently become `host:443`.
  The publisher's rules forbid a port or credentials in a node URL, so a list that contains one
  fails the checklist above; refuse it rather than strip it.
- **Rebuild before the list's `expires`.** A client built by hand has no expiry bound and the
  library offers no grace past it; re-verifying is entirely your job. (`for_nodes`, in the next
  section, binds the client to `expires` for you.)
- **Pass `DidEbsiResolver(..., base=…, didr=DidRegistryCoreV1(), tir=TirCoreV1())` per node.** The
  default base is `api-pilot.ebsi.eu`, the legacy lane, with the v5 adapters.

The snippet runs offline, on a literal sample (the hosts are examples). Its negatives come
first: a list it refuses never becomes a client, and a host outside the set, or another
environment's host, raises `HttpForbiddenHost` before any socket is opened. The positive path
only inspects the host set.

<!-- docs: needs=httpx -->
```python
import re
from datetime import datetime, timezone

from openvc_ebsi.http import EbsiHttpClient, HttpForbiddenHost

# The URL prefix the publisher requires for each environment's nodes.
PREFIX = {"pilot": "https://api-pilot.ebsi.", "preprod": "https://api-preprod.ebsi.",
          "prod": "https://api.ebsi."}
BARE_ORIGIN = re.compile(r"https://[a-z0-9.-]+")      # no port, path, userinfo; ASCII only


def allow_list(verified: dict, environment: str, *, now: datetime) -> frozenset[str]:
    """Host names of ONE environment of a list whose signatures, threshold, rollback and
    schema were already checked elsewhere. Anything unexpected is a ValueError, a list of
    the wrong shape included, so one `except ValueError` means "refuse this list"."""
    try:
        return _hosts(verified, environment, now)
    except (AttributeError, KeyError, TypeError) as exc:    # a missing key, a wrong type
        raise ValueError(f"malformed list ({type(exc).__name__})") from exc


def _hosts(verified: dict, environment: str, now: datetime) -> frozenset[str]:
    if environment not in PREFIX:
        raise ValueError(f"unknown environment {environment!r}")
    expires = datetime.fromisoformat(verified["expires"].replace("Z", "+00:00"))
    if now >= expires:
        raise ValueError("the list has expired: fetch and verify a newer one")
    nodes = verified["environments"].get(environment)
    if not nodes:
        raise ValueError(f"the list has no {environment!r} nodes")
    hosts = []
    for node in nodes:
        url = node["url"]
        if not (BARE_ORIGIN.fullmatch(url) and url.startswith(PREFIX[environment])):
            raise ValueError(f"not a bare https origin of {environment!r}: {url!r}")
        hosts.append(url.removeprefix("https://"))
    if len(set(hosts)) != len(hosts):
        raise ValueError("duplicate host")
    return frozenset(hosts)


def sample(**environments: list[str]) -> dict:
    """A literal stand-in for a verified tnl.json."""
    return {"version": 4, "expires": "2027-01-04T13:33:18Z", "environments": {
        env: [{"url": u, "country": "XX", "organisation": "Example"} for u in urls]
        for env, urls in environments.items()}}


NOW = datetime(2026, 10, 16, 12, 0, tzinfo=timezone.utc)
PROD = ["https://api.ebsi.node-a.example", "https://api.ebsi.node-b.example"]
PREPROD = ["https://api-preprod.ebsi.node-a.example"]


def reason(verified: dict, environment: str, now: datetime = NOW) -> str:
    """Why the list is refused (the test fails if it is not)."""
    try:
        allow_list(verified, environment, now=now)
    except ValueError as exc:
        return str(exc)
    raise AssertionError("the list was accepted")


# Negatives first. A list that is refused never becomes a client:
EXPIRES = "2027-01-04T13:33:18Z"
assert "malformed list" in reason({"version": 4}, "prod")                      # no expiry
assert "malformed list" in reason({"expires": EXPIRES}, "prod")                # no environments
assert "malformed list" in reason({"expires": "2027-01-04T13:33:18", "environments": {
    "prod": [{"url": PROD[0]}]}}, "prod")                                      # naive expiry
assert "malformed list" in reason({"expires": EXPIRES, "environments": {
    "prod": [{"country": "XX"}]}}, "prod")                                     # node without url
assert "malformed list" in reason({"expires": EXPIRES, "environments": {
    "prod": [{"url": 7}]}}, "prod")                                            # url not a string
assert "malformed list" in reason({"expires": EXPIRES, "environments": []}, "prod")  # not a map
assert "bare https origin" in reason(sample(prod=["https://api.ebsi.node-a.example/v1"]), "prod")
assert "bare https origin" in reason(sample(prod=["https://api.ebsi.node-a.example:9200"]), "prod")
assert "bare https origin" in reason(sample(prod=["https://user@api.ebsi.node-a.example"]), "prod")
assert "bare https origin" in reason(sample(prod=["http://api.ebsi.node-a.example"]), "prod")
assert "bare https origin" in reason(sample(prod=["https://api.ebsi.n\u00f6de.example"]), "prod")
assert "bare https origin" in reason(sample(prod=PREPROD), "prod")    # another environment
assert "duplicate host" in reason(sample(prod=[PROD[0], PROD[0]]), "prod")
assert "no 'preprod' nodes" in reason(sample(prod=PROD), "preprod")  # absent from the list
assert "expired" in reason(sample(prod=PROD), "prod",
                           now=datetime(2027, 1, 4, 13, 33, 18, tzinfo=timezone.utc))

# One environment, one client. A host outside the set, or another environment's host,
# is refused by the guard before any socket is opened:
verified = sample(prod=PROD, preprod=PREPROD)
hosts = allow_list(verified, "prod", now=NOW)
with EbsiHttpClient(allowed_hosts=set(hosts)) as http:
    for url in ("https://api.ebsi.node-c.example/v1/alive",          # not listed
                "https://api-preprod.ebsi.node-a.example/v1/alive"):  # listed, but preprod
        try:
            http.get_json(url)
        except HttpForbiddenHost as exc:
            assert type(exc) is HttpForbiddenHost
        else:
            raise AssertionError(f"{url} was not refused")

# The positive path only inspects the set; it makes no request.
assert hosts == {"api.ebsi.node-a.example", "api.ebsi.node-b.example"}
```

## Keep using the nodes: `for_nodes`

The previous section builds an allow-list by hand. `openvc_ebsi.node_client.for_nodes`
([#324](https://github.com/luisgf/openvc/issues/324)) does that work from the result of
`verify_node_list` and adds what a service that keeps its client needs. It needs the `ebsi`
extra (`httpx`); the verifier does not. Build the result as in
[Trust anchors](Trust#which-node-verifying-the-trusted-nodes-list):

<!-- docs: no-run -->
```python
from datetime import datetime, timezone

from openvc.proof.vc_jwt import VcJwtProofSuite
from openvc_ebsi.errors import NodeListExpired
from openvc_ebsi.node_client import NoHealthyNode, for_nodes
from openvc_ebsi.verify import verify_ebsi_badge

suite = VcJwtProofSuite(allow_es256k=True)        # a Core v1 root is signed ES256K


def clock() -> datetime:                          # the wall clock that decides the list's validity
    return datetime.now(timezone.utc)


# result = verify_node_list(..., environment="preprod", now=clock(), ...)   (see Trust anchors)
with for_nodes(result, clock=clock, decode_jwt=suite.peek_claims) as nodes:
    try:
        # the walk runs on ONE node from start to end; if that node fails it runs again, from
        # its first read, on the next one
        badge = nodes.run(lambda session: verify_ebsi_badge(
            token, resolver=session.resolver, proof_suite=suite, trust_anchors={ROOT_TAO}))
    except NodeListExpired:
        ...    # verify a newer list and build a new client: there is no grace and no refresh
    except NoHealthyNode as exc:
        ...    # exc.failures: one NodeFailure(origin, kind, status) per node examined
```

- **The allow-list is exactly the result's hosts**, for the result's one environment. There is no
  `extra_hosts`, no `allowed_hosts` (a `TypeError`), no way to merge two results, and
  `verify_tls` is not exposed. The result is re-validated first (a result can be built by hand):
  a non-empty tuple of bare ASCII `https://host` origins of its environment, none twice, with the
  verifier's own origin rule, else `NodeClientConfigError`. The client then admits `https` at
  port 443 of those hosts only.
- **The list's lifetime travels with the client.** The client carries the result's `expires` and
  the `clock` you inject, and at or after that instant every read raises `NodeListExpired`
  before the cache is consulted and before a socket is opened; the check runs again before every
  retry. **Rebuild the client before `expires`**: the library offers no grace and no refresh. A
  request already on the wire is not interrupted. A `clock` that raises, or returns anything
  but a `datetime`, is `NodeClientConfigError`, never "now".
- **Single-node walks.** `run(walk)` calls `walk(session)`; `session.resolver` is a fresh
  `DidEbsiResolver` on that node whose only fetch refuses (`HttpForbiddenHost`, before any
  socket) a URL that is not on the session's node, whatever an adapter does with a link in a
  body. `self` and `links` carry the answering node's own host, and a node is not known to agree
  with another, so a walk never mixes nodes. **A walk must be re-runnable**, because it is run
  again on the next node: the library's walks are (EBSI is read-only); a walk with effects of its
  own is run again too. A walk that caught a node failure and returned a value is discarded
  anyway.
- **What fails over, and what does not.** A transport error or timeout, a listed name that resolves
  to an address the guard refuses (`HttpForbiddenAddress`), a 429 or 5xx once the
  retries are used up, a 403 (a node's firewall may refuse a client on its User-Agent), a 3xx
  (redirects are never followed), a body past the size cap or the deadline, and a failed health
  check go on to the next node. Nothing of a failing node's answer, a 403's body included, reaches
  a `NodeFailure`, a `NoHealthyNode` or the log line (one `WARNING` per failover: origin, kind and
  status). The shared client still reads up to 16 KiB of an error answer to put a Problem Details
  `type` on `HttpError.problem_type`, an opaque string: `run` does not surface it for a node it
  fails over from, and does for a node's *answer* (a 404 or another 4xx), as does a bare
  `session.get_json`. A node that *answers* does not fail over: a 404, any other 4xx, a
  malformed 200, an expired list, and every error about the content (`AccreditationInvalid`,
  `NoTrustedAnchor`, `IssuerNotTrusted`, and `CredentialTypeMalformed`, raised when the signed
  credential's `type` is neither a string nor a list of strings, before the registry is read)
  propagate at once.
- **A 404 is one node's answer.** It is `HttpNotFound` naming that node, does not mark the node
  unhealthy and does not fail over, so a lagging node can say "not found" about a brand-new DID
  (`NoTrustedAnchor` in the trust walk) until you retry. Confirming it on a second node is not
  built (ADR-0009, open question 5).
- **Health.** `check_health(origin)` is `GET {origin}/v1/alive`: one attempt, never retried,
  never cached; healthy only on a 200 whose body is a JSON object with `health_global` the
  integer `1`. `run` probes a candidate lazily, one at a time, never all of them (EBSI's limit is
  20 requests per second per IP), remembers the verdict for `health_ttl_s` (default 60 s) and
  skips a node that failed a real read for as long. At most `max_nodes` (default 3) candidates
  cost a request per `run`. `policy(origins)` orders them (default: random); what it returns is
  checked, and a name that is not in the result is `NodeClientConfigError`.
- **Arguments are checked up front.** Every argument of `for_nodes` is checked before a pooled
  client is built, and one that is out of range is `NodeClientConfigError`, never an outage in
  `NoHealthyNode` and never a bare exception from the middle of a walk: `timeout_s`,
  `cache_ttl_s` and `health_ttl_s` are numbers of seconds above 0 and at most 10**9;
  `max_response_bytes` an `int` of at least 1; `retry` a `RetryPolicy` with at least one attempt
  and backoffs of 0 or more; `user_agent` 1 to 256 characters of visible ASCII; `cache` something
  with `get` and `set`; `address_guard` an `AddressGuard` or `None`; `health_clock` a clock that
  returns a finite number, at construction and at every reading.
- **The address guard is on by default** (`AddressGuard`; pass `address_guard=None` to switch it
  off): the allow-list matches host *names*, and these are node operators' own domains, so each
  request resolves the name, refuses a node with any non-public address and connects to the
  validated one. It cannot work behind an environment proxy (`HTTPS_PROXY` / `ALL_PROXY`, or the
  system proxy on macOS and Windows): `for_nodes` then raises `HttpAddressGuardUnavailable`
  rather than quietly dropping the control. Unset the proxy, or opt out explicitly. **The health
  probe tests only a node's first address.** The guard gives a request one address per attempt,
  in the resolver's order; a read has several attempts and a probe has one, so a node whose first
  address this host cannot reach (an `AAAA` record first, on a host with no IPv6 route) is
  reported unhealthy, and remembered so for `health_ttl_s`, although its reads would get through
  on the second address. It costs availability, not safety. Where it happens, give
  `AddressGuard(resolver=...)` an answer with a reachable address first.
- **Two attempts per request by default** (`retry` defaults to `RetryPolicy(attempts=2)`, not the
  three of `for_ebsi`): with another node to try, a second retry buys little and costs a dead
  node its timeout. A node that never accepts a connection costs a walk up to 20.25 s with the
  default 10 s timeout, and a `run` over three such nodes up to 60.75 s (virtual-clock
  measurement, backoff at its ceiling; with the three attempts of `for_ebsi` it would be 30.75 s
  and 92.25 s). A node that fails its probe costs one 10 s attempt. `timeout_s` bounds each
  socket operation, not a response's headers, so a node that answers slowly is not covered.
- **It does not give** what the list does not: the list authenticates the *operator* of each
  node, not the content it serves (below).

## What a signed list does not authenticate

The list authenticates the **operator**, not the **data**.

- Registry responses are unsigned JSON from whichever node answers. A dishonest listed node can
  serve another key for a DID, or forged accreditations, and `openvc_ebsi` would verify them.
- The mitigation that exists is comparing the trust-critical reads across nodes. That is a policy
  with a cost (twice the requests, against EBSI's 20 requests per second per IP), and it belongs
  to you. This page prescribes neither a pattern nor a helper: `for_nodes` reads from one node at
  a time and treats a 404 as that node's answer, and whether to confirm one on a second node is
  an open question (ADR-0009, open question 5).
- The chain's real root is one key, the one in Europeum's seal certificate. With it an attacker can
  substitute `trusted-keys.json` (the custodians and the threshold) and then sign any list; the
  two-custodian threshold only protects against compromise of the custodians.
- **Nobody tells openvc that the seal certificate was revoked.** The certificate is pinned, so its
  issuer, its revocation status and the EU Trusted Lists are not consulted. If Europeum loses that
  key, stop using the list, or pass `seal_anchors=` without it, until a release drops the pin.
- The sealed key list names no environment and no purpose. On 2026-12-23 the publisher's test host,
  `tnl-test.ebsi.eu`, served the same bytes as production. A key list for testing, sealed with the
  same certificate, would verify as a production one.
- DNS or certificate compromise of one listed host is not defended. The
  `address_guard=AddressGuard()` guard (opt-in on `EbsiHttpClient` and `for_ebsi`, on by default
  in `for_nodes`) refuses a listed name that resolves to a non-public address and
  connects to the validated address (refused behind an environment proxy); it
  does not stop an attacker who holds a valid certificate for a public address.
- A node that is revoked between two list versions stays trusted until you next refresh. The
  outside bound is the list's `expires` (at most 90 days after `issued`), but a hand-built
  allow-list does not stop at `expires` by itself: the bound is the rebuild interval you enforce.
- Nothing is known about operators' availability: no SLA has been found.

## Do not match patterns

`api.ebsi.*` authenticates nothing. The part after `ebsi.` is whatever domain the operator owns,
so `api.ebsi.attacker.example` needs only a domain the attacker controls, a public certificate
for it (domain validation) and a registry response. A suffix rule fails the other way: none of the
47 node hosts in list version 5 is under `ebsi.eu`, and the 27 operator domains include
second-level and third-party zones (one pilot node is under `trafficmanager.net`, a shared cloud
zone whose takeover profile differs from an operator-owned domain: an inference, not tested).
The publisher's prefix check is useful only *after* a list has been authenticated, where it
stops a node from posing as another environment.

## Known limits on Core v1 today

As of 2026-10-16:

- **Recursive trust needs an opt-in.** The prod and preprod RootTAO accreditations are signed
  `ES256K`. `VcJwtProofSuite.verify` on the preprod one raised `UnsupportedAlgorithm`, because
  the default JOSE allow-list rejects it, so with a default suite `verify_ebsi_badge(...,
  trust_anchors=…)` and `verify_trust_chain` cannot verify a Core v1 root. The maintainer accepted
  an explicit opt-in on 2026-10-16 (ADR-0009, open question 3), and it is implemented
  ([#323](https://github.com/luisgf/openvc/issues/323)): pass `VcJwtProofSuite(allow_es256k=True)`
  as the `proof_suite`. It is verification only, VC-JWT only, and leaves the default list alone;
  the recorded preprod RootTAO verifies with it ([Keys & HSM](Keys-and-HSM#es256k-ebsi-interop-opt-in)).
  One suite serves the leaf badge and every hop, so an opted-in suite also accepts an
  `ES256K`-signed leaf badge. Single-level trust reads the accreditation without verifying its
  signature, with the registry as the anchor, and was never blocked by this: ADR-0009 fed recorded
  v1 bodies, offline, through the unmodified v5 parsers and got a correct issuer record.
- **Prod holds almost nothing.** One seeded issuer, `did:ebsi:z262SoSjWAqmXpaGmzqGnJoc`, whose
  DID document has an empty `verificationMethod`, so recursive trust could not succeed on prod
  even with the `ES256K` opt-in. Preprod holds 244 issuers with real keys. The content will
  change when operators onboard.
- **Hosts inside accreditations are in no environment.** `credentialSchema.id` names
  `api-prod.ebsi.eu` and `api-test.ebsi.eu`. `openvc_ebsi` does not follow them, and a future
  schema fetch must not add them to the node allow-list.
- **A node's front can refuse a client by User-Agent.** `api.ebsi.stsisp.ro` answered curl's
  default User-Agent with a 403 HTML "Web Application Firewall" page (not Problem Details), and a
  client named `openvc-core/<version>` with 200 JSON. If you override `user_agent`, a 403 is a
  reason to try another node, not to abort, and its body is not a Problem Details document.
- **No SLA, pricing or onboarding document** has been found for automated readers.

## What to watch

- **After 2026-10-22**, the day announced for the EBSI Business Launch in Bucharest. This page has
  not been re-checked for what it changed. Look for SLA, pricing and access terms for automated
  readers, a change to the 20 requests per second limit, and a working certificate for
  `api.ebsi.eu`.
- **2027-03-17**: list version 5 expires. Expect a new version before then. If none appears,
  every strict client fails closed.
- **2027-10-29**: the seal certificate expires. Europeum says it will publish the next one before
  then. Upgrade openvc before that date, or pin the successor yourself in `seal_anchors` once you
  have checked it; otherwise `verify_node_list` refuses every list from that instant on.
- **The hub changelog** (<https://hub.ebsi.eu/api/changelog>) for Core API v1 amendments and a
  legacy retirement date, and the [migration guide](https://hub.ebsi.eu/api/migration-guide).
- **The TNL repository and `trusted-keys.json`**: a new key-list `version`, a change of threshold
  or custodians, a new `seal-cert.pem`, and a correction of the README's fingerprint.
- **Prod content**: the single seeded issuer, and `ES256K` in the roots.
