# ADR-0010 — Post-quantum rollout: ML-DSA across JOSE, COSE, X.509 and Data Integrity

**Status:** Accepted (plan). Extends [ADR-0004](ADR-0004-ml-dsa-design.md).
**Date:** 2026-12-05
**Context owner:** `openvc.keys`, `openvc.proof.*`, `openvc.cose`, `openvc.mdoc`,
`openvc.x5c`, `openvc.did.did_key`, `openvc.trustlist.xades`

## Context

ADR-0004 shipped ML-DSA (RFC 9964) as an experimental opt-in for **VC-JWT and SD-JWT VC
only**. Everything else in openvc is still classical: VP-JWT, the Token Status List,
COSE/mso_mdoc, the x5c/X.509 chains, the Data Integrity suites, `did:key`, the XAdES
trust-list check and JWE. The EU coordinated PQC roadmap (23 Jun 2025) asks for pilots
of high-risk use cases by **31.12.2026** and migration by **31.12.2030**; ETSI TS 119 312
V2.1.1 (2026-06) now recommends pure ML-DSA for eIDAS signatures.

This ADR decides **what to add now and what to leave out**. The rule is: **implement
only identifiers that a published RFC, an IANA registry or a W3C TR defines**. Where only
an individual or WG draft exists, record it here and do not build it.

## Evidence (primary sources, checked 2026-12-05)

| Area | Source | Status | Identifiers |
|---|---|---|---|
| JOSE ML-DSA | RFC 9964 (May 2026) + IANA JOSE | **Registered** | `alg` `ML-DSA-44/65/87`; `kty` `AKP` (`pub`, `priv` = 32-byte seed, `alg` REQUIRED in the key) |
| JWK thumbprint (AKP) | RFC 9964 §6 | **Registered** | required members, lexicographic: `alg`, `kty`, `pub` |
| COSE ML-DSA | RFC 9964 + IANA COSE | **Registered** | alg ML-DSA-44 = **-48**, -65 = **-49**, -87 = **-50**; kty AKP = **7**; `pub` = **-1**, `priv` = **-2** |
| ML-DSA signing mode | RFC 9964, ETSI TS 119 312 | **Registered** | pure ML-DSA (FIPS 204 Alg. 2), empty `ctx`; HashML-DSA excluded |
| X.509 ML-DSA | RFC 9881 | **Published** | id-ml-dsa-44/65/87 = 2.16.840.1.101.3.4.3.17/18/19 |
| W3C DI | Quantum-Resistant Cryptosuites v1.0, **FPWD 2026-06-16** | **Draft (experimental)** | `mldsa44-rdfc-2024`, `mldsa44-jcs-2024` (FPWD); `mldsa65-*` only in the Editor's Draft. proofValue and publicKeyMultibase are multibase **base64url-no-pad (`u`)**; hash SHA-256 for ML-DSA-44, SHA-384 for ML-DSA-65 |
| Multicodec | multiformats table.csv | **Draft** | `mldsa-44-pub` 0x1210, `mldsa-65-pub` 0x1211, `mldsa-87-pub` 0x1212 |
| XML-DSig ML-DSA | draft-eastlake-rfc9231bis-xmlsec-uris-11 (signxml 5.4.0) | **Draft** | `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-{44,65,87}` |
| SLH-DSA JOSE/COSE | draft-ietf-cose-sphincs-plus-11 | **Draft**; requested COSE values -51/-52 **collide** with ESP384/ESP512 | none usable |
| Composite ML-DSA JOSE/COSE | draft-ietf-jose-pq-composite-sigs-07 | **Draft** (RFC 10073 covers X.509 only) | none usable |
| PQ JWE (ML-KEM / HPKE-PQ) | draft-ietf-jose-hpke-encrypt-22 (DHKEM suites only), draft-ietf-hpke-pq-05, draft-ietf-cose-pqc-kem-01 (COSE-only) | **No JOSE PQ `alg`/`enc` exists**, registered or proposed | none usable |
| OpenID4VP 1.0 / HAIP 1.0 / EUDI ARF 3.0 | final specs | No PQ requirement | ES256, ECDH-ES P-256 |

Library floor (pyca/cryptography changelog):

- ML-DSA and ML-KEM in the PyPI wheels: **48.0.0** (OpenSSL ≥ 3.5).
- `sign_mu` and X.509 signed with ML-DSA: **49.0.0**.
- `x509.verification` accepting ML-DSA by default: **50.0.0**.
- SLH-DSA: **not shipped** in any release.
- PyJWT 2.15.1: **no** ML-DSA. That is why ADR-0004 D4 verifies through `keys.verify_signature`.
- signxml **5.4.0** adds ML-DSA.

## Decisions

### D1 — Same opt-in discipline as ADR-0004
- Every new PQ path is off by default and enabled with an explicit `allow_pq=True`. The check is `type(x) is bool`, as in `VcJwtProofSuite`.
- The flag only adds the ML-DSA identifiers to an allow-list, and that allow-list is checked before any crypto.
- Docstrings and the CHANGELOG mark these paths "experimental".

### D2 — Dependency floors
- `pq` extra: `cryptography>=50`, which brings ML-DSA, `sign_mu` and ML-DSA X.509 path validation.
- `trustlist` extra: `signxml>=5.4.0`.
- The core floor stays `cryptography>=45` (the dependency-light promise, ADR-0004 D2). Every PQ path probes its capability at runtime (`mldsa_available()`) and fails with a typed error.

### D3 — JOSE completion (RFC 9964, registered)
- **Key binding:** `keys.verify_signature` refuses an AKP key whose `alg` member is missing or differs from the header `alg`, because RFC 9964 makes `alg` REQUIRED in an AKP key. This closes a cross-parameter-set key confusion.
- **Key layer:**
  - `canonical_public_jwk` / `jwk_thumbprint` accept AKP with the RFC 9964 §6 member set (`alg`, `kty`, `pub`).
  - A public AKP JWK carrying `priv` is refused.
- **VP-JWT:** `VpJwtProofSuite(allow_pq=...)`. A holder with an ML-DSA key can present.
- **Key Binding JWT:** the KB-JWT inside SD-JWT VC accepts an AKP `cnf.jwk` when the suite was built with `allow_pq=True`.
- **Token Status List:** `build_status_list_token` signs with an `MLDSASigningKey`. `verify_status_list_token(..., allow_pq=...)` verifies it.

### D4 — COSE / mso_mdoc (RFC 9964, registered)
- `cose.py` gains the PQ map `{-48: ML-DSA-44, -49: ML-DSA-65, -50: ML-DSA-87}`, merged into the allow-list only when `allow_pq=True`.
- COSE_Key kty 7 (AKP), with `pub` at label -1 and `alg` at label 3, converts to an AKP JWK.
- `mdoc` threads `allow_pq` down to the IssuerAuth and DeviceAuth checks.
- The mdoc/EUDI profile is unchanged: ES256 stays the only default.

### D5 — X.509 chains with ML-DSA (RFC 9881)
- `x5c` (the x5c header and the COSE x5chain) maps an ML-DSA leaf public key to its AKP JWK when `allow_pq=True`.
- Chain validation is left to `cryptography>=50`'s `x509.verification`, which already accepts ML-DSA.
- Without the opt-in, an ML-DSA leaf is refused exactly as today, and so is an ML-DSA
  signature or key anywhere else in the chain (see the implementation notes).

### D6 — Data Integrity: `mldsa44-*` / `mldsa65-*` cryptosuites (W3C FPWD, experimental)
This reverses ADR-0004 D8. The W3C FPWD (16 Jun 2026) now fixes the suite names, the hash
and the encodings. It ships behind `allow_pq=True` with the same "experimental" label:
- `mldsa44-jcs-2024` and `mldsa44-rdfc-2024` (FPWD), plus `mldsa65-jcs-2024` and `mldsa65-rdfc-2024` (Editor's Draft only).
- **Hash:** SHA-256 for 44 and SHA-384 for 65.
- **Canonicalization:** RDFC-1.0 and JCS reuse the existing pipelines.
- **proofValue:** multibase `u` (base64url-no-pad). This is not `z`.
- **Verification method:** Multikey `publicKeyMultibase` `u` + multicodec 0x1210 / 0x1211. A JsonWebKey AKP verification method is also accepted, since openvc already resolves JWK verification methods.
- **Golden fixtures:** the spec's own test vectors are pinned if they verify.
- **Not built:** the `*-sd-2024`, `slhdsa*`, `falcon*` and `sqisign*` suites. cryptography has no SLH-DSA, Falcon or SQIsign, and the SD suites depend on draft-only machinery.

### D7 — `did:key` ML-DSA (draft multicodec, experimental)
- `did:key` decodes multicodec 0x1210 / 0x1211 / 0x1212 into an AKP JWK, but only when the resolver is built with `allow_pq=True`.
- The module documents that these code points are still "draft" in the multicodec table and could be reassigned.
- `did:jwk` already works (ADR-0004 D7).

### D8 — XAdES trust lists: ML-DSA verification opt-in (draft URIs)
- When signxml ≥ 5.4 exposes ML-DSA, `verify_xades_enveloped(..., allow_pq=True)` adds the ML-DSA `SignatureMethod`s to the pinned profile.
- The URIs are draft (`…/2026/08/xmldsig-more#ml-dsa-*`), so this follows the same experimental rule.
- If signxml does not expose them as constants, nothing is built and this decision stays open.

### D9 — Not built, with the reason
- **PQ JWE (ML-KEM / X-Wing):** no JOSE PQ `alg`/`enc` identifier exists, registered or proposed, so implementing one would mean inventing a wire format. The HPKE JWE path (draft-ietf-jose-hpke-encrypt, in the RFC Editor queue) is classical DHKEM only.
  - Revisit when a JOSE document registers HPKE suites with KEM 0x0041 (ML-KEM-768) or 0x647A (X-Wing / MLKEM768-X25519). cryptography already ships `hpke.KEM.MLKEM768_X25519`, so the primitive is ready.
  - Until then the "harvest now, decrypt later" risk on OpenID4VP responses stays open, and the docs state it explicitly.
- **SLH-DSA:** not in cryptography, and its COSE values are unassigned (the requested ones collide).
- **Composite / hybrid ML-DSA+EC:** JOSE/COSE draft only. Hybrid assurance is available today by dual-signing (ADR-0004 D9).
- **COSE ML-KEM:** draft, and the mdoc profile does not use it.

## Implementation phases

| Phase | Scope | Files owned |
|---|---|---|
| P0 | ADR, dependency floors, CI PQ leg | `pyproject.toml`, `docs/adr/`, `.github/workflows/ci.yml` |
| P1 | D3 JOSE completion | `keys.py`, `proof/vp_jwt.py`, `proof/sd_jwt.py`, `status/issue.py`, `openid4vci.py` |
| P2 | D4 + D5 COSE, mdoc, X.509 | `cose.py`, `mdoc.py`, `x5c.py` |
| P3 | D6 + D7 Data Integrity, did:key | `proof/di_jcs.py`, `proof/di_ecdsa_rdfc.py`, `proof/data_integrity.py`, `proof/_verify_common.py`, `multibase.py`, `did/did_key.py` |
| P4 | D8 XAdES | `trustlist/xades.py` |
| P5 | Independent standards-conformance review, CHANGELOG, docs | — |

Every phase:
- adds round-trip and negative tests (wrong alg, wrong parameter set, opt-out rejection before crypto, malformed keys);
- skips its tests when `mldsa_available()` is false;
- keeps `pytest`, `flake8 src tests` and `mypy` green.

## Implementation notes (recorded during P1–P4)

- **Thumbprint and `priv`.** `jwk_thumbprint` keeps the RFC 7638 rule that a private key
  and its public half share a thumbprint, as EC `d` already does. The `priv` refusal lives
  in `canonical_public_jwk` and `verify_signature`, the public-key paths.
- **Signing a status token.** `build_status_list_token` also needs `allow_pq=True` to sign
  with ML-DSA. Every PQ path, signing included, is opt-in.
- **X.509 scope of the opt-in (D5).** `allow_pq` gates **every** ML-DSA use in a chain,
  not only the leaf key (D1: every new PQ path is off by default). Without the flag:
  - the leaf key type is checked first, before any chain crypto;
  - a presented certificate (leaf or intermediate) whose `signatureAlgorithm` or SPKI
    algorithm is an RFC 9881 OID (`2.16.840.1.101.3.4.3.17/18/19`) raises `X5cError`
    before path validation, so `cryptography` never runs an ML-DSA verification;
  - an ML-DSA trust anchor is left out of the path-building store (an anchor set of
    ML-DSA roots only is refused), and the verified chain is re-checked defensively.

  This covers `resolve_x5c_key`, `validate_cert_chain` (new `allow_pq` keyword, default
  `False`, so the classical callers — RP registration, LoTE, OpenID4VCI key attestation —
  refuse ML-DSA chains too) and the mdoc `resolve_mdoc_signer` (`MdocTrustError`). An
  earlier draft let an ML-DSA root over a classical leaf validate without the flag; the
  standards review reversed that, and the tests pin the new behaviour.
- **mdoc IssuerAuth refusal type.** An opted-out ML-DSA `IssuerAuth` alg, and any other
  alg outside the COSE allow-list, raises `MdocUnsupportedAlgorithm` (a subclass of
  `MdocSignatureInvalid`): no signature was checked.
- **mldsa-87 has no DI suite.** The spec defines none, so `MldsaRdfcProofSuite` /
  `MldsaJcsProofSuite` refuse an ML-DSA-87 key when signing.
- **RDFC with SHA-384.** For `mldsa65-rdfc-2024` the hash is applied **inside**
  RDFC-1.0 too, which changes the blank-node labels. This is done through pyld's
  `create_hash` hook.
- **W3C test vectors.**
  - All six vectors pass byte-for-byte: FPWD mldsa44-rdfc/jcs, and the ED (commit
    `1440e13`) mldsa44 and mldsa65 in both rdfc and jcs.
  - **Upstream issue 1:** the vectors use a bare `did:key:u…` with no `#fragment` as the
    `verificationMethod`. Under VC Data Integrity that resolves to a DID document, not a
    key. openvc keeps its strict lookup. Filed as
    [w3c/vc-di-quantum-resistant#56](https://github.com/w3c/vc-di-quantum-resistant/issues/56);
    the N-Quads examples losing their final newline is
    [#57](https://github.com/w3c/vc-di-quantum-resistant/issues/57).
  - **Upstream issue 2:** the did:key draft's grammar admits `u`, but its resolve
    algorithm requires `z`. openvc reads `u` only for ML-DSA codes, and only with
    `allow_pq=True`. Filed as
    [w3c-ccg/did-key-spec#77](https://github.com/w3c-ccg/did-key-spec/issues/77).

## Consequences

- **Size.** ML-DSA-44/65/87 signatures are 2420 / 3309 / 4627 bytes, and public keys 1312 / 1952 / 2592 bytes. mdoc and QR transports grow a lot.
- **Conformance pinning.** Two sets of official vectors are pinned:
  - the W3C DI test vectors (FPWD and Editor's Draft), see the implementation notes;
  - the RFC 9964 Appendix A examples for ML-DSA-44/65/87 (`tests/fixtures/rfc9964/`,
    `tests/test_pq_rfc9964_vectors.py`): the JWK thumbprint equals the `kid`, the seed
    derives `pub`, the JWS verifies, the COSE_Key converts, the tagged COSE_Sign1 verifies
    only with `allow_pq=True`, and the COSE_Key `kid` is its RFC 9679 thumbprint.

  The X.509 (RFC 9881) and XAdES lanes are still covered by round-trip tests only.
- **Open risk: confidentiality.** Confidentiality of OpenID4VP responses has no PQ protection until the IETF defines a PQ JWE. See D9.
