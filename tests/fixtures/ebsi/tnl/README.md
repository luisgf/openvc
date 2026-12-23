# Real EBSI Trusted Nodes List (TNL) golden fixtures

Recorded **production artifacts**, vendored byte-for-byte so the TNL verifier
(`openvc_ebsi.nodes`, ADR-0009), its CMS reader for the qualified seal (`openvc_ebsi._cms`) and
its OpenPGP reader (`openvc_ebsi._openpgp`) are held to what Europeum actually signs instead of
to our own round-trip (the chains that `tests/test_ebsi_tnl_synthetic.py` and
`tests/test_ebsi_tnl_seal.py` make only prove "we agree with ourselves"). **Do not edit them:**
the signatures cover the exact bytes, so any change breaks the chain by design, and
`tests/test_ebsi_tnl_golden.py` pins the SHA-256 of every file below.

A file with no version in its name is what `tnl.ebsi.eu` serves now. A file with one
(`tnl.v4.json`, `trusted-keys.v1.json`, ...) is an earlier document, kept because it is a
**real replay vector**.

## The live chain, 2026-12-23

Retrieved on **2026-12-23** (HTTP `date` headers 09:10:41 to 09:10:42 GMT) with plain HTTPS
`GET`s on `tnl.ebsi.eu` (`curl --proto =https`, no authentication, no redirects). Each answer
was `200`, `cache-control: public, max-age=300, must-revalidate`, and its `ETag` is the
SHA-256 of the body.

| file | source | bytes | sha256 |
|---|---|---|---|
| `tnl.json` | <https://tnl.ebsi.eu/tnl.json> | 7329 | `61b914cb873041fbbd9ec08aa7fe554f7248a6a35f7d3e1f32063089d6b29c35` |
| `tnl.json.sig` | <https://tnl.ebsi.eu/tnl.json.sig> | 266 | `8ef48054d6de0fd80a9dfa6244644c7c3245ac08cb229c07c704bd5b21169d25` |
| `trusted-keys.json` | <https://tnl.ebsi.eu/trusted-keys.json> | 2410 | `82204989359a6c7b0482c6ccc9e82e2707ac728051cc85d3701f961a7f01a70f` |
| `trusted-keys.p7s` | <https://tnl.ebsi.eu/trusted-keys.p7s> | 2812 | `3cf7e1baf213c4f41a217d84e7d4900de9668dd2c3a1d0c10d69295a442f7900` |
| `seal-cert.pem` | <https://tnl.ebsi.eu/seal-cert.pem> | 2232 | `f6940246eccad130dca3261078e1cdb4ebd84b6091fd60b84db85aa6fbdf9a38` |

- `tnl.json`: `version` **5**, `keysVersion` **3**, `issued` `2026-12-17T13:03:22Z`, `expires`
  `2027-03-17T13:03:22Z` (exactly 90.0 days). `pilot` 23, `preprod` 13, `prod` 11 nodes: 47 in
  all, none under `*.ebsi.eu`.
- `trusted-keys.json`: `version` **3**, `threshold` **2**, three custodians. The first two are
  the custodians of version 1; the third key was created on 2026-12-14. **The third key block
  has two empty lines after its BEGIN line** where the others have one.
- `tnl.json.sig`: two v4 binary signatures (ECDSA, SHA-256), by the first two custodians.
- `trusted-keys.p7s`: the qualified electronic seal over `trusted-keys.json`, described next.

All five are byte-identical to `public/` in
<https://gitlab.com/europeum/public/trusted-nodes-list> at commit
`287cac02815b5626fa6929ebe0384b80c5c4124e` (`main` on 2026-12-23). `trusted-keys.json.sig` and
`keylist-key.asc`, which the list used until December 2026, now answer 404.

## The seal

`trusted-keys.p7s` is a CMS `SignedData` in DER, **detached** (id-data, no content), at the
CAdES baseline level **B-B** (no time-stamp and no other unsigned attribute): one embedded
certificate, no revocation data, one signer named by issuer and serial number, SHA-256, RSA
PKCS #1 v1.5 (`rsaEncryption`, NULL parameters) with a 4096-bit key. Its signed attributes are
content-type, signing-time (2026-12-15T14:18:28Z), message-digest, S/MIME Capabilities and
signing-certificate-v2. OpenSSL 3.5.9 and 4.1.0 accept it (`cms -verify`, also with `-cades`).

`seal-cert.pem` holds the same certificate as the seal: subject `EUROPEUM BIPO`,
`organizationIdentifier` `VATBE-1011199165`; issuer `GlobalSign GCC E45 Qualified QSCD Signing
CA 2020`; serial `57DB01CBFCAA64EE629D135E`; key usage contentCommitment only; valid from
2026-10-28T13:18:03Z to **2027-10-29T13:18:03Z**. It is the certificate the wheel pins
(`EUROPEUM_SEAL_ANCHORS`), and its SHA-256 fingerprint (of the DER) is

`1E753EE0BE8AB9B09C78F5BB21D8277FA7119B6BF53482F61663261783DD5A2D`

### How far that pin was checked (2026-12-23)

1. **Europeum's own channels.** The served file, the copy in the public repository, the guide in
   the hub documentation (repository `europeum/public/hub`, commit `ec7df665`, 2026-12-21) and the
   certificate pinned by Europeum's JavaScript library (`@europeum-ebsi/trusted-nodes-list`
   1.0.0-rc.3) agree on it, and so does the certificate hash signed inside both seals.
2. **One published value disagrees.** The README of the list's repository (commit `3f71f50b`,
   2026-12-17) prints `D3CF33FBEF19B1F3825C73457E4573952A39AFF5C434CB4502CA1BC49A7DABD6` as the
   fingerprint to expect. It is not the SHA-256 of any file Europeum serves, nor of this
   certificate's DER, PEM or public key. Every other value in that table (subject, identifier,
   issuer, serial number, dates) matches the certificate. Most likely a mistake in the README,
   but that is a guess: **do not use that README as evidence for the pin.**
3. **Evidence that is not Europeum's.** The EU List of Trusted Lists (sequence 400) verifies under
   the signer recorded in `../../trustlist/real/`; the Belgian list it points to (sequence 85)
   lists the issuing CA as a granted CA/QC service; that CA's key verifies this certificate, and
   the CA's CRL of 2026-12-22 does not list its serial number. This was done by hand and is not a
   test; the library checks none of it at run time.

Whoever changes the pin must redo this comparison.

## Earlier documents

| file | source | bytes | sha256 |
|---|---|---|---|
| `trusted-keys.v2.json` | the public repository at commit `ee3184ad23d2fefefd9b51194e1f94169df23866` ("Trusted keys v2", 2026-12-14) | 1811 | `c2725d37887cb383136823356c665b08671fa1394e015239b3877260d9d6d2e8` |
| `trusted-keys.v2.p7s` | the same commit | 2812 | `c7e49d261e714f2d7becf9cee331ca03bd3cdb4a09582eb353071cdf317691a7` |
| `tnl.v4.json` | <https://tnl.ebsi.eu/tnl.json> on 2026-10-16 | 7068 | `ebff3ba5b210806d1bd0b302222d81e383312b3cdf068525a143d7a2a7d2fcb1` |
| `tnl.v4.json.sig` | <https://tnl.ebsi.eu/tnl.json.sig> on 2026-10-16 | 266 | `1d0438b2c82493786cd026a74db9b6b8f7d6c300b124cab00781ef639c1f7ff5` |
| `trusted-keys.v1.json` | <https://tnl.ebsi.eu/trusted-keys.json> on 2026-10-16 | 1811 | `2e0f5f1bca81acebb602786137021f86a6a41fa4d6bfa40686c7dc37211f22ea` |
| `trusted-keys.v1.json.sig` | <https://tnl.ebsi.eu/trusted-keys.json.sig> on 2026-10-16 | 147 | `db1200d9f8d2cfeb8a47e9960245be3457d47c9ae94de850b61926cc2e2ceff0` |
| `keylist-key.asc` | <https://tnl.ebsi.eu/keylist-key.asc> on 2026-10-16 | 1152 | `a222771cb519abd48df677519caa7c3614219b9a15885c6ca232ad05f65908e5` |
| `tnl.v3.json` | the public repository at commit `17f57983f49232a5cd494844f635671c6caa3d25` ("sign tnl v3", 2026-10-05) | 4498 | `62dc15d78416c15093f64314e99a841e00dac3e7e1c5f12e414e794e84e33b60` |
| `tnl.v3.json.sig` | the same commit | 266 | `d130f29387bb55c4a57a73e17ea532b8f0867127043c5c52c2bdef423d436105` |

- **`tnl.v4.json` is a live replay vector until 2027-01-04T13:33:18Z.** Its two signers are
  custodians in key list 3 as well, so under the current key list every signature on it is good
  and it has not expired: only the version floor (or the caller's stored version) refuses it.
- **Key list 2 is sealed**, by the same certificate as version 3: only the version floor (or the
  stored version) refuses it. It holds the same two custodians as version 1.
- **Key list 1 is the only one signed with OpenPGP**, by `keylist-key.asc` (v4 ECDSA over NIST
  P-256, created `2026-09-30T09:13:54Z`, fingerprint `ACCC82E5FC8902F114929481747CB65CFB7574F9`).
  With `tnl.v4.json` it is the chain the deprecated `keys_sig=` / `anchor=` lane is tested on.
  On 2026-10-16 that fingerprint agreed across the served file (recomputed, and by GnuPG
  2.5.24), the issuer named inside `trusted-keys.v1.json.sig`, the repository and its README at
  commit `dbc87dbb`: all of them Europeum's own channels.
- `tnl.v3.json` (issued `2026-10-05T13:16:59Z`, expired `2026-12-15T13:16:59Z`) is **not** a
  rollback vector. Its nodes are bare URL strings, while later versions use `{url, country,
  organisation}` objects, so the schema gate is what refuses it (`NodeListMalformed`). It is kept
  as one more pair of real signatures over different bytes.
- Two of the three signatures recorded on 2026-10-16 have an `s` above n/2: a "canonical s" rule
  would reject real signatures, and the reader has none.

## Things a maintainer should know before merging

- **Personal data.** Each custodian key block (two in key lists 1 and 2, three in key list 3) and
  `keylist-key.asc` hold one OpenPGP User ID packet, **8 packets in all, 4 distinct
  identities**, each shaped like a name and an e-mail address. They are public, signed or sealed
  by Europeum and covered by the signatures, so they cannot be removed without breaking the
  chain. They are deliberately not reproduced here, in any test or in the changelog. Replacing
  the real chain by a synthetic one is a decision for the maintainer.
- **Licence.** The list's repository declares none (GitLab reported no licence, and the tree has no
  licence file). The files are public artifacts served for clients to verify; their licence is
  therefore unknown, not permissive.
- **Clock-window traps.** `tnl.json` expires `2027-03-17T13:03:22Z` and the seal certificate
  `2027-10-29T13:18:03Z`. Every test injects its own `now` inside both windows (usually
  `2026-12-23T12:00:00Z`), so the suite does not go red on those days; a test that reads the wall
  clock would.
- **Refreshing.** Fetch the five live files again and update the first table and the digests
  pinned in `tests/test_ebsi_tnl_golden.py`. Rename the documents they replace to `*.vN.*` when
  they make a replay vector. Raise `LIST_VERSION_FLOOR` and `KEYS_VERSION_FLOOR` only to versions
  EBSI has published (a floor above the live version is an outage). If `seal-cert.pem` changed,
  the live file is **not** evidence for the new pin: repeat the comparison above first.
