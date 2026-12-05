# RFC 9964 — ML-DSA for JOSE and COSE: official examples

Pinned by `tests/test_pq_rfc9964_vectors.py` (EXPERIMENTAL lanes, ADR-0010 D3/D4).

Source: RFC 9964, **Appendix A "Examples"** — <https://www.rfc-editor.org/rfc/rfc9964.txt>
(fetched 2026-12-05). Each file is one figure, parsed from the plain-text RFC by joining
the wrapped lines of its JSON object and kept verbatim otherwise (no member renamed,
dropped or re-encoded):

| file | RFC 9964 |
|---|---|
| `jose_ml-dsa-44.json` | Appendix A.1, Figure 3 |
| `jose_ml-dsa-65.json` | Appendix A.1, Figure 4 |
| `jose_ml-dsa-87.json` | Appendix A.1, Figure 5 |
| `cose_ml-dsa-44.json` | Appendix A.2, Figure 6 |
| `cose_ml-dsa-65.json` | Appendix A.2, Figure 7 |
| `cose_ml-dsa-87.json` | Appendix A.2, Figure 8 |

Members:

- JOSE: `priv` (hex seed), `jwk` (private AKP JWK; `kid` is its RFC 7638 / RFC 9964 §6
  thumbprint), `jws` (compact JWS), `raw_to_be_signed`, `raw_signature`, `raw_public_key`
  (hex).
- COSE: `priv` (hex seed), `key` (hex COSE_Key carrying `kid` (2) = its RFC 9679 COSE
  Key Thumbprint, `kty` 7, `alg`, `pub` (-1) and the seed `priv` (-2)), `key_diag`,
  `sign1` (hex, tagged `#6.18` COSE_Sign1), `sign1_diag`, `raw_to_be_signed`,
  `raw_signature`, `raw_public_key` (hex). The `*_diag` strings are the RFC's CBOR
  diagnostic notation, informative only (line-joining may have dropped a space in them).
