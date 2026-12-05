# W3C Quantum-Resistant Cryptosuites — ML-DSA test vectors

Pinned by `tests/test_pq_di_vectors.py` (EXPERIMENTAL suites, ADR-0010 D6).
Only the ML-DSA (`mldsa44-*`, `mldsa65-*`) vectors are kept; SLH-DSA, FALCON, SQIsign
and the `*-sd-2024` vectors are out of scope.

## `fpwd-20260616/` — First Public Working Draft

Source: <https://www.w3.org/TR/2026/WD-vc-di-quantum-resistant-1.0-20260616/>, Appendix A,
extracted from the rendered `<pre>` blocks (fetched 2026-12-05):

| file | spec |
|---|---|
| `unsigned.json` | Example 1 |
| `keys-mldsa44.json` | Example 4 (no seed in the FPWD, only the expanded secret key) |
| `proofConfig-mldsa44-rdfc-2024.txt` | Example 8 |
| `proofConfig-mldsa44-jcs-2024.txt` | Example 12 |
| `transform-rdfc-sha256.txt` | Example 16 |
| `transform-jcs.txt` | Example 19 |
| `hashing-combined.json` | Example 20 |
| `signed-mldsa44-rdfc-2024.json` | Example 21 |
| `signed-mldsa44-jcs-2024.json` | Example 22 |

The HTML rendering drops the final newline of the two N-Quads files; it was restored
(the spec's own Example 20 hashes only match with it).

## `ed/` — Editor's Draft

Source: <https://github.com/w3c/vc-di-quantum-resistant>, `testVectors/` at commit
`1440e138f7a156ca7a6cabc85044ee1610fa1f04` (2026-12-04), byte-for-byte:
`inputs/employmentAuth.json`, `inputs/KeysMLDSA.json`, `commonAlgs/hashing-combined.json`,
`commonAlgs/proofConfig-mldsa{44,65}-{rdfc,jcs}-2024.txt`,
`commonAlgs/transform-{jcs-sha256,rdfc-sha256,rdfc-sha384}.txt`,
`mldsa{44,65}-{rdfc,jcs}-2024/signed-*.json`. The ED regenerated the keys, so its
ML-DSA-44 vectors differ from the FPWD's; `mldsa65-*` exist only here.

The `https://w3id.org/citizenship/v4rc1` context is the copy already vendored in
`tests/fixtures/ecdsa_sd/citizenship-v4rc1.json`.
