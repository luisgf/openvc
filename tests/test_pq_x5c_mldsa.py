"""
tests/test_pq_x5c_mldsa.py — EXPERIMENTAL ML-DSA X.509 chains (RFC 9881, ADR-0010 D5).

Real ML-DSA root -> leaf chains built with ``cryptography`` (>= 49 signs X.509 with ML-DSA;
>= 50 path-validates it). With ``allow_pq=True`` the leaf maps to its RFC 9964 AKP JWK;
without it an ML-DSA leaf is refused exactly as an RSA one is, and any ML-DSA certificate
in the chain (signature or key) is refused, and an ML-DSA anchor not used, before path
validation.
"""
from __future__ import annotations

import base64
import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from openvc import x5c
from openvc.keys import mldsa_available, verify_signature

pytestmark = pytest.mark.skipif(
    not mldsa_available(), reason="ML-DSA needs cryptography>=48 built against OpenSSL>=3.5")

NOW = dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc)
ISS = "https://issuer.example"
_CLS = {"ML-DSA-44": "MLDSA44PrivateKey", "ML-DSA-65": "MLDSA65PrivateKey",
        "ML-DSA-87": "MLDSA87PrivateKey"}
_OID = {"ML-DSA-44": "2.16.840.1.101.3.4.3.17", "ML-DSA-65": "2.16.840.1.101.3.4.3.18",
        "ML-DSA-87": "2.16.840.1.101.3.4.3.19"}
ALGS = list(_CLS)


def _mldsa_key(alg):
    from cryptography.hazmat.primitives.asymmetric import mldsa
    return getattr(mldsa, _CLS[alg]).generate()


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "UT"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject_cn, issuer_cn, pub, signer, *, ca, san=ISS):
    builder = (x509.CertificateBuilder()
               .subject_name(_name(subject_cn)).issuer_name(_name(issuer_cn))
               .public_key(pub).serial_number(x509.random_serial_number())
               .not_valid_before(NOW - dt.timedelta(days=30))
               .not_valid_after(NOW + dt.timedelta(days=30))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ca:
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=False, content_commitment=False, key_encipherment=False,
            data_encipherment=False, key_agreement=False, key_cert_sign=True, crl_sign=True,
            encipher_only=False, decipher_only=False), critical=True)
    else:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(san)]), critical=False)
    # ML-DSA signs the TBS itself (pure mode): no separate hash algorithm
    algorithm = hashes.SHA256() if isinstance(signer, ec.EllipticCurvePrivateKey) else None
    return builder.sign(signer, algorithm)


def _chain(root_alg, leaf_alg):
    root_key = _mldsa_key(root_alg)
    root = _cert("pq root", "pq root", root_key.public_key(), root_key, ca=True)
    leaf_key = _mldsa_key(leaf_alg)
    leaf = _cert("pq leaf", "pq root", leaf_key.public_key(), root_key, ca=False)
    return root, leaf, leaf_key


def _b64(cert):
    return base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()


@pytest.mark.parametrize("alg", ALGS)
def test_mldsa_chain_resolves_to_akp_jwk_with_opt_in(alg):
    root, leaf, leaf_key = _chain(alg, alg)
    assert leaf.signature_algorithm_oid.dotted_string == _OID[alg]          # RFC 9881
    jwk = x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[root], now=NOW, allow_pq=True)
    assert set(jwk) == {"kty", "alg", "pub"} and jwk["kty"] == "AKP" and jwk["alg"] == alg
    sig = leaf_key.sign(b"msg")
    assert verify_signature(alg=alg, public_jwk=jwk, signing_input=b"msg", signature=sig)


@pytest.mark.parametrize("alg", ALGS)
def test_mldsa_leaf_refused_without_opt_in(alg):
    root, leaf, _ = _chain(alg, alg)
    with pytest.raises(x5c.X5cError, match="not EC P-256"):
        x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[root], now=NOW)
    with pytest.raises(x5c.X5cError):
        x5c.leaf_public_jwk(leaf)
    assert x5c.leaf_public_jwk(leaf, allow_pq=True)["alg"] == alg


def test_mixed_parameter_sets_root87_leaf44():
    root, leaf, _ = _chain("ML-DSA-87", "ML-DSA-44")
    jwk = x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[root], now=NOW, allow_pq=True)
    assert jwk["alg"] == "ML-DSA-44"


def _ec_key():
    return ec.generate_private_key(ec.SECP256R1())


def _no_path_validation(monkeypatch):
    """Make any path validation fail the test: the refusals below must come first."""
    from cryptography.x509 import verification

    class Boom:
        def __init__(self, *a, **k):
            raise AssertionError("path validation ran")
    monkeypatch.setattr(verification, "PolicyBuilder", Boom)


def test_mldsa_root_over_p256_leaf_refused_without_opt_in(monkeypatch):
    # ADR-0010 D1/D5: an ML-DSA chain signature is a PQ path too, so it is opt-in; the
    # leaf is P-256 but it is *signed* with ML-DSA (RFC 9881 signatureAlgorithm)
    root_key = _mldsa_key("ML-DSA-65")
    root = _cert("pq root", "pq root", root_key.public_key(), root_key, ca=True)
    leaf_key = _ec_key()
    leaf = _cert("ec leaf", "pq root", leaf_key.public_key(), root_key, ca=False)
    jwk = x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[root], now=NOW, allow_pq=True)
    assert jwk["kty"] == "EC" and jwk["crv"] == "P-256"
    _no_path_validation(monkeypatch)
    with pytest.raises(x5c.X5cError, match="leaf certificate uses ML-DSA.*allow_pq"):
        x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[root], now=NOW)
    with pytest.raises(x5c.X5cError, match="allow_pq"):
        x5c.validate_cert_chain(leaf, [], trust_anchors=[root], now=NOW)


def test_mldsa_signed_intermediate_refused_without_opt_in(monkeypatch):
    # P-256 leaf <- P-256 intermediate (signed by an ML-DSA root) <- ML-DSA root
    root_key = _mldsa_key("ML-DSA-44")
    root = _cert("pq root", "pq root", root_key.public_key(), root_key, ca=True)
    inter_key = _ec_key()
    inter = _cert("ec inter", "pq root", inter_key.public_key(), root_key, ca=True)
    leaf_key = _ec_key()
    leaf = _cert("ec leaf", "ec inter", leaf_key.public_key(), inter_key, ca=False)
    chain = [_b64(leaf), _b64(inter)]
    assert x5c.resolve_x5c_key(chain, ISS, trust_anchors=[root], now=NOW, allow_pq=True)
    _no_path_validation(monkeypatch)
    with pytest.raises(x5c.X5cError, match="intermediate #1 certificate uses ML-DSA"):
        x5c.resolve_x5c_key(chain, ISS, trust_anchors=[root], now=NOW)


def test_mldsa_key_intermediate_refused_without_opt_in(monkeypatch):
    # the intermediate is EC-signed but carries an ML-DSA key (so it would ML-DSA-verify
    # the leaf); refused on its key OID even before the leaf's signature is looked at
    root_key = _ec_key()
    root = _cert("root", "root", root_key.public_key(), root_key, ca=True)
    inter_key = _mldsa_key("ML-DSA-44")
    inter = _cert("pq inter", "root", inter_key.public_key(), root_key, ca=True)
    _no_path_validation(monkeypatch)
    with pytest.raises(x5c.X5cError, match="intermediate #1 certificate uses ML-DSA"):
        x5c.validate_cert_chain(root, [inter], trust_anchors=[root], now=NOW)


def test_mldsa_anchor_not_used_without_opt_in():
    ec_root_key = _ec_key()
    ec_root = _cert("root", "root", ec_root_key.public_key(), ec_root_key, ca=True)
    leaf_key = _ec_key()
    leaf = _cert("leaf", "root", leaf_key.public_key(), ec_root_key, ca=False)
    pq_root, _, _ = _chain("ML-DSA-44", "ML-DSA-44")
    # a classical chain still validates when the anchor set also holds an ML-DSA root
    assert x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[pq_root, ec_root], now=NOW)
    # an anchor set of ML-DSA roots only is refused before any crypto
    with pytest.raises(x5c.X5cError, match="every trust anchor uses ML-DSA"):
        x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[pq_root], now=NOW)
    # with the opt-in the ML-DSA anchor is a candidate again (and does not match here)
    with pytest.raises(x5c.X5cError, match="did not validate"):
        x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[pq_root], now=NOW, allow_pq=True)


@pytest.mark.parametrize("alg", ALGS)
def test_mldsa_leaf_key_refused_before_chain_validation(monkeypatch, alg):
    root, leaf, _ = _chain(alg, alg)
    der = [leaf.public_bytes(serialization.Encoding.DER)]
    _no_path_validation(monkeypatch)
    with pytest.raises(x5c.X5cError):
        x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[root], now=NOW)
    with pytest.raises(x5c.X5cError):
        x5c.resolve_mdoc_signer(der, trust_anchors=[root], now=NOW)


@pytest.mark.parametrize("flag", [1, "true", None])
def test_validate_cert_chain_allow_pq_must_be_bool(flag):
    root, leaf, _ = _chain("ML-DSA-44", "ML-DSA-44")
    with pytest.raises(x5c.X5cError, match="allow_pq must be"):
        x5c.validate_cert_chain(leaf, [], trust_anchors=[root], now=NOW, allow_pq=flag)
    x5c.validate_cert_chain(leaf, [], trust_anchors=[root], now=NOW, allow_pq=True)


def test_untrusted_mldsa_root_rejected():
    _, leaf, _ = _chain("ML-DSA-44", "ML-DSA-44")
    other, _, _ = _chain("ML-DSA-44", "ML-DSA-44")
    with pytest.raises(x5c.X5cError, match="did not validate"):
        x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[other], now=NOW, allow_pq=True)


def test_mldsa_leaf_issuer_binding_still_enforced():
    root, leaf, _ = _chain("ML-DSA-44", "ML-DSA-44")
    with pytest.raises(x5c.X5cError, match="not bound"):
        x5c.resolve_x5c_key([_b64(leaf)], "https://other.example", trust_anchors=[root],
                            now=NOW, allow_pq=True)


def test_p256_leaf_unchanged_with_opt_in():
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = _cert("root", "root", root_key.public_key(), root_key, ca=True)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = _cert("leaf", "root", leaf_key.public_key(), root_key, ca=False)
    a = x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[root], now=NOW)
    b = x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[root], now=NOW, allow_pq=True)
    assert a == b


@pytest.mark.parametrize("flag", [1, 0, "true", None])
def test_allow_pq_must_be_exactly_bool(flag):
    root, leaf, _ = _chain("ML-DSA-44", "ML-DSA-44")
    with pytest.raises(x5c.X5cError, match="allow_pq"):
        x5c.resolve_x5c_key([_b64(leaf)], ISS, trust_anchors=[root], now=NOW, allow_pq=flag)
    with pytest.raises(x5c.X5cError, match="allow_pq"):
        x5c.leaf_public_jwk(leaf, allow_pq=flag)
    der = [leaf.public_bytes(serialization.Encoding.DER)]
    with pytest.raises(x5c.X5cError, match="allow_pq"):
        x5c.resolve_mdoc_signer(der, trust_anchors=[root], now=NOW, allow_pq=flag)
