"""
tests/test_x5c_leaf_policy.py — what the leaf of a credential signer's chain must allow (#399).

Path validation relaxes the whole end-entity profile (``ee_policy=permit_all``) to drop the TLS
EKU, so it checks neither ``keyUsage`` nor ``basicConstraints`` on the leaf. openvc does: a
``KeyUsage``, when present, must assert ``digitalSignature`` or ``contentCommitment`` (JOSE
``x5c``), or ``digitalSignature`` (mdoc ``x5chain``), and a JOSE signer must not be a CA
certificate. ``contentCommitment`` alone is the setting ETSI EN 319 412-3 recommends for a seal
certificate (table 1 of EN 319 412-2, type A), the kind that signs a qualified attestation.
``validate_cert_chain`` alone is unchanged. ``tests/`` is not a package, so the builders are
local.
"""
from __future__ import annotations

import asyncio
import base64
import datetime as dt
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from openvc import VerificationPolicy, verify_credential
from openvc.aio import verify_credential_async
from openvc.keys import P256SigningKey, mldsa_available
from openvc.proof._jws import sign_compact
from openvc.verify import KeyResolutionFailed
from openvc.x5c import X5cError, resolve_mdoc_signer, resolve_x5c_key, validate_cert_chain

ISS = "https://issuer.example"
KU_OID = x509.ObjectIdentifier("2.5.29.15")
BC_OID = x509.ObjectIdentifier("2.5.29.19")
DS_EKU = x509.ExtendedKeyUsage([x509.ObjectIdentifier("1.0.18013.5.1.2")])
SAN = x509.SubjectAlternativeName([x509.UniformResourceIdentifier(ISS)])
BAD_DER = b"\xff\xff\xff"

NO_SIGN = "keyUsage allows neither digitalSignature nor contentCommitment"
NO_DS = "keyUsage does not allow digitalSignature"
IS_CA = "is a CA certificate"
POLICY = VerificationPolicy(require_status=False)


def _ku(*bits):
    names = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
             "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only")
    assert set(bits) <= set(names)
    return x509.KeyUsage(**{name: name in bits for name in names})


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "UT"),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject, issuer, pub, signer, *, bc, ku, extra=(), critical=True):
    """*bc*: True / False for ``basicConstraints CA``, ``None`` to omit it, or an extension
    object. *ku*: a ``KeyUsage`` / extension object, or ``None``."""
    now = dt.datetime.now(dt.timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(_name(subject)).issuer_name(_name(issuer))
               .public_key(pub).serial_number(x509.random_serial_number())
               .not_valid_before(now - dt.timedelta(days=30))
               .not_valid_after(now + dt.timedelta(days=30)))
    if isinstance(bc, bool):
        bc = x509.BasicConstraints(ca=bc, path_length=None)
    if bc is not None:
        builder = builder.add_extension(bc, critical=True)
    if ku is not None:
        builder = builder.add_extension(ku, critical=critical)
    for ext in extra:
        builder = builder.add_extension(ext, critical=False)
    algorithm = hashes.SHA256() if isinstance(signer, ec.EllipticCurvePrivateKey) else None
    return builder.sign(signer, algorithm)


def _ec_key():
    return ec.generate_private_key(ec.SECP256R1())


def _root(*, ku=("key_cert_sign", "crl_sign")):
    key = _ec_key()
    cert = _cert("root", "root", key.public_key(), key, bc=True, ku=_ku(*ku), extra=[SAN])
    return cert, key


def _leaf(*, bc=False, ku=None, extra=(SAN,), critical=True):
    """(leaf, leaf key, root): an end entity issued by a fresh root."""
    root, root_key = _root()
    key = _ec_key()
    leaf = _cert("leaf", "root", key.public_key(), root_key, bc=bc, ku=ku, extra=extra,
                 critical=critical)
    return leaf, key, root


def _leaf_under_an_intermediate(*, bc=False, ku=None, extra=(SAN,)):
    """(leaf, intermediate, root); the intermediate is a proper CA with no SAN."""
    root, root_key = _root()
    mid_key, key = _ec_key(), _ec_key()
    mid = _cert("mid", "root", mid_key.public_key(), root_key, bc=True, ku=_ku("key_cert_sign"))
    leaf = _cert("leaf", "mid", key.public_key(), mid_key, bc=bc, ku=ku, extra=extra)
    return leaf, mid, root


def _mldsa_leaf(*, bc=False, ku=None, extra=(SAN,)):
    """(leaf, root), both ML-DSA-44."""
    if not mldsa_available():
        pytest.skip("ML-DSA needs cryptography>=48 built against OpenSSL>=3.5")
    from cryptography.hazmat.primitives.asymmetric import mldsa
    root_key, key = mldsa.MLDSA44PrivateKey.generate(), mldsa.MLDSA44PrivateKey.generate()
    root = _cert("root", "root", root_key.public_key(), root_key, bc=True,
                 ku=_ku("key_cert_sign", "crl_sign"))
    return _cert("leaf", "root", key.public_key(), root_key, bc=bc, ku=ku, extra=extra), root


def _der(cert):
    return cert.public_bytes(serialization.Encoding.DER)


def _x5c(*certs):
    return [base64.b64encode(_der(cert)).decode("ascii") for cert in certs]


def _resolve(leaf, root, *intermediates, allow_pq=False):
    return resolve_x5c_key(_x5c(leaf, *intermediates), ISS, trust_anchors=[root],
                           allow_pq=allow_pq)


def _vc_jwt(leaf, key):
    ts = int(time.time())
    header = {"alg": "ES256", "typ": "JWT", "kid": "leaf", "x5c": _x5c(leaf)}
    payload = {
        "iss": ISS, "nbf": ts, "iat": ts,
        "vc": {"@context": ["https://www.w3.org/ns/credentials/v2"], "id": "urn:uuid:1",
               "type": ["VerifiableCredential"], "issuer": ISS,
               "credentialSubject": {"id": "did:example:subject"}},
    }
    return sign_compact(header, payload, signing_key=P256SigningKey(key, kid="leaf"))


# -- refused on the JOSE x5c lane ------------------------------------------- #

REFUSED = [
    ("key-encipherment-only", False, ("key_encipherment",), NO_SIGN),
    ("data-encipherment-only", False, ("data_encipherment",), NO_SIGN),
    ("key-agreement-only", False, ("key_agreement",), NO_SIGN),
    ("key-cert-sign-only", False, ("key_cert_sign",), NO_SIGN),
    ("crl-sign-only", False, ("crl_sign",), NO_SIGN),
    ("ca-with-key-cert-sign", True, ("key_cert_sign",), NO_SIGN),
    ("ca-with-digital-signature", True, ("digital_signature", "key_cert_sign"), IS_CA),
    ("ca-with-content-commitment", True, ("content_commitment",), IS_CA),
    ("ca-without-key-usage", True, None, IS_CA),
]


@pytest.mark.parametrize("critical", [True, False], ids=["critical", "non-critical"])
@pytest.mark.parametrize("bc,bits,message", [r[1:] for r in REFUSED], ids=[r[0] for r in REFUSED])
def test_x5c_leaf_refused(bc, bits, message, critical):
    ku = None if bits is None else _ku(*bits)
    leaf, _, root = _leaf(bc=bc, ku=ku, critical=critical)
    with pytest.raises(X5cError, match=message):
        _resolve(leaf, root)


@pytest.mark.parametrize("bits,message", [
    (("key_cert_sign", "crl_sign"), NO_SIGN),
    (("digital_signature", "key_cert_sign"), IS_CA),
])
def test_x5c_trust_anchor_alone_as_the_chain_is_refused(bits, message):
    root, _ = _root(ku=bits)
    with pytest.raises(X5cError, match=message):
        _resolve(root, root)


@pytest.mark.parametrize("bc,bits,message", [
    (False, ("key_encipherment",), NO_SIGN), (True, ("digital_signature",), IS_CA),
], ids=["key-usage", "ca"])
def test_x5c_leaf_under_an_intermediate_is_refused(bc, bits, message):
    leaf, mid, root = _leaf_under_an_intermediate(bc=bc, ku=_ku(*bits))
    with pytest.raises(X5cError, match=message):
        _resolve(leaf, root, mid)


@pytest.mark.parametrize("path_length,critical", [(0, True), (None, False)],
                         ids=["path-length-0", "non-critical"])
def test_x5c_ca_leaf_is_refused_whatever_its_basic_constraints_say(path_length, critical):
    ca = x509.BasicConstraints(ca=True, path_length=path_length)
    leaf, _, root = _leaf(ku=_ku("digital_signature"), **(
        {"bc": ca} if critical else {"bc": None, "extra": [SAN, ca]}))   # extra: not critical
    with pytest.raises(X5cError, match=IS_CA):
        _resolve(leaf, root)


# cryptography decodes all extensions at once, so the first reader is the one named
@pytest.mark.parametrize("field,oid", [("ku", KU_OID), ("bc", BC_OID)])
def test_x5c_undecodable_extension_is_typed(field, oid):
    leaf, _, root = _leaf(**{field: x509.UnrecognizedExtension(oid, BAD_DER)})
    with pytest.raises(X5cError, match="extension cannot be decoded"):
        _resolve(leaf, root)


@pytest.mark.parametrize("bc,bits,message", [
    (False, ("key_encipherment",), NO_SIGN), (True, ("digital_signature",), IS_CA),
], ids=["key-usage", "ca"])
def test_mldsa_leaf_is_held_to_the_same_rules(bc, bits, message):
    good, root = _mldsa_leaf(ku=_ku("digital_signature"))
    assert _resolve(good, root, allow_pq=True)["kty"] == "AKP"
    leaf, root = _mldsa_leaf(bc=bc, ku=_ku(*bits))
    with pytest.raises(X5cError, match=message):
        _resolve(leaf, root, allow_pq=True)


# -- still accepted --------------------------------------------------------- #

@pytest.mark.parametrize("bc,bits", [
    (False, ("digital_signature",)),
    (False, ("content_commitment",)),
    (False, ("digital_signature", "content_commitment")),
    (False, None),
    (None, ("digital_signature",)),
    (None, None),
], ids=["ds", "content-commitment", "both", "no-ku", "no-bc", "neither"])
def test_x5c_leaf_accepted(bc, bits):
    leaf, _, root = _leaf(bc=bc, ku=None if bits is None else _ku(*bits))
    assert _resolve(leaf, root)["crv"] == "P-256"


def test_x5c_non_ca_leaf_pinned_as_its_own_anchor_stays_accepted():
    leaf, _, _ = _leaf(ku=_ku("digital_signature"))
    assert _resolve(leaf, leaf)["crv"] == "P-256"


def test_x5c_good_leaf_under_an_intermediate_stays_accepted():
    # the intermediate is a CA without digitalSignature: only the leaf is judged
    leaf, mid, root = _leaf_under_an_intermediate(ku=_ku("digital_signature"))
    assert _resolve(leaf, root, mid)["crv"] == "P-256"


@pytest.mark.parametrize("bc,bits", [(False, ("key_encipherment",)), (True, None)],
                         ids=["key-usage", "ca"])
def test_validate_cert_chain_alone_applies_neither_rule(bc, bits):
    leaf, _, root = _leaf(bc=bc, ku=None if bits is None else _ku(*bits))
    validate_cert_chain(leaf, [], trust_anchors=[root])


# -- the pipeline ----------------------------------------------------------- #

def _verify_sync(token, root):
    return verify_credential(token, x5c_trust_anchors=[root], policy=POLICY)


def _verify_async(token, root):
    return asyncio.run(verify_credential_async(token, x5c_trust_anchors=[root], policy=POLICY))


@pytest.mark.parametrize("verify", [_verify_sync, _verify_async], ids=["sync", "async"])
@pytest.mark.parametrize("bc,bits,message", [
    (False, ("key_encipherment",), NO_SIGN),
    (True, ("digital_signature",), IS_CA),
], ids=["key-usage", "ca"])
def test_pipeline_refuses_the_leaf(verify, bc, bits, message):
    leaf, key, root = _leaf(bc=bc, ku=_ku(*bits))
    with pytest.raises(KeyResolutionFailed, match=message):
        verify(_vc_jwt(leaf, key), root)


@pytest.mark.parametrize("verify", [_verify_sync, _verify_async], ids=["sync", "async"])
@pytest.mark.parametrize("bit", ["digital_signature", "content_commitment"])
def test_pipeline_accepts_a_good_leaf(verify, bit):
    leaf, key, root = _leaf(ku=_ku(bit))
    assert verify(_vc_jwt(leaf, key), root).issuer == ISS


# -- mdoc document signer: the KeyUsage rule only --------------------------- #

def _mdoc(leaf, root, **kwargs):
    return resolve_mdoc_signer([_der(leaf)], trust_anchors=[root], **kwargs)


@pytest.mark.parametrize("critical", [True, False], ids=["critical", "non-critical"])
@pytest.mark.parametrize("bits", [("key_encipherment",), ("content_commitment",)])
def test_mdoc_ds_without_digital_signature_is_refused(bits, critical):
    leaf, _, root = _leaf(ku=_ku(*bits), extra=[DS_EKU], critical=critical)
    with pytest.raises(X5cError, match=NO_DS):
        _mdoc(leaf, root)


def test_mldsa_mdoc_ds_is_held_to_the_same_rule():
    good, root = _mldsa_leaf(ku=_ku("digital_signature"), extra=[DS_EKU])
    assert _mdoc(good, root, allow_pq=True).public_jwk["kty"] == "AKP"
    leaf, root = _mldsa_leaf(ku=_ku("content_commitment"), extra=[DS_EKU])
    with pytest.raises(X5cError, match=NO_DS):
        _mdoc(leaf, root, allow_pq=True)


@pytest.mark.parametrize("bc,bits", [
    (False, ("digital_signature",)), (False, None), (True, ("digital_signature",)),
], ids=["ds", "no-ku", "ca-not-checked-here"])
def test_mdoc_ds_accepted(bc, bits):
    leaf, _, root = _leaf(bc=bc, ku=None if bits is None else _ku(*bits), extra=[DS_EKU])
    assert _mdoc(leaf, root).public_jwk["crv"] == "P-256"
