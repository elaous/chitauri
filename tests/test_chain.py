"""Chain validation and /verify against real X.509 certificates with synthetic keys."""
from __future__ import annotations

import base64
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient

import app.main as main
from app.chain import FACTORY_ROOT_SERIAL_NUMBER, validate_chain
from app.constants import ATTESTATION_EXTENSION_OID, PROVISIONING_INFO_EXTENSION_OID
from app.main import app
from app.storage import OSProfileData, VerifiedBootKeyData, get_store
from tests.fakes import InMemoryConfigStore
from tests.test_attestation import build_synthetic_key_description

NOW = datetime.now(UTC)
BOOT_KEY = b"\x01" * 32

ROOT_KEY, INTERMEDIATE_KEY, DEVICE_KEY, OTHER_KEY = (
    ec.generate_private_key(ec.SECP256R1()) for _ in range(4)
)


def _name(common_name: str, serial: str | None = None) -> x509.Name:
    attributes = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    if serial:
        attributes.append(x509.NameAttribute(NameOID.SERIAL_NUMBER, serial))
    return x509.Name(attributes)


def _cert(
    key,
    signer,
    *,
    ca: bool | None = None,
    path_length: int | None = None,
    cert_sign: bool | None = None,
    attestation: bytes | None = None,
    provisioned: bool = False,
    expired: bool = False,
    subject: x509.Name | None = None,
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject or _name("subject"))
        .issuer_name(_name("issuer"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - timedelta(days=20))
        .not_valid_after(NOW + timedelta(days=-10 if expired else 10))
    )
    if ca is not None:
        builder = builder.add_extension(x509.BasicConstraints(ca, path_length), critical=True)
    if cert_sign is not None:
        usage = dict.fromkeys(
            (
                "content_commitment",
                "key_encipherment",
                "data_encipherment",
                "key_agreement",
                "crl_sign",
                "encipher_only",
                "decipher_only",
            ),
            False,
        )
        builder = builder.add_extension(
            x509.KeyUsage(digital_signature=True, key_cert_sign=cert_sign, **usage), critical=True
        )
    if attestation is not None:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ATTESTATION_EXTENSION_OID, attestation), critical=False
        )
    if provisioned:
        builder = builder.add_extension(
            x509.UnrecognizedExtension(PROVISIONING_INFO_EXTENSION_OID, b"\xa0"), critical=False
        )
    algorithm = None if isinstance(signer, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return builder.sign(signer, algorithm)


ROOT = _cert(ROOT_KEY, ROOT_KEY, ca=True)
FACTORY_ROOT = _cert(
    ROOT_KEY, ROOT_KEY, ca=True, subject=_name("root", FACTORY_ROOT_SERIAL_NUMBER)
)
INTERMEDIATE = _cert(INTERMEDIATE_KEY, ROOT_KEY, ca=True, cert_sign=True)
LEAF = _cert(DEVICE_KEY, INTERMEDIATE_KEY)


def _description(challenge: bytes, *, locked: bool = True, state: int = 1) -> bytes:
    return build_synthetic_key_description(
        challenge=challenge,
        security_level=1,
        device_locked=locked,
        verified_boot_state=state,
        verified_boot_key=BOOT_KEY,
        os_patch_level=202609,
    )


def test_valid_chain_passes():
    assert validate_chain([LEAF, INTERMEDIATE, ROOT], [ROOT]).reasons == []


def test_certificate_not_signed_by_its_issuer_fails():
    leaf = _cert(DEVICE_KEY, OTHER_KEY)
    intermediate = _cert(INTERMEDIATE_KEY, OTHER_KEY, ca=True)
    assert validate_chain([leaf, INTERMEDIATE, ROOT], [ROOT]).reasons == [
        "Signature check failed: certificate 0 not signed by 1"
    ]
    assert validate_chain([LEAF, intermediate, ROOT], [ROOT]).reasons == [
        "Signature check failed: certificate 1 not signed by 2"
    ]


def test_not_yet_valid_certificate_fails():
    early = NOW - timedelta(days=30)
    result = validate_chain([LEAF, INTERMEDIATE, ROOT], [ROOT], now=early)
    assert result.reasons == [
        "Certificate 0 is expired or not yet valid",
        "Certificate 1 is expired or not yet valid",
    ]


def test_unpinned_root_fails():
    other = _cert(OTHER_KEY, OTHER_KEY, ca=True)
    assert not validate_chain([LEAF, INTERMEDIATE, ROOT], [other]).valid


@pytest.mark.parametrize("ca", [None, False])
def test_issuer_without_ca_flag_fails(ca):
    issuer = _cert(DEVICE_KEY, INTERMEDIATE_KEY, ca=ca)
    leaf = _cert(OTHER_KEY, DEVICE_KEY)
    result = validate_chain([leaf, issuer, INTERMEDIATE, ROOT], [ROOT])
    assert result.reasons == ["Certificate 1 is not a CA but issued another certificate"]


def test_issuer_without_cert_sign_usage_fails():
    issuer = _cert(INTERMEDIATE_KEY, ROOT_KEY, ca=True, cert_sign=False)
    result = validate_chain([LEAF, issuer, ROOT], [ROOT])
    assert result.reasons == ["Certificate 1 is not allowed to sign certificates"]


def test_path_length_is_enforced():
    top = _cert(INTERMEDIATE_KEY, ROOT_KEY, ca=True, path_length=0)
    lower = _cert(DEVICE_KEY, INTERMEDIATE_KEY, ca=True)
    leaf = _cert(OTHER_KEY, DEVICE_KEY)
    assert validate_chain([LEAF, top, ROOT], [ROOT]).valid
    result = validate_chain([leaf, lower, top, ROOT], [ROOT])
    assert result.reasons == ["Certificate 2 exceeds its path length constraint"]


def test_attestation_extension_outside_leaf_fails_even_for_a_ca():
    issuer = _cert(DEVICE_KEY, INTERMEDIATE_KEY, ca=True, attestation=_description(b"n"))
    leaf = _cert(OTHER_KEY, DEVICE_KEY, attestation=_description(b"n"))
    result = validate_chain([leaf, issuer, INTERMEDIATE, ROOT], [ROOT])
    assert result.reasons == ["Certificate 1 has an attestation extension but is not the leaf"]


@pytest.mark.parametrize("position", [0, 1])
def test_expired_certificate_fails(position):
    certs = [
        _cert(DEVICE_KEY, INTERMEDIATE_KEY, expired=position == 0),
        _cert(INTERMEDIATE_KEY, ROOT_KEY, ca=True, expired=position == 1),
        ROOT,
    ]
    result = validate_chain(certs, [ROOT])
    assert result.reasons == [f"Certificate {position} is expired or not yet valid"]


def test_expired_factory_chain_passes():
    issuer = _cert(INTERMEDIATE_KEY, ROOT_KEY, ca=True, expired=True)
    assert validate_chain([LEAF, issuer, FACTORY_ROOT], [FACTORY_ROOT]).valid


def test_expired_remotely_provisioned_chain_fails_under_factory_root():
    issuer = _cert(INTERMEDIATE_KEY, ROOT_KEY, ca=True, expired=True, provisioned=True)
    assert not validate_chain([LEAF, issuer, FACTORY_ROOT], [FACTORY_ROOT]).valid


def test_expiry_exemption_comes_from_the_pinned_root_not_the_supplied_one():
    issuer = _cert(INTERMEDIATE_KEY, ROOT_KEY, ca=True, expired=True)
    assert not validate_chain([LEAF, issuer, FACTORY_ROOT], [ROOT]).valid


@pytest.fixture
def client(monkeypatch):
    store = InMemoryConfigStore()
    store.profiles["grapheneos"] = OSProfileData(
        id="grapheneos",
        display_name="GrapheneOS",
        expected_verified_boot_state="SelfSigned",
        verified_boot_keys=[VerifiedBootKeyData(verified_boot_key_sha256=BOOT_KEY.hex())],
    )

    async def _override():
        yield store

    monkeypatch.setattr(main, "PINNED_GOOGLE_ROOTS", [ROOT])
    app.dependency_overrides[get_store] = _override
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(get_store, None)


def _verify(client, build_chain) -> dict:
    nonce = client.post("/nonce").json()["nonce"]
    ders = [
        c if isinstance(c, bytes) else c.public_bytes(Encoding.DER)
        for c in build_chain(nonce.encode())
    ]
    resp = client.post(
        "/verify",
        json={
            "nonce": nonce,
            "claimed_os": "grapheneos",
            "cert_chain_b64": [base64.b64encode(d).decode() for d in ders],
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["deviceAttestation"]


def test_genuine_attestation_passes(client):
    body = _verify(
        client,
        lambda nonce: [
            _cert(DEVICE_KEY, INTERMEDIATE_KEY, attestation=_description(nonce)),
            INTERMEDIATE,
            ROOT,
        ],
    )
    assert (body["verdict"], body["reasons"]) == ("pass", [])


def test_leaf_signed_by_an_attested_key_fails(client):
    body = _verify(
        client,
        lambda nonce: [
            _cert(OTHER_KEY, DEVICE_KEY, attestation=_description(nonce)),
            _cert(
                DEVICE_KEY,
                INTERMEDIATE_KEY,
                attestation=_description(b"other", locked=False, state=2),
            ),
            INTERMEDIATE,
            ROOT,
        ],
    )
    assert body["verdict"] == "fail"


def test_unsupported_root_key_fails_without_error(client):
    key = ed25519.Ed25519PrivateKey.generate()
    body = _verify(
        client,
        lambda nonce: [
            _cert(DEVICE_KEY, key, attestation=_description(nonce)),
            _cert(key, key, ca=True),
        ],
    )
    assert body["verdict"] == "fail"


@pytest.mark.parametrize("position", [0, 1])
def test_malformed_extension_fails_without_error(client, position):
    # BasicConstraints value 30 00 (empty SEQUENCE) becomes 05 00 (NULL).
    broken = _cert(DEVICE_KEY, INTERMEDIATE_KEY, ca=False).public_bytes(Encoding.DER)
    assert broken.count(b"\x04\x02\x30\x00") == 1
    broken = broken.replace(b"\x04\x02\x30\x00", b"\x04\x02\x05\x00")

    def build(nonce):
        leaf = _cert(DEVICE_KEY, INTERMEDIATE_KEY, attestation=_description(nonce))
        return [broken, INTERMEDIATE, ROOT] if position == 0 else [leaf, broken, ROOT]

    assert _verify(client, build)["verdict"] == "fail"
