"""Certificate chain validation. No revocation or name-chaining checks."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID

from app.constants import ATTESTATION_EXTENSION_OID, PROVISIONING_INFO_EXTENSION_OID

# Google keeps trusting expired factory certificates under this root.
FACTORY_ROOT_SERIAL_NUMBER = "f92009e853b6b045"


@dataclass
class ChainValidationResult:
    valid: bool
    reasons: list[str]


def _verify_signed_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    try:
        pub = parent.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(
                child.signature,
                child.tbs_certificate_bytes,
                padding.PKCS1v15(),
                child.signature_hash_algorithm,
            )
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(
                child.signature,
                child.tbs_certificate_bytes,
                ec.ECDSA(child.signature_hash_algorithm),
            )
        else:
            return False
        return True
    except Exception:
        return False


def _public_key_der(cert: x509.Certificate) -> bytes | None:
    try:
        return cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except Exception:  # unsupported or malformed key
        return None


def _find_pinned_root(
    root: x509.Certificate, pinned_roots: list[x509.Certificate]
) -> x509.Certificate | None:
    key = _public_key_der(root)
    if key is None:
        return None
    return next((r for r in pinned_roots if _public_key_der(r) == key), None)


def _has_extension(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> bool:
    return any(ext.oid == oid for ext in cert.extensions)


def _issuer_problems(cert: x509.Certificate, position: int) -> list[str]:
    problems: list[str] = []
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        constraints = None
    if constraints is None or not constraints.ca:
        problems.append(f"Certificate {position} is not a CA but issued another certificate")
    elif constraints.path_length is not None and position - 1 > constraints.path_length:
        problems.append(f"Certificate {position} exceeds its path length constraint")

    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        usage = None
    if usage is not None and not usage.key_cert_sign:
        problems.append(f"Certificate {position} is not allowed to sign certificates")

    # An attested device key can sign, so its certificate must be last.
    if _has_extension(cert, ATTESTATION_EXTENSION_OID):
        problems.append(f"Certificate {position} has an attestation extension but is not the leaf")
    return problems


def _expiry_exempt(pinned_root: x509.Certificate, certs: list[x509.Certificate]) -> bool:
    """Factory-provisioned chains only; remotely provisioned ones must be current."""
    serials = pinned_root.subject.get_attributes_for_oid(NameOID.SERIAL_NUMBER)
    if [s.value for s in serials] != [FACTORY_ROOT_SERIAL_NUMBER]:
        return False
    return not any(_has_extension(c, PROVISIONING_INFO_EXTENSION_OID) for c in certs)


def _validity_problems(certs: list[x509.Certificate], now: datetime) -> list[str]:
    return [
        f"Certificate {position} is expired or not yet valid"
        for position, cert in enumerate(certs)
        if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
    ]


def validate_chain(
    certs: list[x509.Certificate],
    pinned_roots: list[x509.Certificate],
    *,
    now: datetime | None = None,
) -> ChainValidationResult:
    """Certs leaf-first; reasons number them from 0, the leaf."""
    if len(certs) < 2:
        return ChainValidationResult(False, ["Chain too short"])

    reasons: list[str] = []
    for position, (child, parent) in enumerate(zip(certs, certs[1:], strict=False)):
        if not _verify_signed_by(child, parent):
            reasons.append(
                f"Signature check failed: certificate {position} not signed by {position + 1}"
            )

    pinned_root = _find_pinned_root(certs[-1], pinned_roots)
    if pinned_root is None:
        reasons.append("Chain does not terminate in a pinned Google hardware root")

    try:
        # The root is trusted by its pinned key, not its own fields.
        for position, cert in enumerate(certs[1:-1], start=1):
            reasons.extend(_issuer_problems(cert, position))
        if pinned_root is None or not _expiry_exempt(pinned_root, certs):
            reasons.extend(_validity_problems(certs[:-1], now or datetime.now(UTC)))
    except Exception:  # cryptography parses fields lazily, with varied errors
        reasons.append("Malformed certificate in chain")

    return ChainValidationResult(valid=not reasons, reasons=reasons)
