"""Cryptographic helpers for document signing and verification."""

import base64
import hashlib
import os
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature


def compute_sha256(filepath: str) -> str:
    """Compute the SHA-256 hex digest of a file on disk.

    Reads the file in 64 KB chunks to handle large files without exhausting
    available memory.

    Args:
        filepath: Absolute or relative path to the file.

    Returns:
        Lowercase hexadecimal SHA-256 digest string (64 characters).
    """
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def sign_document(filepath: str, private_key_pem: bytes) -> str:
    """Sign the SHA-256 hash of a file with an RSA private key.

    Uses RSA-PSS with SHA-256 as the hash algorithm, which is the recommended
    padding scheme for new applications (superior to PKCS#1 v1.5).

    Args:
        filepath: Path to the file whose hash will be signed.
        private_key_pem: PEM-encoded RSA private key bytes.

    Returns:
        Base-64 encoded signature string suitable for JSON serialisation.
    """
    private_key = serialization.load_pem_private_key(
        private_key_pem,
        password=None,
        backend=default_backend(),
    )

    file_hash = bytes.fromhex(compute_sha256(filepath))

    signature = private_key.sign(
        file_hash,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    return base64.b64encode(signature).decode("utf-8")


def _load_public_key_or_cert(pem_bytes: bytes):
    """Load an RSA/asymmetric public key from either a public key PEM or X.509 certificate PEM."""
    if b"BEGIN CERTIFICATE" in pem_bytes:
        cert = x509.load_pem_x509_certificate(pem_bytes, backend=default_backend())
        return cert.public_key()
    return serialization.load_pem_public_key(pem_bytes, backend=default_backend())


def is_certificate_revoked(pem_bytes: bytes, crl_dir: str) -> bool:
    """Check a certificate against a current, issuer-verified CRL.

    A missing, invalid, stale, or unverifiable CRL raises ``ValueError`` so
    callers fail closed instead of accepting an unverifiable certificate.
    Raw public keys have no certificate revocation status and return False.
    """
    if b"BEGIN CERTIFICATE" not in pem_bytes:
        return False
    if not crl_dir or not os.path.isdir(crl_dir):
        raise ValueError("Certificate revocation status cannot be checked: CRL directory is unavailable.")

    cert = x509.load_pem_x509_certificate(pem_bytes, backend=default_backend())
    pki_dir = os.path.dirname(os.path.normpath(crl_dir))
    issuer_certs = []
    for ca_dir, name in (
        (os.path.join(pki_dir, "intermediate-ca"), "intermediate_ca_cert.pem"),
        (os.path.join(pki_dir, "root-ca"), "root_ca_cert.pem"),
    ):
        path = os.path.join(ca_dir, name)
        if os.path.isfile(path):
            with open(path, "rb") as stream:
                issuer_certs.append(x509.load_pem_x509_certificate(stream.read(), backend=default_backend()))

    matching_crls = []
    for name in os.listdir(crl_dir):
        if not name.lower().endswith((".pem", ".crl")):
            continue
        with open(os.path.join(crl_dir, name), "rb") as stream:
            crl_data = stream.read()
        if b"BEGIN X509 CRL" not in crl_data:
            continue
        crl = x509.load_pem_x509_crl(crl_data, backend=default_backend())
        issuers = [issuer for issuer in issuer_certs if issuer.subject == crl.issuer]
        if not issuers:
            continue
        for issuer in issuers:
            if cert.issuer != issuer.subject:
                continue
            now = datetime.now(timezone.utc)
            for item in (cert, issuer):
                if not item.not_valid_before_utc <= now <= item.not_valid_after_utc:
                    raise ValueError("Certificate is outside its validity period.")
            public_key = issuer.public_key()
            if not isinstance(public_key, rsa.RSAPublicKey):
                raise ValueError("Unsupported CRL issuer key type.")
            public_key.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                padding.PKCS1v15(),
                cert.signature_hash_algorithm,
            )
            public_key.verify(
                crl.signature,
                crl.tbs_certlist_bytes,
                padding.PKCS1v15(),
                crl.signature_hash_algorithm,
            )
            now = datetime.now(timezone.utc)
            last_update = crl.last_update_utc
            next_update = crl.next_update_utc
            if next_update is None:
                raise ValueError("CRL has no nextUpdate and cannot be trusted as current.")
            if last_update > now or next_update <= now:
                raise ValueError("CRL is not current.")
            matching_crls.append(crl)

    if not matching_crls:
        raise ValueError("No valid CRL was found for the certificate issuer.")
    return any(crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None for crl in matching_crls)


def verify_signature(filepath: str, signature_b64: str, public_key_pem: bytes) -> bool:
    """Verify an RSA-PSS signature against a file.

    Re-computes the SHA-256 hash of the file at ``filepath`` and checks it
    against the provided signature using the supplied public key or X.509 cert.

    Args:
        filepath: Path to the file to verify.
        signature_b64: Base-64 encoded signature (as returned by sign_document).
        public_key_pem: PEM-encoded RSA public key or X.509 certificate bytes.

    Returns:
        True when the signature is valid; False otherwise.
    """
    try:
        public_key = _load_public_key_or_cert(public_key_pem)

        file_hash = bytes.fromhex(compute_sha256(filepath))
        signature = base64.b64decode(signature_b64)

        public_key.verify(
            signature,
            file_hash,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except (InvalidSignature, Exception):
        return False


def generate_key_pair() -> tuple[bytes, bytes]:
    """Generate a new RSA-2048 key pair.

    Returns:
        A tuple ``(private_pem, public_pem)`` where both elements are
        PEM-encoded byte strings.
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend(),
    )

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )

    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    return private_pem, public_pem
