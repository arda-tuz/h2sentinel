"""Local mock upstream CA (demo and tests only): one CA and one leaf for the loopback IPs of the mock "external" APIs.

The egress broker verifies upstreams against ca.pem (ssl_verify_upstream_trusted_ca, never ssl_insecure); the mock API
serves up.pem / up.key. Nothing here is a real credential.
"""
from __future__ import annotations

import datetime
import ipaddress
import os
from pathlib import Path


def make_ca(d: Path, ips: tuple[str, ...] = ("127.0.0.2",), days: int = 30) -> None:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])  # noqa: E731
    ck, lk = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    life = dict(not_valid_before=now - datetime.timedelta(days=1), not_valid_after=now + datetime.timedelta(days=days))
    ca = (x509.CertificateBuilder(subject_name=name("h2 mock upstream CA"), issuer_name=name("h2 mock upstream CA"),
                                  public_key=ck.public_key(), serial_number=x509.random_serial_number(), **life)
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ck.public_key()), False).sign(ck, hashes.SHA256()))
    san = [x509.IPAddress(ipaddress.ip_address(i)) for i in ips] + [x509.DNSName("localhost")]
    leaf = (x509.CertificateBuilder(subject_name=name(ips[0]), issuer_name=ca.subject, public_key=lk.public_key(),
                                    serial_number=x509.random_serial_number(), **life)
            .add_extension(x509.SubjectAlternativeName(san), False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ck.public_key()), False)
            .sign(ck, hashes.SHA256()))
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    (d / "ca.pem").write_bytes(pem(ca))
    (d / "up.pem").write_bytes(pem(leaf) + pem(ca))
    fd = os.open(d / "up.key", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(lk.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption()))


def ensure_ca(d: Path, ips: tuple[str, ...] = ("127.0.0.2",)) -> None:
    """Create the CA unless a valid one with at least two days left exists."""
    if (d / "up.pem").exists() and (d / "up.key").exists():
        from cryptography import x509
        cert = x509.load_pem_x509_certificate((d / "up.pem").read_bytes())
        left = cert.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)
        if left > datetime.timedelta(days=2):
            return
    make_ca(d, ips)
