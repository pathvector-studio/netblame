#!/usr/bin/env python3
"""inspect_cert テスト用の自己署名証明書 DER を生成する (秘密鍵は使い捨てで保存しない)。

使い方: python3 tests/fixtures/tls/gen.py
  python3 + cryptography 50.0.1 で 2026-11-30 に生成。鍵は EC P-256、署名 SHA-256。
  subject = issuer = O=Example, CN=netblame test fixture (この順。x509-parser の to_string() もこの順で出す)
"""
import datetime as dt
import pathlib

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

out = pathlib.Path(__file__).parent
name = x509.Name([
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example"),
    x509.NameAttribute(NameOID.COMMON_NAME, "netblame test fixture"),
])


def make(path, nb, na):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(nb).not_valid_after(na)
        .sign(key, hashes.SHA256())
    )
    (out / path).write_bytes(cert.public_bytes(serialization.Encoding.DER))


utc = dt.timezone.utc
make("valid_far_future.der", dt.datetime(2000, 1, 1, tzinfo=utc), dt.datetime(2099, 12, 31, tzinfo=utc))
make("expired.der", dt.datetime(2000, 1, 1, tzinfo=utc), dt.datetime(2001, 1, 1, tzinfo=utc))
