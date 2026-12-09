import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from qs import cbom, scanner


def _rsa_cert_pem(bits=2048):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lab.example.lk")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(1)
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.PEM)


def test_rsa_2048_cert_is_quantum_vulnerable():
    findings, certs = scanner.scan_certificate_bytes(_rsa_cert_pem(), "lab.pem")
    assert findings[0].algorithm == "RSA-2048"
    assert findings[0].category == scanner.QV
    assert certs and "lab.example.lk" in certs[0]["subject"]
    assert scanner.readiness_score(findings) == 85
    bom = cbom.build_cbom(findings, certs, "lab.pem")
    assert bom["specVersion"] == "1.6"
    assert {c["cryptoProperties"]["assetType"] for c in bom["components"]} == {"algorithm", "certificate"}


def test_tls10_config_is_classically_weak():
    conf = "server {\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n  ssl_ciphers HIGH:!aNULL:!MD5;\n}\n"
    findings = scanner.scan_text(conf, "nginx.conf")
    algs = {f.algorithm: f.category for f in findings}
    assert algs["TLS 1.0"] == scanner.WEAK
    assert algs["TLS 1.1"] == scanner.WEAK
    assert "MD5" not in algs  # '!MD5' means excluded


def test_code_and_ssh_patterns():
    text = ("import hashlib\nh = hashlib.md5(data)\n"
            "HostKeyAlgorithms ssh-rsa\nMACs hmac-sha1\n"
            "KexAlgorithms mlkem768x25519-sha256\n# ssh-dss in a comment\n")
    algs = {f.algorithm: f.category for f in scanner.scan_text(text, "x")}
    assert algs["MD5"] == scanner.WEAK
    assert algs["RSA (SSH)"] == scanner.QV
    assert algs["SHA-1"] == scanner.WEAK
    assert algs["ML-KEM"] == scanner.SAFE
    assert "DSA (ssh-dss)" not in algs


def test_private_key_is_refused():
    try:
        scanner.scan_certificate_bytes(b"-----BEGIN PRIVATE KEY-----\nabc\n", "k.pem")
    except ValueError as exc:
        assert "PRIVATE" in str(exc)
    else:
        raise AssertionError("private key accepted")
