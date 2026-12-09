"""Deterministic detection of cryptography in certificates, keys and text.

No AI here: every finding comes from parsing or a regex rule, so results are
repeatable and explainable. Gemini only explains these findings afterwards.

Quantum Readiness Score (documented formula):
    score = 100 - 20 * (distinct classically-weak algorithms)
                - 15 * (distinct quantum-vulnerable algorithms)
    floored at 0. Quantum-safe findings do not change the score.
    If nothing is found the score is None ("nothing to assess").
"""
from __future__ import annotations

import re
import socket
import ssl
from dataclasses import asdict, dataclass

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

from qs import config

log = config.log

QV = "quantum_vulnerable"
WEAK = "classically_weak"
SAFE = "quantum_safe"

FIX_KEX = "Move key exchange to hybrid ML-KEM-768 + X25519 (X25519MLKEM768)."
FIX_SIG = "Move signatures to ML-DSA-65 (NIST FIPS 204); plan certificate re-issue."
FIX_HASH = "Replace with SHA-256 or stronger (SHA-384 / SHA3-256)."
FIX_CIPHER = "Replace with AES-256-GCM."
FIX_TLS = "Disable TLS 1.0/1.1 and SSL; allow only TLS 1.2 and 1.3 (prefer 1.3)."


@dataclass
class Finding:
    algorithm: str
    category: str  # QV / WEAK / SAFE
    primitive: str  # CycloneDX primitive: pke, signature, key-agree, hash, ...
    source: str  # file name or host
    location: str  # "line 12", "certificate public key", ...
    evidence: str  # short matched text
    recommendation: str

    def to_dict(self) -> dict:
        return asdict(self)


# --- Certificates and keys ------------------------------------------------


def _classify_public_key(key, source: str, where: str) -> list[Finding]:
    if isinstance(key, rsa.RSAPublicKey):
        bits = key.key_size
        cat = WEAK if bits < 2048 else QV
        return [Finding(f"RSA-{bits}", cat, "pke", source, where, f"RSA {bits}-bit key",
                        FIX_SIG + " " + FIX_KEX)]
    if isinstance(key, ec.EllipticCurvePublicKey):
        name = key.curve.name
        return [Finding(f"ECDSA-{name}", QV, "signature", source, where, f"EC key on {name}", FIX_SIG)]
    if isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        name = "Ed25519" if isinstance(key, ed25519.Ed25519PublicKey) else "Ed448"
        return [Finding(name, QV, "signature", source, where, f"{name} key", FIX_SIG)]
    if isinstance(key, (x25519.X25519PublicKey, x448.X448PublicKey)):
        name = "X25519" if isinstance(key, x25519.X25519PublicKey) else "X448"
        return [Finding(name, QV, "key-agree", source, where, f"{name} key", FIX_KEX)]
    if isinstance(key, dsa.DSAPublicKey):
        return [Finding(f"DSA-{key.key_size}", WEAK, "signature", source, where,
                        "DSA key (deprecated)", FIX_SIG)]
    name = type(key).__name__
    if "MLDSA" in name.upper():
        return [Finding("ML-DSA", SAFE, "signature", source, where, name, "OK – post-quantum.")]
    return [Finding(name, QV, "other", source, where, "unrecognised key type",
                    "Review manually.")]


def _hash_finding(cert: x509.Certificate, source: str) -> list[Finding]:
    try:
        h = cert.signature_hash_algorithm
    except Exception:
        return []
    if h is None:
        return []
    name = h.name.upper()
    if name in ("MD5", "SHA1"):
        return [Finding(name.replace("SHA1", "SHA-1"), WEAK, "hash", source,
                        "certificate signature hash", f"signed with {name}", FIX_HASH)]
    return []


def scan_certificate_bytes(data: bytes, source: str) -> tuple[list[Finding], list[dict]]:
    """Parse PEM/DER certificate(s) or a public key.

    Returns (findings, certificate summaries for the CBOM).
    Raises ValueError if nothing can be parsed.
    """
    findings: list[Finding] = []
    certs: list[x509.Certificate] = []
    if b"-----BEGIN CERTIFICATE-----" in data:
        certs = x509.load_pem_x509_certificates(data)
    elif b"-----BEGIN" in data:
        if b"PRIVATE KEY" in data:
            raise ValueError("This looks like a PRIVATE key. Never upload private keys; "
                             "upload the certificate or public key instead.")
        key = serialization.load_pem_public_key(data)
        return _classify_public_key(key, source, "public key"), []
    else:
        try:
            certs = [x509.load_der_x509_certificate(data)]
        except ValueError:
            key = serialization.load_der_public_key(data)
            return _classify_public_key(key, source, "public key"), []

    summaries = []
    for i, cert in enumerate(certs):
        where = "certificate public key" if len(certs) == 1 else f"certificate #{i + 1} public key"
        key_findings = _classify_public_key(cert.public_key(), source, where)
        findings += key_findings
        findings += _hash_finding(cert, source)
        summaries.append({
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
            "public_key_algorithm": key_findings[0].algorithm if key_findings else "unknown",
        })
    return findings, summaries


# --- Live TLS endpoint (opt-in, one host, short timeout) -------------------


def fetch_tls(host: str, port: int, timeout: float = config.NETWORK_TIMEOUT_S) -> tuple[bytes, str, str]:
    """Connect once to host:port and return (certificate DER, TLS version, cipher).

    Certificate validation is off on purpose: we want to inspect the cert even
    if it is self-signed. Nothing is sent except a normal TLS handshake.
    """
    host = host.strip()
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}", host):
        raise ValueError("Invalid host name")
    if not 1 <= int(port) <= 65535:
        raise ValueError("Invalid port")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, int(port)), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
            version = tls.version() or "unknown"
            cipher = (tls.cipher() or ("unknown",))[0]
    return der, version, cipher


def scan_tls_endpoint(host: str, port: int) -> tuple[list[Finding], list[dict]]:
    der, version, cipher = fetch_tls(host, port)
    source = f"{host}:{port}"
    findings, summaries = scan_certificate_bytes(der, source)
    if version in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(Finding(version, WEAK, "protocol", source, "negotiated protocol",
                                version, FIX_TLS))
    findings += scan_text(f"negotiated cipher {cipher}", source)
    for f in findings:
        if f.location == "line 1":
            f.location = "negotiated cipher"
    return findings, summaries


# --- Text: configs and source code -----------------------------------------
# (regex, algorithm label, category, CycloneDX primitive, recommendation)

RULES: list[tuple[str, str, str, str, str]] = [
    # Protocols
    (r"\bSSLv[23]\b", "SSLv2/3", WEAK, "protocol", FIX_TLS),
    (r"\bTLSv1(?![.\d_])|\bTLSv1\.0\b|\bTLS1\.0\b|\bTLSv1_METHOD\b", "TLS 1.0", WEAK, "protocol", FIX_TLS),
    (r"\bTLSv1\.1\b|\bTLS1\.1\b|\bTLSv1_1\b", "TLS 1.1", WEAK, "protocol", FIX_TLS),
    # Hashes
    (r"\bMD5\b|hashlib\.md5|\bmd5\s*\(|getInstance\(\s*\"MD5\"", "MD5", WEAK, "hash", FIX_HASH),
    (r"\bSHA-?1\b|hashlib\.sha1|\bsha1\s*\(|getInstance\(\s*\"SHA-?1\"", "SHA-1", WEAK, "hash", FIX_HASH),
    # Ciphers
    (r"\b3DES\b|\bDES-?EDE3?\b|\bDES-CBC3\b|\bDESede\b|\bTripleDES\b", "3DES", WEAK, "block-cipher", FIX_CIPHER),
    (r"\bDES-CBC\b|getInstance\(\s*\"DES[/\"]", "DES", WEAK, "block-cipher", FIX_CIPHER),
    (r"\bRC4\b|\bARCFOUR\b|\bARC4\b", "RC4", WEAK, "stream-cipher", FIX_CIPHER),
    # SSH
    (r"\bssh-dss\b", "DSA (ssh-dss)", WEAK, "signature", FIX_SIG),
    (r"\bdiffie-hellman-group(1|14)-sha1\b", "DH (SHA-1 group)", WEAK, "key-agree", FIX_KEX),
    (r"\bssh-rsa\b|\brsa-sha2-(256|512)\b", "RSA (SSH)", QV, "signature", FIX_SIG),
    (r"\becdsa-sha2-nistp\d+\b", "ECDSA (SSH)", QV, "signature", FIX_SIG),
    (r"\bssh-ed25519\b", "Ed25519 (SSH)", QV, "signature", FIX_SIG),
    (r"\bcurve25519-sha256\b|\becdh-sha2-nistp\d+\b", "ECDH (SSH)", QV, "key-agree",
     "Enable mlkem768x25519-sha256 (OpenSSH 9.9+) as the preferred KexAlgorithm."),
    # Public-key crypto in code / config
    (r"\bRSA\b|\brsa\.generate_private_key\b|RSA\.generate|getInstance\(\s*\"RSA|openssl_pkey_new|"
     r"openssl_public_encrypt|openssl_private_decrypt|OPENSSL_KEYTYPE_RSA|\bPKCS1_v1_5\b|\bPKCS1_OAEP\b",
     "RSA", QV, "pke", FIX_SIG + " " + FIX_KEX),
    (r"\bECDSA\b|\bec\.generate_private_key\b|getInstance\(\s*\"EC\"|SHA256withECDSA|"
     r"\b(secp256r1|prime256v1|secp384r1|secp521r1|P-256|P-384)\b",
     "ECDSA / ECC", QV, "signature", FIX_SIG),
    (r"\bECDHE?\b|\bX25519\b(?!MLKEM)|\bECDH\b", "ECDH(E)", QV, "key-agree", FIX_KEX),
    (r"\bDHE?\b|\bdhparam\b|ssl_dhparam|\bDiffieHellman\b|\bdh\.generate_parameters\b",
     "DH", QV, "key-agree", FIX_KEX),
    (r"(?<![-\w])DSA\b(?!-)|\bdsa\.generate_private_key\b|getInstance\(\s*\"DSA\"", "DSA", WEAK, "signature", FIX_SIG),
    (r"openssl_sign|openssl_verify", "OpenSSL sign/verify (PHP)", QV, "signature",
     "Check the key type used; if RSA/EC, plan " + FIX_SIG),
    (r"Cipher\.getInstance\(\s*\"RSA", "RSA (Java Cipher)", QV, "pke", FIX_KEX),
    # Good / post-quantum
    (r"\bML-?KEM(-?\d+)?\b|\bKyber\d*\b|X25519MLKEM768|mlkem768x25519", "ML-KEM", SAFE, "kem", "OK – post-quantum."),
    (r"\bML-?DSA(-?\d+)?\b|\bDilithium\d*\b", "ML-DSA", SAFE, "signature", "OK – post-quantum."),
    (r"\bSLH-?DSA\b|\bSPHINCS\+?", "SLH-DSA", SAFE, "signature", "OK – post-quantum."),
    (r"\bAES-?256(-GCM)?\b|\bAES256\b|\baes_256_gcm\b", "AES-256", SAFE, "block-cipher", "OK."),
    (r"\bSHA-?(256|384|512)\b|\bsha(256|384|512)\b|\bSHA3-\d+\b", "SHA-2/SHA-3", SAFE, "hash", "OK."),
]
# Algorithms written in capitals in configs (RSA, DH, DSA) are matched case-sensitively
# to avoid hitting ordinary words; everything else is case-insensitive.
_CASE_SENSITIVE = {"RSA", "DH", "DSA", "ECDH(E)", "ECDSA / ECC"}
_COMPILED = [
    (re.compile(p, 0 if label in _CASE_SENSITIVE else re.IGNORECASE), label, cat, prim, fix)
    for p, label, cat, prim, fix in RULES
]


def _disabled(line: str, start: int) -> bool:
    """True if the match is explicitly excluded, e.g. '!MD5', ' -SSLv3', ':!RC4'.

    A '-' only counts as "disabled" when it starts a token (Apache '-SSLv3'),
    not inside a name such as 'hmac-sha1' or 'ECDHE-RSA'.
    """
    if start == 0:
        return False
    before = line[start - 1]
    if before == "!":
        return True
    return before == "-" and (start == 1 or line[start - 2] in " \t:,'\"")


def scan_text(text: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith(("#", "//")):
            continue  # commented-out lines are not active configuration
        for rx, label, cat, prim, fix in _COMPILED:
            for m in rx.finditer(line):
                if _disabled(line, m.start()):
                    continue
                if (label, lineno) in seen:
                    continue
                seen.add((label, lineno))
                findings.append(Finding(label, cat, prim, source, f"line {lineno}",
                                        stripped[:120], fix))
    return findings


# --- Score -------------------------------------------------------------------


def readiness_score(findings: list[Finding]) -> int | None:
    if not findings:
        return None
    weak = {f.algorithm for f in findings if f.category == WEAK}
    qv = {f.algorithm for f in findings if f.category == QV}
    return max(0, 100 - 20 * len(weak) - 15 * len(qv))


def summary(findings: list[Finding]) -> dict:
    return {
        "score": readiness_score(findings),
        "counts": {c: sum(1 for f in findings if f.category == c) for c in (QV, WEAK, SAFE)},
        "algorithms": sorted({f.algorithm for f in findings}),
    }
