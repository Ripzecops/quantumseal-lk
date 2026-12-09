"""ML-DSA-65 signing: Cloud KMS (cloud mode) or a local FIPS 204 key (local PQC mode).

In cloud mode the private key never leaves Cloud KMS: we send the payload
bytes and receive a signature. KMS algorithm PQ_SIGN_ML_DSA_65 is the *pure*
ML-DSA variant, so it signs the raw data (not a digest).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache

from qs import config, pqc, registry

log = config.log
LOCAL_PREFIX = "local:ml-dsa-65:"


def canonical_json(obj: dict) -> bytes:
    """Deterministic bytes for signing: sorted keys, no spaces, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --- Cloud KMS ----------------------------------------------------------------


@lru_cache(maxsize=1)
def _kms_client():
    from google.cloud import kms

    return kms.KeyManagementServiceClient()


def _crc32c(data: bytes) -> int | None:
    try:
        import google_crc32c
    except ImportError:
        return None
    return int(google_crc32c.value(data))


def kms_sign(key_version: str, data: bytes) -> bytes:
    crc = _crc32c(data)
    request = {"name": key_version, "data": data}
    if crc is not None:
        request["data_crc32c"] = crc
    resp = _kms_client().asymmetric_sign(request=request, timeout=config.API_TIMEOUT_S)
    if resp.name != key_version:
        raise RuntimeError("KMS answered for a different key version")
    if crc is not None:
        if not resp.verified_data_crc32c:
            raise RuntimeError("KMS did not confirm the request checksum")
        if _crc32c(resp.signature) != int(resp.signature_crc32c):
            raise RuntimeError("Signature checksum mismatch in transit")
    return bytes(resp.signature)


@lru_cache(maxsize=16)
def kms_public_key(key_version: str) -> bytes:
    """Raw ML-DSA-65 public key (FIPS 204 encoding, 1952 bytes) from KMS."""
    from google.cloud import kms

    resp = _kms_client().get_public_key(
        request={"name": key_version, "public_key_format": kms.PublicKey.PublicKeyFormat.NIST_PQC},
        timeout=config.API_TIMEOUT_S,
    )
    return bytes(resp.public_key.data)


def kms_ping() -> tuple[bool, str]:
    if not config.kms_configured():
        return False, "not configured"
    try:
        pk = kms_public_key(config.KMS_KEY_VERSION)
        return len(pk) == pqc.PUBLIC_KEY_BYTES, "ok" if len(pk) == pqc.PUBLIC_KEY_BYTES else "unexpected key"
    except Exception as exc:
        log.warning("KMS check failed: %s", type(exc).__name__)
        return False, type(exc).__name__


# --- Local PQC key --------------------------------------------------------------


@lru_cache(maxsize=1)
def _local_keypair() -> tuple[bytes, bytes]:
    path = config.LOCAL_KEY_PATH
    if path.exists():
        private, public = pqc.load_private(path.read_bytes())
        return private, public
    path.parent.mkdir(parents=True, exist_ok=True)
    private, public = pqc.generate_keypair()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(pqc.dump_private(private))
    log.info("Generated local ML-DSA-65 key (local PQC mode)")
    return private, public


def local_key_version() -> str:
    _, public = _local_keypair()
    return LOCAL_PREFIX + hashlib.sha256(public).hexdigest()[:16]


# --- Mode selection ---------------------------------------------------------------


@lru_cache(maxsize=1)
def mode() -> str:
    """'cloud' if the KMS key answers, else 'local'."""
    ok, _ = kms_ping()
    return "cloud" if ok else "local"


def public_key_for(key_version: str) -> bytes:
    """Public key that belongs to a key version recorded in the registry."""
    if key_version.startswith(LOCAL_PREFIX):
        if key_version != local_key_version():
            raise LookupError("Signed with a different local key than this server holds")
        return _local_keypair()[1]
    return kms_public_key(key_version)


@dataclass
class SignedDocument:
    doc_id: str
    sha256: str
    payload: dict
    signature_b64: str
    key_version: str


def sign_document(file_bytes: bytes, office: str, title: str, ref_no: str) -> SignedDocument:
    """Sign a document and store it in the registry. Only called from a UI button."""
    doc_id = registry.new_doc_id()
    key_version = config.KMS_KEY_VERSION if mode() == "cloud" else local_key_version()
    payload = {
        "doc_id": doc_id,
        "sha256": sha256_hex(file_bytes),
        "office": office.strip(),
        "title": title.strip(),
        "ref_no": ref_no.strip(),
        "issued_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "key_version": key_version,
    }
    data = canonical_json(payload)
    if mode() == "cloud":
        signature = kms_sign(key_version, data)
    else:
        signature = pqc.sign(_local_keypair()[0], data)
    # Never store a signature we cannot verify ourselves.
    if not pqc.verify(public_key_for(key_version), data, signature):
        raise RuntimeError("Fresh signature failed self-check")
    sig_b64 = base64.b64encode(signature).decode("ascii")
    registry.add_record(doc_id, data.decode("utf-8"), sig_b64, key_version)
    log.info("event=document_signed doc_id=%s mode=%s", doc_id, mode())
    return SignedDocument(doc_id, payload["sha256"], payload, sig_b64, key_version)
