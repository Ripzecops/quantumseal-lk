"""Deterministic document verification. AI never decides the verdict.

Order of checks:
  1. no registry record             -> UNKNOWN
  2. ML-DSA-65 signature invalid    -> INVALID_SIGNATURE
  3. record revoked                 -> REVOKED
  4. file hash != signed hash       -> TAMPERED   (also if the QR hash disagrees)
  5. otherwise                      -> GENUINE
The hash is compared with the sha256 *inside the signed payload*, so an
attacker who edits the database cannot change it without breaking step 2.
"""
from __future__ import annotations

import base64
import hmac
import json
from dataclasses import asdict, dataclass, field

from qs import config, pqc, registry, signing

log = config.log

GENUINE = "GENUINE"
TAMPERED = "TAMPERED"
REVOKED = "REVOKED"
UNKNOWN = "UNKNOWN"
INVALID_SIGNATURE = "INVALID_SIGNATURE"


@dataclass
class VerificationResult:
    verdict: str
    doc_id: str
    file_sha256: str
    signed_sha256: str | None = None
    office: str | None = None
    title: str | None = None
    ref_no: str | None = None
    issued_at: str | None = None
    key_version: str | None = None
    revoked_at: str | None = None
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def verify_signature(payload: str, signature_b64: str, key_version: str) -> bool:
    try:
        public_key = signing.public_key_for(key_version)
        signature = base64.b64decode(signature_b64, validate=True)
    except Exception as exc:
        log.warning("Cannot load key or signature: %s", type(exc).__name__)
        return False
    return pqc.verify(public_key, payload.encode("utf-8"), signature)


def verify_document(doc_id: str, file_sha256: str, qr_sha256: str | None = None,
                    db_path=None) -> VerificationResult:
    doc_id = registry.normalise_doc_id(doc_id)
    file_sha256 = file_sha256.strip().lower()
    rec = registry.get_record(doc_id, db_path=db_path)
    if rec is None:
        result = VerificationResult(UNKNOWN, doc_id, file_sha256)
        log.info("event=verification verdict=%s", result.verdict)
        return result

    payload = json.loads(rec["payload"])
    result = VerificationResult(
        verdict=GENUINE, doc_id=doc_id, file_sha256=file_sha256,
        signed_sha256=payload.get("sha256"), office=payload.get("office"),
        title=payload.get("title"), ref_no=payload.get("ref_no"),
        issued_at=payload.get("issued_at"), key_version=rec["key_version"],
        revoked_at=rec.get("revoked_at"),
    )

    if (not verify_signature(rec["payload"], rec["signature_b64"], rec["key_version"])
            or payload.get("doc_id") != doc_id
            or payload.get("key_version") != rec["key_version"]):
        result.verdict = INVALID_SIGNATURE
    elif rec["revoked"]:
        result.verdict = REVOKED
    elif not hmac.compare_digest(file_sha256, payload.get("sha256", "")):
        result.verdict = TAMPERED
    elif qr_sha256 and not hmac.compare_digest(qr_sha256.lower(), payload["sha256"]):
        result.verdict = TAMPERED
        result.notes.append("The QR code does not match the registry record.")
    log.info("event=verification verdict=%s", result.verdict)
    return result
