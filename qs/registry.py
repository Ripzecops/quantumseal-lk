"""Document registry. SQLite for the prototype; keep the interface small so
it can be swapped for Firestore (same five functions)."""
from __future__ import annotations

import json
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from qs import config

_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I: easy to read aloud and type

SCHEMA = """
CREATE TABLE IF NOT EXISTS documents (
    doc_id        TEXT PRIMARY KEY,
    payload       TEXT NOT NULL,   -- canonical JSON that was signed
    signature_b64 TEXT NOT NULL,
    key_version   TEXT NOT NULL,
    revoked       INTEGER NOT NULL DEFAULT 0,
    revoked_at    TEXT,
    created_at    TEXT NOT NULL
)
"""


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    path = Path(db_path or config.REGISTRY_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute(SCHEMA)
    return conn


def new_doc_id() -> str:
    raw = "".join(secrets.choice(_ALPHABET) for _ in range(8))
    return f"QS-{raw[:4]}-{raw[4:]}"


def normalise_doc_id(doc_id: str) -> str:
    return doc_id.strip().upper()


def add_record(doc_id: str, payload: str, signature_b64: str, key_version: str,
               db_path: Path | None = None) -> None:
    with _connect(db_path) as conn:
        conn.execute(
            "INSERT INTO documents (doc_id, payload, signature_b64, key_version, created_at)"
            " VALUES (?, ?, ?, ?, ?)",
            (doc_id, payload, signature_b64, key_version,
             datetime.now(timezone.utc).isoformat(timespec="seconds")),
        )


def get_record(doc_id: str, db_path: Path | None = None) -> dict | None:
    with _connect(db_path) as conn:
        row = conn.execute("SELECT * FROM documents WHERE doc_id = ?",
                           (normalise_doc_id(doc_id),)).fetchone()
    if row is None:
        return None
    rec = dict(row)
    rec["revoked"] = bool(rec["revoked"])
    return rec


def list_records(limit: int = 50, db_path: Path | None = None) -> list[dict]:
    with _connect(db_path) as conn:
        rows = conn.execute("SELECT * FROM documents ORDER BY created_at DESC LIMIT ?",
                            (limit,)).fetchall()
    out = []
    for r in rows:
        rec = dict(r)
        rec["revoked"] = bool(rec["revoked"])
        rec["payload_obj"] = json.loads(rec["payload"])
        out.append(rec)
    return out


def revoke(doc_id: str, db_path: Path | None = None) -> bool:
    with _connect(db_path) as conn:
        cur = conn.execute(
            "UPDATE documents SET revoked = 1, revoked_at = ? WHERE doc_id = ? AND revoked = 0",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), normalise_doc_id(doc_id)),
        )
    return cur.rowcount == 1
