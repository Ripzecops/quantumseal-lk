import base64
import json

from qs import pqc, registry, signing, verify


def test_pqc_sign_verify_and_one_byte_change(local_env):
    priv, pub = pqc.generate_keypair()
    msg = signing.canonical_json({"doc_id": "QS-TEST-0001", "sha256": "ab" * 32})
    sig = pqc.sign(priv, msg)
    assert len(pub) == pqc.PUBLIC_KEY_BYTES and len(sig) == pqc.SIGNATURE_BYTES
    assert pqc.verify(pub, msg, sig)
    assert not pqc.verify(pub, msg[:-1] + b"!", sig)
    bad = bytearray(sig); bad[10] ^= 1
    assert not pqc.verify(pub, msg, bytes(bad))
    # key reloads from its stored form
    priv2, pub2 = pqc.load_private(pqc.dump_private(priv))
    assert pub2 == pub and pqc.verify(pub, msg, pqc.sign(priv2, msg))


def test_genuine_tampered_revoked_unknown(local_env):
    doc = b"%PDF-1.4 demo circular fee Rs. 2500"
    signed = signing.sign_document(doc, "Ministry (DEMO)", "Circular", "MDE/1")
    sha = signing.sha256_hex(doc)

    assert verify.verify_document(signed.doc_id, sha, sha).verdict == verify.GENUINE
    tampered = signing.sha256_hex(doc.replace(b"2500", b"9500"))
    assert verify.verify_document(signed.doc_id, tampered).verdict == verify.TAMPERED
    assert verify.verify_document(signed.doc_id, sha, "0" * 64).verdict == verify.TAMPERED
    assert verify.verify_document("QS-NONE-NONE", sha).verdict == verify.UNKNOWN

    assert registry.revoke(signed.doc_id)
    assert verify.verify_document(signed.doc_id, sha).verdict == verify.REVOKED


def test_edited_registry_breaks_signature(local_env):
    doc = b"original"
    signed = signing.sign_document(doc, "Office", "T", "R")
    rec = registry.get_record(signed.doc_id)
    payload = json.loads(rec["payload"])
    payload["sha256"] = signing.sha256_hex(b"forged")
    import sqlite3
    with sqlite3.connect(local_env / "registry.db") as c:
        c.execute("UPDATE documents SET payload=? WHERE doc_id=?",
                  (signing.canonical_json(payload).decode(), signed.doc_id))
    r = verify.verify_document(signed.doc_id, signing.sha256_hex(b"forged"))
    assert r.verdict == verify.INVALID_SIGNATURE
