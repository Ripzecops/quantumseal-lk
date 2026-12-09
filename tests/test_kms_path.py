"""Cloud-mode code path against a fake KMS client (real ML-DSA-65 math, no GCP)."""
from types import SimpleNamespace

import google_crc32c
from cryptography.hazmat.primitives.asymmetric import mldsa

from qs import config, signing, verify

KEY_VERSION = "projects/p/locations/asia-south1/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"


class FakeKms:
    def __init__(self):
        self.key = mldsa.MLDSA65PrivateKey.generate()
        self.requests = []

    def asymmetric_sign(self, request, timeout):
        self.requests.append(request)
        assert set(request) == {"name", "data", "data_crc32c"}  # pure ML-DSA: raw data, no digest
        sig = self.key.sign(request["data"])
        return SimpleNamespace(name=request["name"], signature=sig, verified_data_crc32c=True,
                               signature_crc32c=google_crc32c.value(sig))

    def get_public_key(self, request, timeout):
        assert request["public_key_format"].name == "NIST_PQC"
        return SimpleNamespace(public_key=SimpleNamespace(data=self.key.public_key().public_bytes_raw()))


def test_cloud_mode_sign_and_verify(local_env, monkeypatch):
    fake = FakeKms()
    monkeypatch.setattr(config, "KMS_KEY_VERSION", KEY_VERSION)
    monkeypatch.setattr(signing, "_kms_client", lambda: fake)
    signing.kms_public_key.cache_clear()
    signing.mode.cache_clear()
    assert signing.mode() == "cloud"

    doc = b"circular bytes"
    signed = signing.sign_document(doc, "Office", "Title", "REF/1")
    assert signed.key_version == KEY_VERSION and len(fake.requests) == 1
    assert verify.verify_document(signed.doc_id, signing.sha256_hex(doc)).verdict == verify.GENUINE
    assert verify.verify_document(signed.doc_id, signing.sha256_hex(b"x")).verdict == verify.TAMPERED
    signing.kms_public_key.cache_clear()
    signing.mode.cache_clear()
