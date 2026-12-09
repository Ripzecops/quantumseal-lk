import hashlib

from qs import qr


def test_qr_round_trip():
    sha = hashlib.sha256(b"doc").hexdigest()
    png = qr.make_seal_png("QS-ABCD-2345", sha, "Ministry (DEMO)")
    text = qr.decode_qr_image(png)
    assert text == f"QSLK1|QS-ABCD-2345|{sha}"
    assert qr.parse_payload(text) == ("QS-ABCD-2345", sha)


def test_parse_rejects_garbage():
    assert qr.parse_payload("https://evil.example") is None
