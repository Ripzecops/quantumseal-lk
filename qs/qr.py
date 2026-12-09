"""QR seal: create and decode.

The QR holds only "QSLK1|<doc_id>|<sha256>". The ML-DSA-65 signature
(~3.3 KB) stays in the registry; it is too large for a reliable QR.
"""
from __future__ import annotations

import io
import re

import cv2
import numpy as np
import qrcode
from PIL import Image, ImageDraw, ImageFont

PREFIX = "QSLK1"
_PAYLOAD_RE = re.compile(r"^QSLK1\|(QS-[A-Z0-9]{4}-[A-Z0-9]{4})\|([0-9a-f]{64})$")


def encode_payload(doc_id: str, sha256_hex: str) -> str:
    return f"{PREFIX}|{doc_id}|{sha256_hex}"


def parse_payload(text: str) -> tuple[str, str] | None:
    m = _PAYLOAD_RE.match((text or "").strip())
    return (m.group(1), m.group(2)) if m else None


def make_qr_image(doc_id: str, sha256_hex: str) -> Image.Image:
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=4)
    qr.add_data(encode_payload(doc_id, sha256_hex))
    qr.make(fit=True)
    return qr.make_image(fill_color="black", back_color="white").convert("RGB")


def make_seal_png(doc_id: str, sha256_hex: str, office: str = "") -> bytes:
    """QR plus a caption, as a PNG to print or attach next to the document."""
    qr_img = make_qr_image(doc_id, sha256_hex)
    w, h = qr_img.size
    caption_h = 70
    seal = Image.new("RGB", (w, h + caption_h), "white")
    seal.paste(qr_img, (0, 0))
    draw = ImageDraw.Draw(seal)
    font = ImageFont.load_default(size=18)
    small = ImageFont.load_default(size=13)
    draw.text((w // 2, h + 4), f"QuantumSeal LK  {doc_id}", fill="black", font=font, anchor="ma")
    draw.text((w // 2, h + 28), "ML-DSA-65 post-quantum signature", fill="#444", font=small, anchor="ma")
    if office:
        draw.text((w // 2, h + 46), office[:60], fill="#444", font=small, anchor="ma")
    buf = io.BytesIO()
    seal.save(buf, format="PNG")
    return buf.getvalue()


def decode_qr_image(image_bytes: bytes) -> str | None:
    """Decode the first QR code in a photo or screenshot. Returns its text or None."""
    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        return None
    detector = cv2.QRCodeDetector()
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    # Try as-is, then a few cheap clean-ups that help with phone photos.
    candidates = [img, gray, cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1]]
    if max(gray.shape) < 800:
        candidates.append(cv2.resize(gray, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC))
    for c in candidates:
        try:
            text, _points, _ = detector.detectAndDecode(c)
        except cv2.error:
            continue
        if text:
            return text
    return None
