"""PII redaction before anything reaches Gemini.

Uses Google Cloud Sensitive Data Protection (DLP) when USE_DLP=true and a
project is configured; the regex fallback below always runs as well, so
Sri Lankan NIC and phone formats are covered either way.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from qs import config

log = config.log

# Order matters: longer number patterns first so a card is not half-eaten as a NIC.
PATTERNS: list[tuple[str, re.Pattern]] = [
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    # Bank-card-like: 13 to 19 digits, optionally grouped with spaces or dashes.
    ("CARD", re.compile(r"(?<![\d+])(?:\d[ -]?){12,18}\d(?!\d)")),
    # Phones: +94 7X XXX XXXX, 94 7X..., 07X XXX XXXX (spaces/dashes allowed).
    ("PHONE", re.compile(r"(?<!\d)(?:\+94|0094|94)[\s-]?7\d(?:[\s-]?\d){7}(?!\d)")),
    ("PHONE", re.compile(r"(?<!\d)07\d(?:[\s-]?\d){7}(?!\d)")),
    # NIC: new format 12 digits, old format 9 digits + V or X.
    ("NIC", re.compile(r"(?<!\d)\d{12}(?!\d)")),
    ("NIC", re.compile(r"(?<![\dA-Za-z])\d{9}[VvXx](?![A-Za-z\d])")),
]


@dataclass
class Redaction:
    text: str
    count: int = 0
    kinds: dict[str, int] = field(default_factory=dict)


def redact_regex(text: str) -> Redaction:
    result = Redaction(text=text)
    for kind, pattern in PATTERNS:
        def _sub(_m, kind=kind):
            result.count += 1
            result.kinds[kind] = result.kinds.get(kind, 0) + 1
            return f"[{kind}]"

        result.text = pattern.sub(_sub, result.text)
    return result


def _dlp_available() -> bool:
    return config.USE_DLP and bool(config.GOOGLE_CLOUD_PROJECT)


DLP_INFO_TYPES = [
    {"name": "EMAIL_ADDRESS"},
    {"name": "PHONE_NUMBER"},
    {"name": "CREDIT_CARD_NUMBER"},
    {"name": "PERSON_NAME"},
]
NIC_CUSTOM = [
    {"info_type": {"name": "LK_NIC"}, "regex": {"pattern": r"\b(\d{12}|\d{9}[VvXx])\b"}}
]


def _redact_dlp_text(text: str) -> tuple[str, int]:
    from google.cloud import dlp_v2  # optional dependency

    client = dlp_v2.DlpServiceClient()
    resp = client.deidentify_content(
        request={
            "parent": f"projects/{config.GOOGLE_CLOUD_PROJECT}/locations/global",
            "inspect_config": {
                "info_types": DLP_INFO_TYPES,
                "custom_info_types": NIC_CUSTOM,
            },
            "deidentify_config": {
                "info_type_transformations": {
                    "transformations": [
                        {"primitive_transformation": {"replace_with_info_type_config": {}}}
                    ]
                }
            },
            "item": {"value": text},
        },
        timeout=config.API_TIMEOUT_S,
    )
    count = sum(s.transformed_count for s in resp.overview.transformation_summaries)
    return resp.item.value, int(count)


def redact_text(text: str) -> Redaction:
    """Redact PII from text. DLP first if enabled, then the regex fallback."""
    dlp_count = 0
    if _dlp_available():
        try:
            text, dlp_count = _redact_dlp_text(text)
        except Exception as exc:
            log.warning("DLP redaction failed, using regex only: %s", type(exc).__name__)
    result = redact_regex(text)
    result.count += dlp_count
    if dlp_count:
        result.kinds["DLP"] = dlp_count
    return result


def redact_image(image_bytes: bytes, mime_type: str) -> tuple[bytes, bool]:
    """Black out PII in an image with DLP. Returns (bytes, redacted_with_dlp)."""
    if not _dlp_available():
        return image_bytes, False
    try:
        from google.cloud import dlp_v2

        client = dlp_v2.DlpServiceClient()
        byte_type = "IMAGE_PNG" if mime_type == "image/png" else "IMAGE_JPEG"
        resp = client.redact_image(
            request={
                "parent": f"projects/{config.GOOGLE_CLOUD_PROJECT}/locations/global",
                "inspect_config": {
                    "info_types": DLP_INFO_TYPES,
                    "custom_info_types": NIC_CUSTOM,
                },
                "byte_item": {"type_": byte_type, "data": image_bytes},
            },
            timeout=config.API_TIMEOUT_S,
        )
        return resp.redacted_image, True
    except Exception as exc:
        log.warning("DLP image redaction failed: %s", type(exc).__name__)
        return image_bytes, False
