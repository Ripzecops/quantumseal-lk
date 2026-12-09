"""Configuration from environment variables.

Secret values are read here and never printed. `status()` only reports
whether something is configured, never the value itself.
"""
from __future__ import annotations

import logging
import os
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

# --- Gemini -----------------------------------------------------------------
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GOOGLE_CLOUD_PROJECT = os.getenv("GOOGLE_CLOUD_PROJECT", "").strip()
GOOGLE_CLOUD_LOCATION = os.getenv("GOOGLE_CLOUD_LOCATION", "global").strip()
# Latest generally available Flash model at the time of writing (Dec 2026).
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-3.8-flash").strip()
# Tried in order when the main model is overloaded (503/504/429) or times out.
GEMINI_FALLBACK_MODELS = [
    m.strip() for m in os.getenv("GEMINI_FALLBACK_MODELS", "gemini-3.6-flash,gemini-3.5-flash,gemini-3.5-flash-lite").split(",")
    if m.strip() and m.strip() != GEMINI_MODEL
]
GEMINI_MODELS = [GEMINI_MODEL] + GEMINI_FALLBACK_MODELS
# "vertex" or "apikey". Default: Vertex AI if a project is set, else API key.
GEMINI_BACKEND = os.getenv("GEMINI_BACKEND", "").strip().lower() or (
    "vertex" if GOOGLE_CLOUD_PROJECT else "apikey"
)

# --- Cloud KMS ---------------------------------------------------------------
# Full key *version* resource name, e.g.
# projects/P/locations/L/keyRings/R/cryptoKeys/K/cryptoKeyVersions/1
KMS_KEY_VERSION = os.getenv("KMS_KEY_VERSION", "").strip()

# --- Optional Google services -------------------------------------------------
USE_DLP = os.getenv("USE_DLP", "false").strip().lower() in ("1", "true", "yes")

# --- Local storage and limits --------------------------------------------------
DATA_DIR = Path(os.getenv("QS_DATA_DIR", str(ROOT / "data")))
REGISTRY_PATH = DATA_DIR / "registry.db"
LOCAL_KEY_PATH = DATA_DIR / "local_mldsa65.key"

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # documents and images
MAX_TEXT_BYTES = 200 * 1024  # pasted / uploaded config and code
NETWORK_TIMEOUT_S = 5  # TLS fetch
API_TIMEOUT_S = 30  # Google API calls
AGENT_TIMEOUT_S = 35  # one agent run on one model, before falling back

# ADK reads these standard variables to build its own Gemini client.
if GEMINI_BACKEND == "vertex":
    os.environ.setdefault("GOOGLE_GENAI_USE_VERTEXAI", "TRUE")
    if GOOGLE_CLOUD_PROJECT:
        os.environ.setdefault("GOOGLE_CLOUD_PROJECT", GOOGLE_CLOUD_PROJECT)
    os.environ.setdefault("GOOGLE_CLOUD_LOCATION", GOOGLE_CLOUD_LOCATION)
else:
    os.environ.setdefault("GOOGLE_GENAI_USE_VERTEXAI", "FALSE")
    # google-genai (used by ADK) reads GEMINI_API_KEY from the environment itself.
    if GEMINI_API_KEY:
        os.environ.setdefault("GEMINI_API_KEY", GEMINI_API_KEY)

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
)
log = logging.getLogger("quantumseal")


_model_failed_at: dict[str, float] = {}


def models_in_order() -> list[str]:
    """Main model first, unless it failed in the last 5 minutes (then it is tried last)."""
    import time

    now = time.time()
    healthy = [m for m in GEMINI_MODELS if now - _model_failed_at.get(m, 0) > 300]
    return healthy + [m for m in GEMINI_MODELS if m not in healthy]


def mark_model_failed(model: str) -> None:
    import time

    _model_failed_at[model] = time.time()


def gemini_configured() -> bool:
    if GEMINI_BACKEND == "vertex":
        return bool(GOOGLE_CLOUD_PROJECT)
    return bool(GEMINI_API_KEY)


def kms_configured() -> bool:
    return bool(KMS_KEY_VERSION)


def status() -> dict:
    """Safe-to-display configuration summary. Never contains secret values."""
    return {
        "gemini_backend": GEMINI_BACKEND,
        "gemini_model": GEMINI_MODEL,
        "gemini_configured": gemini_configured(),
        "kms_configured": kms_configured(),
        "dlp_enabled": USE_DLP,
    }
