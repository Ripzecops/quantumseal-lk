# QuantumSeal LK

[![CI](https://github.com/Ripzecops/quantumseal-lk/actions/workflows/ci.yml/badge.svg)](https://github.com/Ripzecops/quantumseal-lk/actions/workflows/ci.yml)

**Quantum-safe trust for Sri Lankan government documents.**
DevFest Sri Lanka 2026 "AI Kasthiram" · Track: Government Digitalisation

- 🛡️ **Officer** – find quantum-vulnerable cryptography (certificates, configs, code), get a
  Quantum Readiness Score, a CycloneDX 1.6 CBOM, and a Gemini-written fix plan in
  Sinhala, Tamil or English.
- ✍️ **Head of office** – sign documents with a post-quantum signature
  (**ML-DSA-65, NIST FIPS 204**) in **Google Cloud KMS**, issue a QR seal, revoke when needed.
- 👤 **Citizen** – verify any sealed document (cryptographic check, not AI) and get a
  risk check for suspicious WhatsApp notices, in their own language.

Google AI at the core: **Gemini** (via `google-genai`) and the **Agent Development Kit (ADK)**.

## Architecture

```
Streamlit UI (3 tabs, EN/සිං/தமி)
   │  buttons = the only way to scan / sign / revoke
   ▼
Deterministic core ──────────────────────────────────────────────
   scanner.py  regex + X.509 parsing → findings, score   cbom.py → CycloneDX 1.6
   signing.py  Cloud KMS ML-DSA-65 (or local FIPS 204 key)   registry.py (SQLite)
   pqc.py      ML-DSA-65 sign/verify (cryptography / OpenSSL, FIPS 204)
   verify.py   SHA-256 + ML-DSA-65 verify → verdict           qr.py (QSLK1|id|sha256)
   privacy.py  PII redaction (DLP if enabled, regex always)
   ▼ (findings / verdicts / redacted text only)
ADK agents (explain & recommend only, no state-changing tools)
   Guardian (custom root agent: deterministic routing + rules)
     ├─ Explainer   tool: get_scan_findings
     ├─ Verifier    tools: verify_document, get_registry_record
     └─ ScamTriage  structured JSON output (risk_level, reasons, red_flags_found, advice)
```

### Security and privacy design
- **Crypto verdicts are deterministic.** Genuine / Tampered / Revoked / Unknown / Invalid
  signature are decided by SHA-256 + ML-DSA-65 verification. Gemini only explains them.
- **Private keys never leave Cloud KMS** (cloud mode). The app sends payload bytes and gets a signature.
- **QR holds no signature** (`QSLK1|<doc_id>|<sha256>`); the 3.3 KB signature lives in the registry.
  The hash compared is the one *inside the signed payload*, so editing the database breaks the signature.
- **PII redaction before Gemini**: Sri Lankan NIC (old and new), phone numbers, emails and
  card numbers are redacted; the user sees "N items redacted". Sensitive Data Protection
  is used when `USE_DLP=true`.
- **Prompt-injection safety**: uploaded content is sent inside `<<<UNTRUSTED_DATA … >>>`
  delimiters with a system rule that it is never an instruction; agents have no tools that change state.
- **Scanning is opt-in**: live TLS fetch only after the "I own this system / am authorised" box,
  default `localhost`, one host, 5 s timeout, no port scanning.
- **Logging** records events only (scan done, document signed, verdict), never file contents or PII.

### Quantum Readiness Score
`score = 100 − 20 × (distinct classically-weak algorithms) − 15 × (distinct quantum-vulnerable algorithms)`, floored at 0.

| Category | Examples | Fix |
|---|---|---|
| 🔴 Classically weak | MD5, SHA-1, 3DES, RC4, DSA, TLS 1.0/1.1, SSLv3 | replace now |
| 🟠 Quantum-vulnerable | RSA, ECDSA, ECDH, DH, Ed25519 | RSA/ECDH → hybrid ML-KEM-768 + X25519; signatures → ML-DSA-65 |
| 🟢 Quantum-safe / OK | ML-KEM, ML-DSA, SLH-DSA, AES-256, SHA-256+ | keep |

## Run locally

Requires Python 3.11+ (tested with 3.13).

```bash
cd quantumseal-lk
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env        # then fill in GEMINI_API_KEY (or a GCP project for Vertex AI)
python scripts/make_demo_data.py   # sample files in demo_data/
streamlit run app.py
```

### Cloud KMS (cloud mode)
Without `KMS_KEY_VERSION` the app runs in **Local PQC mode** (yellow banner): it generates a
local ML-DSA-65 key in `data/` with a real FIPS 204 implementation. To use Cloud KMS:

```bash
gcloud auth login
gcloud auth application-default login
PROJECT_ID=your-project ./scripts/create_kms_key.sh
# copy the printed KMS_KEY_VERSION=... line into .env, then restart the app
```

The app's identity needs `roles/cloudkms.signerVerifier` and `roles/cloudkms.publicKeyViewer`
on the key (the script grants both to a service account).

### Gemini model and fallback
`GEMINI_MODEL` defaults to `gemini-3.8-flash`. If it is overloaded (503/504/429) or times out,
the app falls back to `GEMINI_FALLBACK_MODELS` (default `gemini-3.6-flash, gemini-3.5-flash,
gemini-3.5-flash-lite`); a model that failed in the last 5 minutes is tried last. The crypto
verdicts never depend on Gemini: if every model is down, the app still scans, signs and verifies.

### Tests
```bash
pytest -q
```
GitHub Actions runs the tests on every push, then builds the Docker image and checks that
the app starts (`.github/workflows/ci.yml`).

### Docker
```bash
docker build -t quantumseal-lk .
docker run -p 8080:8080 -e GEMINI_API_KEY=your-key quantumseal-lk
# open http://localhost:8080
```
The image runs as a non-root user and listens on `$PORT` (default 8080), so it can be deployed
to Cloud Run as is. Secrets are passed as environment variables, never baked into the image.
Without a mounted volume, `data/` (local key and registry) resets when the container restarts.

## Status (prototype)
- Works end to end in **Local PQC mode** (real ML-DSA-65 via OpenSSL). The Cloud KMS path is
  implemented and tested against a fake KMS client; run `scripts/create_kms_key.sh` to go live.
- PII redaction: regex always on; Sensitive Data Protection code path is optional and untested here.
- Not built yet: Web Risk API link check, Firestore registry, stamping the QR onto PDFs.
