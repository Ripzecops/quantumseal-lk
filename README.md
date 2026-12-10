# QuantumSeal LK

[![CI](https://github.com/Ripzecops/quantumseal-lk/actions/workflows/ci.yml/badge.svg)](https://github.com/Ripzecops/quantumseal-lk/actions/workflows/ci.yml)

**Quantum-safe trust for Sri Lankan government documents.**
DevFest Sri Lanka 2026 "AI Kasthiram" · Track: Government Digitalisation

- 🛡️ **Officer** – find quantum-vulnerable cryptography (certificates, configs, code), get a
  Quantum Readiness Score, a CycloneDX 1.6 CBOM, and a Gemini-written fix plan in
  Sinhala, Tamil or English.
- ✍️ **Head of office** – sign documents with a post-quantum signature
  (**ML-DSA-65, NIST FIPS 204**), issue a QR seal, revoke when needed. The demo signs with a
  local ML-DSA-65 key; Google Cloud KMS signing is built but not active yet.
- 👤 **Citizen** – verify any sealed document (cryptographic check, not AI) and get a
  risk check for suspicious WhatsApp notices, in their own language.

Google AI at the core: **Gemini** (via `google-genai`) and the **Agent Development Kit (ADK)**.

## Architecture

![How QuantumSeal LK works](docs/architecture.png)

*Simplified overview. In the code, all three agents use Gemini; scanning, signing and verification are deterministic and run only when a person clicks a button. Detailed module view:*

```
Streamlit UI (3 tabs, EN/සිං/தமி)
   │  buttons = the only way to scan / sign / revoke
   ▼
Deterministic core ──────────────────────────────────────────────
   scanner.py  regex + X.509 parsing → findings, score   cbom.py → CycloneDX 1.6
   signing.py  local ML-DSA-65 key (Cloud KMS: built, not active)   registry.py (SQLite)
   pqc.py      ML-DSA-65 sign/verify (cryptography / OpenSSL, FIPS 204)
   verify.py   SHA-256 + ML-DSA-65 verify → verdict           qr.py (QSLK1|id|sha256)
   privacy.py  PII redaction (regex; DLP built, not active)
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
- **Private keys never leave Cloud KMS** (cloud mode, built but not active in the demo). The app
  sends payload bytes and gets a signature. In Local PQC mode, used today, the key is a local
  file in `data/` that is never committed.
- **QR holds no signature** (`QSLK1|<doc_id>|<sha256>`); the 3.3 KB signature lives in the registry.
  The hash compared is the one *inside the signed payload*, so editing the database breaks the signature.
- **PII redaction before Gemini**: Sri Lankan NIC (old and new), phone numbers, emails and
  card numbers are redacted with regular expressions; the user sees "N items redacted".
  A Sensitive Data Protection (DLP) path exists for `USE_DLP=true` but is not enabled or
  tested in the demo.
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

cp .env.example .env        # then fill in GEMINI_API_KEY
python scripts/make_demo_data.py   # optional: regenerates the sample files in demo_data/

GEMINI_MODEL=gemini-3.5-flash-lite GEMINI_FALLBACK_MODELS=gemini-3.5-flash,gemini-3.8-flash \
  streamlit run app.py --client.showErrorDetails=none --client.toolbarMode=minimal
```
Then open http://localhost:8501. The app runs in **Local PQC mode** (yellow banner).

`GEMINI_MODEL` and `GEMINI_FALLBACK_MODELS` on the command line take precedence over `.env`.
The demo uses `gemini-3.5-flash-lite` first because it responded fastest during testing,
when the newer Flash models were often overloaded.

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
Without the variables above, `GEMINI_MODEL` defaults to `gemini-3.8-flash`. If it is overloaded (503/504/429) or times out,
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
The image runs as a non-root user and listens on `$PORT` (default 8080), so it is ready for
Cloud Run (not deployed yet). Secrets are passed as environment variables, never baked into the image.
Without a mounted volume, `data/` (local key and registry) resets when the container restarts.

## Prototype status
**Running now**
- Local PQC mode: real ML-DSA-65 (NIST FIPS 204) signing and verification via the
  `cryptography` library.
- Gemini via API key (`google-genai`).
- ADK agents: Guardian root agent with explainer, verifier and scam-triage agents.
- PII redaction with regular expressions.

**Built but not active in the demo**
- Cloud KMS signing (tested only against a fake KMS client; `scripts/create_kms_key.sh` sets up a real key).
- Vertex AI backend for Gemini.
- Sensitive Data Protection (DLP) for PII redaction.

**Planned**
- Web Risk API link check (today, links are only checked for a `.gov.lk` domain by code rules).
- Firestore registry (today: SQLite).
- Cloud Run deployment (the Docker image builds and starts in CI).

## AI Tools Used
- **Gemini** (`google-genai`, `gemini-3.5-flash-lite` with fallback models): the core of the
  product. It writes the multilingual explanations, reads text from screenshots and analyses
  scam risk.
- **Google Agent Development Kit (ADK)**: the Guardian root agent and the explainer, verifier
  and scam-triage agents.
- **Claude Code** (Anthropic): building, testing and debugging the prototype.
- **Claude** (Anthropic, chat): research, planning, README drafting, the architecture diagram
  and the demo video script.
