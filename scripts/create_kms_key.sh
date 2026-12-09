#!/usr/bin/env bash
# Create the Cloud KMS key ring and ML-DSA-65 signing key for QuantumSeal LK.
# Usage: PROJECT_ID=my-project ./scripts/create_kms_key.sh
#
# Notes (Cloud KMS docs, Dec 2026):
#  - Algorithm pq-sign-ml-dsa-65 (REST PQ_SIGN_ML_DSA_65) is "pure" ML-DSA (FIPS 204):
#    AsymmetricSign takes the raw `data`, not a digest.
#  - PQC algorithms are available with protection level SOFTWARE only (no HSM yet).
#  - Public key export: --public-key-format nist-pqc (raw 1952-byte FIPS 204 key).
set -euo pipefail

: "${PROJECT_ID:?Set PROJECT_ID}"
LOCATION="${LOCATION:-asia-south1}"          # Mumbai: closest region to Sri Lanka
KEYRING="${KEYRING:-quantumseal}"
KEY="${KEY:-doc-signing-mldsa65}"
SA_NAME="${SA_NAME:-quantumseal-app}"
SA="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud config set project "$PROJECT_ID"
gcloud services enable cloudkms.googleapis.com

gcloud kms keyrings create "$KEYRING" --location "$LOCATION" || echo "key ring exists"

gcloud kms keys create "$KEY" \
  --keyring "$KEYRING" \
  --location "$LOCATION" \
  --purpose asymmetric-signing \
  --default-algorithm pq-sign-ml-dsa-65 \
  --protection-level software || echo "key exists"

# Service account for the app, with least privilege on this one key:
#  - roles/cloudkms.signerVerifier  : AsymmetricSign
#  - roles/cloudkms.publicKeyViewer : GetPublicKey (for verification)
gcloud iam service-accounts create "$SA_NAME" --display-name "QuantumSeal LK app" || echo "SA exists"
for ROLE in roles/cloudkms.signerVerifier roles/cloudkms.publicKeyViewer; do
  gcloud kms keys add-iam-policy-binding "$KEY" \
    --keyring "$KEYRING" --location "$LOCATION" \
    --member "serviceAccount:${SA}" --role "$ROLE"
done

# If you run the app with your own user account (gcloud auth application-default login),
# grant the same two roles to yourself instead, e.g.:
#   --member "user:you@example.com"

# Quick check: export the public key
gcloud kms keys versions get-public-key 1 \
  --key "$KEY" --keyring "$KEYRING" --location "$LOCATION" \
  --public-key-format nist-pqc --output-file /tmp/quantumseal_mldsa65.pub
echo "Public key bytes: $(wc -c < /tmp/quantumseal_mldsa65.pub) (expected 1952)"

echo
echo "Add this to .env:"
echo "KMS_KEY_VERSION=projects/${PROJECT_ID}/locations/${LOCATION}/keyRings/${KEYRING}/cryptoKeys/${KEY}/cryptoKeyVersions/1"
