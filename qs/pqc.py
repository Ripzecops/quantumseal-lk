"""ML-DSA-65 (NIST FIPS 204) primitives behind one small interface.

Backends, in order of preference:
  1. `cryptography` (OpenSSL) if the installed version exposes ML-DSA;
  2. `dilithium-py` (pure-Python FIPS 204 implementation).
Both use the standard FIPS 204 encodings (1952-byte public key, 3309-byte
signature) and an empty context string, so signatures from Cloud KMS
(pure ML-DSA-65) verify with either backend.

The stored private key is the 32-byte FIPS 204 seed (xi), which both backends
can expand into the full key.
"""
from __future__ import annotations

import os

PUBLIC_KEY_BYTES = 1952
SIGNATURE_BYTES = 3309
SEED_BYTES = 32
_MAGIC = b"QSLK-MLDSA65-SEED\n"

BACKEND = ""

try:  # 1. cryptography
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa

    _Priv = _mldsa.MLDSA65PrivateKey
    _Pub = _mldsa.MLDSA65PublicKey
    BACKEND = "cryptography"
except (ImportError, AttributeError):
    try:  # 2. dilithium-py
        from dilithium_py.ml_dsa import ML_DSA_65 as _ML

        BACKEND = "dilithium-py"
    except ImportError:
        BACKEND = ""


def _require() -> None:
    if not BACKEND:
        raise RuntimeError("No ML-DSA implementation installed (need cryptography>=ML-DSA support or dilithium-py)")


def _expand(seed: bytes) -> tuple[object, bytes]:
    """seed -> (backend private object, raw public key)."""
    if BACKEND == "cryptography":
        priv = _Priv.from_seed_bytes(seed)
        return priv, priv.public_key().public_bytes_raw()
    pk, sk = _ML.key_derive(seed)
    return sk, pk


def generate_keypair() -> tuple[bytes, bytes]:
    """Returns (private seed, public key bytes)."""
    _require()
    seed = os.urandom(SEED_BYTES)
    _, public = _expand(seed)
    return seed, public


def dump_private(seed: bytes) -> bytes:
    return _MAGIC + seed.hex().encode()


def load_private(blob: bytes) -> tuple[bytes, bytes]:
    _require()
    if not blob.startswith(_MAGIC):
        raise ValueError("Unknown local key format")
    seed = bytes.fromhex(blob[len(_MAGIC):].decode().strip())
    _, public = _expand(seed)
    return seed, public


def sign(seed: bytes, message: bytes) -> bytes:
    _require()
    priv, _ = _expand(seed)
    if BACKEND == "cryptography":
        return priv.sign(message)
    return _ML.sign(priv, message)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Strict FIPS 204 verification. Any error counts as 'not valid'."""
    _require()
    if len(public_key) != PUBLIC_KEY_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        if BACKEND == "cryptography":
            _Pub.from_public_bytes(public_key).verify(signature, message)
            return True
        return bool(_ML.verify(public_key, message, signature))
    except Exception:  # InvalidSignature, malformed input, ...
        return False
