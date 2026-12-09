# DEMO legacy code (sample)
import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, padding


def password_hash(pw: str) -> str:
    return hashlib.md5(pw.encode()).hexdigest()


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)
