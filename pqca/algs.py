"""Key generation and signing helpers for the algorithms the CA supports.

Classical: RSA-3072, ECDSA P-256. Post-quantum: ML-DSA-44/65/87 (FIPS 204).
ML-DSA signs the message directly (no separate hash), so the hash argument
passed to cryptography's builders must be None for it, and for Ed25519.
"""
from __future__ import annotations

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa

ALGORITHMS = ("rsa3072", "p256", "mldsa44", "mldsa65", "mldsa87")

_MLDSA = {
    "mldsa44": mldsa.MLDSA44PrivateKey,
    "mldsa65": mldsa.MLDSA65PrivateKey,
    "mldsa87": mldsa.MLDSA87PrivateKey,
}

_MLDSA_PUB = (mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey)


def generate_key(alg: str):
    if alg == "rsa3072":
        return rsa.generate_private_key(public_exponent=65537, key_size=3072)
    if alg == "p256":
        return ec.generate_private_key(ec.SECP256R1())
    if alg in _MLDSA:
        return _MLDSA[alg].generate()
    raise ValueError(f"unsupported algorithm: {alg} (choose from {', '.join(ALGORITHMS)})")


def alg_name(key) -> str:
    """Name of the algorithm for a private or public key."""
    pub = key.public_key() if hasattr(key, "public_key") else key
    if isinstance(pub, rsa.RSAPublicKey):
        return f"rsa{pub.key_size}"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return {"secp256r1": "p256"}.get(pub.curve.name, pub.curve.name)
    for name, cls in zip(("mldsa44", "mldsa65", "mldsa87"), _MLDSA_PUB):
        if isinstance(pub, cls):
            return name
    raise ValueError(f"unknown key type {type(pub).__name__}")


def sign_hash_for(key):
    """Hash algorithm to pass to cryptography's X.509 builders for this signing key."""
    if alg_name(key).startswith("mldsa"):
        return None
    return hashes.SHA256()


def verify_signature(public_key, signature: bytes, data: bytes, sig_hash) -> None:
    """Verify a signature over data. Raises cryptography.exceptions.InvalidSignature."""
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(signature, data, padding.PKCS1v15(), sig_hash)
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(signature, data, ec.ECDSA(sig_hash))
    elif isinstance(public_key, _MLDSA_PUB):
        public_key.verify(signature, data)
    else:
        raise ValueError(f"unsupported public key type {type(public_key).__name__}")


def key_to_pem(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def load_key_pem(data: bytes):
    return serialization.load_pem_private_key(data, password=None)
