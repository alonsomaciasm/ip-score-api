"""
Post-Quantum Cryptography (PQC) primitives for ip-score-api.
Implements NIST FIPS 203 (ML-KEM-768) and NIST FIPS 204 (ML-DSA-44)
via pqcrypto for quantum-resistant key encapsulation and digital signatures.
"""

from typing import Tuple
from pqcrypto.kem import ml_kem_768
from pqcrypto.sign import ml_dsa_44


def generate_kem_keypair() -> Tuple[bytes, bytes]:
    """Generate an ML-KEM-768 (FIPS 203) public/secret keypair."""
    return ml_kem_768.keygen()


def kem_encapsulate(public_key: bytes) -> Tuple[bytes, bytes]:
    """Encapsulate a shared secret using the recipient's ML-KEM-768 public key.
    Returns (ciphertext, shared_secret).
    """
    return ml_kem_768.encaps(public_key)


def kem_decapsulate(secret_key: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate a shared secret using the recipient's ML-KEM-768 secret key."""
    return ml_kem_768.decaps(secret_key, ciphertext)


def generate_sig_keypair() -> Tuple[bytes, bytes]:
    """Generate an ML-DSA-44 (FIPS 204) public/secret signing keypair."""
    return ml_dsa_44.keygen()


def sign_message(secret_key: bytes, message: bytes) -> bytes:
    """Sign a message using an ML-DSA-44 secret key."""
    return ml_dsa_44.sign(secret_key, message)


def verify_signature(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an ML-DSA-44 signature. Returns True if valid, False otherwise."""
    try:
        ml_dsa_44.verify(public_key, message, signature)
        return True
    except Exception:
        return False
