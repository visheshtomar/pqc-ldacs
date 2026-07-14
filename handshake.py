"""
handshake.py  --  Authenticated ML-KEM handshake over UDP (post-quantum).

Establishes a fresh forward-secret AES-256 session key using ML-KEM-768, while
authenticating each side with its ML-DSA-65 identity key. This is the post-quantum
replacement for the classical authenticated Diffie-Hellman handshake.

Flow:
  Initiator -> Responder :  ml_kem_public_key || ML-DSA signature
  Responder -> Initiator :  ml_kem_ciphertext  || ML-DSA signature
Both sides end up with the same ML-KEM shared secret, which is fed through HKDF to
produce the AES-256 session key.
"""

import pqc


def initiator_handshake(sock, peer_addr, signer) -> bytes:
    """
    Run the handshake as the INITIATOR (aircraft). `signer` is a PQCSigner that signs
    with our ML-DSA key and verifies with the peer's. Returns the 32-byte session key.
    """
    kem_obj, kem_pub = pqc.kem_new_keypair()
    sock.sendto(kem_pub + signer.sign(kem_pub), peer_addr)

    data, _ = sock.recvfrom(8192)
    ciphertext = data[:pqc.KEM_CIPHERTEXT_SIZE]
    signature = data[pqc.KEM_CIPHERTEXT_SIZE:pqc.KEM_CIPHERTEXT_SIZE + pqc.SIGNATURE_SIZE]
    if not signer.verify(ciphertext, signature):
        raise ValueError("Handshake failed: KEM ciphertext has an invalid signature")

    shared = pqc.kem_decapsulate(kem_obj, ciphertext)
    return pqc.derive_aes_key(shared)


def responder_handshake(sock, signer) -> tuple[bytes, tuple]:
    """
    Run the handshake as the RESPONDER (ground station).
    Returns (session_key, peer_addr).
    """
    data, peer_addr = sock.recvfrom(8192)
    kem_pub = data[:pqc.KEM_PUBLIC_SIZE]
    signature = data[pqc.KEM_PUBLIC_SIZE:pqc.KEM_PUBLIC_SIZE + pqc.SIGNATURE_SIZE]
    if not signer.verify(kem_pub, signature):
        raise ValueError("Handshake failed: KEM public key has an invalid signature")

    ciphertext, shared = pqc.kem_encapsulate(kem_pub)
    sock.sendto(ciphertext + signer.sign(ciphertext), peer_addr)
    return pqc.derive_aes_key(shared), peer_addr
