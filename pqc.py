"""
pqc.py  --  Post-quantum primitives for the LDACS SNP layer.

This replaces the classical asymmetric crypto with the NIST post-quantum standards:
  * RSA-2048 signatures        ->  ML-DSA-65   (FIPS 204)   [authentication + integrity]
  * Diffie-Hellman key exchange->  ML-KEM-768  (FIPS 203)   [key agreement]
AES-256 (in encryption.py) is retained unchanged -- it is already quantum-resistant.

Uses the Open Quantum Safe library via `oqs` (liboqs-python).

The headline difference from the classical version, and the whole point of this
project, is SIZE:
  * an ML-DSA-65 signature is ~3309 bytes  (RSA-2048 was 256)  -> ~13x larger
  * an ML-KEM-768 public key is 1184 bytes and its ciphertext 1088 bytes
On a bandwidth-constrained aeronautical link, these larger objects are exactly what
the benchmarks here are designed to quantify.
"""

import oqs
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Algorithm choices (NIST security category 3).
SIG_ALG = "ML-DSA-65"
KEM_ALG = "ML-KEM-768"

# Fixed sizes for these algorithms (bytes). Used by snp.py to split a received packet.
SIGNATURE_SIZE = 3309      # ML-DSA-65 signature
SIG_PUBLIC_SIZE = 1952     # ML-DSA-65 public key
KEM_PUBLIC_SIZE = 1184     # ML-KEM-768 public key
KEM_CIPHERTEXT_SIZE = 1088 # ML-KEM-768 ciphertext


# ----------------------------------------------------------------------
# Signatures (ML-DSA-65)  --  mirrors the classical DigitalSignature API
# ----------------------------------------------------------------------
class PQCSigner:
    """
    Signs with `secret_key` (this station's ML-DSA secret key) and verifies with
    `peer_public_key` (the other station's ML-DSA public key).
    """

    def __init__(self, secret_key: bytes, peer_public_key: bytes):
        self._signer = oqs.Signature(SIG_ALG, secret_key=secret_key)
        self._verifier = oqs.Signature(SIG_ALG)   # stateless verify (takes pubkey as arg)
        self._peer_public = peer_public_key

    def sign(self, data: bytes) -> bytes:
        return self._signer.sign(data)

    def verify(self, data: bytes, signature: bytes) -> bool:
        return self._verifier.verify(data, signature, self._peer_public)


def generate_signing_keypair() -> tuple[bytes, bytes]:
    """Generate an ML-DSA-65 keypair. Returns (secret_key, public_key)."""
    sig = oqs.Signature(SIG_ALG)
    public_key = sig.generate_keypair()
    secret_key = sig.export_secret_key()
    return secret_key, public_key


# ----------------------------------------------------------------------
# Key agreement (ML-KEM-768)
# ----------------------------------------------------------------------
def kem_new_keypair():
    """
    Create an ephemeral ML-KEM keypair for the INITIATOR.
    Returns (kem_object, public_key). Keep kem_object to decapsulate later.
    """
    kem = oqs.KeyEncapsulation(KEM_ALG)
    public_key = kem.generate_keypair()
    return kem, public_key


def kem_encapsulate(peer_public_key: bytes) -> tuple[bytes, bytes]:
    """
    RESPONDER side: encapsulate a shared secret to `peer_public_key`.
    Returns (ciphertext, shared_secret).
    """
    kem = oqs.KeyEncapsulation(KEM_ALG)
    ciphertext, shared_secret = kem.encap_secret(peer_public_key)
    return ciphertext, shared_secret


def kem_decapsulate(kem_object, ciphertext: bytes) -> bytes:
    """INITIATOR side: recover the shared secret from `ciphertext`."""
    return kem_object.decap_secret(ciphertext)


def derive_aes_key(shared_secret: bytes, info: bytes = b"LDACS-SNP-PQC-AES-256") -> bytes:
    """Derive a 256-bit AES key from the KEM shared secret using HKDF-SHA256."""
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(shared_secret)


if __name__ == "__main__":
    # Self-test.
    sk, pk = generate_signing_keypair()
    signer = PQCSigner(sk, pk)
    sig = signer.sign(b"altitude 10000")
    print("[pqc] ML-DSA-65 signature size:", len(sig), "bytes (RSA-2048 was 256)")
    print("[pqc] valid signature verifies :", signer.verify(b"altitude 10000", sig))
    print("[pqc] tampered message rejected:", not signer.verify(b"altitude 99999", sig))

    kem_obj, kem_pub = kem_new_keypair()
    ct, ss_r = kem_encapsulate(kem_pub)
    ss_i = kem_decapsulate(kem_obj, ct)
    print("[pqc] ML-KEM-768 public key:", len(kem_pub), "bytes, ciphertext:", len(ct), "bytes")
    print("[pqc] KEM shared secrets match:", ss_i == ss_r)
    k1 = derive_aes_key(ss_i); k2 = derive_aes_key(ss_r)
    print("[pqc] derived AES keys match  :", k1 == k2, "(", len(k1), "bytes )")
    assert signer.verify(b"altitude 10000", sig) and ss_i == ss_r and k1 == k2
    print("[pqc] OK")
