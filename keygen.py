"""
keygen.py  --  Generate ML-DSA-65 identity keypairs for aircraft and ground station.

Replaces RSA key generation with post-quantum ML-DSA-65 (FIPS 204). Each station gets
its own secret key (for signing) and public key (shared with the peer for verifying).
Keys are stored as raw binary files.
"""
import pqc

def make(name: str) -> None:
    secret_key, public_key = pqc.generate_signing_keypair()
    with open(f"{name}_secret.key", "wb") as f:
        f.write(secret_key)
    with open(f"{name}_public.key", "wb") as f:
        f.write(public_key)
    print(f"[keygen] ML-DSA-65 keypair for '{name}' "
          f"(secret {len(secret_key)}B, public {len(public_key)}B)")

def main():
    make("aircraft")
    make("ground")
    print("[keygen] Done. Session AES keys are derived per-session via ML-KEM-768.")

if __name__ == "__main__":
    main()
