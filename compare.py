"""
compare.py  --  Classical (RSA/DH) vs Post-Quantum (ML-DSA/ML-KEM) on THIS machine.

This is the headline result of the project. It measures the classical and post-quantum
primitives side by side on the same hardware, so the comparison is apples-to-apples,
and reports the trade-off that matters for LDACS: signature size, signing cost, and the
resulting per-packet overhead on a bandwidth-limited link.
"""

import os, time, timeit

# Classical
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
# Post-quantum
import oqs

N = 500

def ms(fn, number=N):
    return timeit.timeit(fn, number=number) / number * 1000.0

# ---------- Classical: RSA-2048 / PSS ----------
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
rsa_pub = rsa_key.public_key()
_pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
msg = os.urandom(100)
rsa_sig = rsa_key.sign(msg, _pss, hashes.SHA256())

def rsa_sign(): return rsa_key.sign(msg, _pss, hashes.SHA256())
def rsa_verify(): rsa_pub.verify(rsa_sig, msg, _pss, hashes.SHA256())

rsa_sign_ms = ms(rsa_sign)
rsa_verify_ms = ms(rsa_verify)
rsa_sig_size = len(rsa_sig)

# ---------- Post-quantum: ML-DSA-65 ----------
mldsa = oqs.Signature("ML-DSA-65")
mldsa_pub = mldsa.generate_keypair()
mldsa_ver = oqs.Signature("ML-DSA-65")
mldsa_sig = mldsa.sign(msg)

def mldsa_sign(): return mldsa.sign(msg)
def mldsa_verify(): mldsa_ver.verify(msg, mldsa_sig, mldsa_pub)

mldsa_sign_ms = ms(mldsa_sign)
mldsa_verify_ms = ms(mldsa_verify)
mldsa_sig_size = len(mldsa_sig)

# ---------- Packet size impact ----------
# packet = signature + header(26) + IV(16) + ciphertext(~112 for a 100-byte msg)
HEADER_IV_CT = 26 + 16 + 112
rsa_packet = rsa_sig_size + HEADER_IV_CT
pqc_packet = mldsa_sig_size + HEADER_IV_CT

def line(label, classical, pqc, factor=True):
    f = f"{pqc/classical:>6.1f}x" if (factor and classical) else ""
    print(f"{label:<26}{classical:>14}{pqc:>16}   {f}")

print("\n" + "=" * 64)
print("  CLASSICAL (RSA-2048 / DH)   vs   POST-QUANTUM (ML-DSA / ML-KEM)")
print("=" * 64)
print(f"{'Metric':<26}{'Classical':>14}{'Post-Quantum':>16}   {'PQC/Cls'}")
print("-" * 64)
line("Signature size (bytes)", rsa_sig_size, mldsa_sig_size)
line("Sign time (ms)", round(rsa_sign_ms, 3), round(mldsa_sign_ms, 3))
line("Verify time (ms)", round(rsa_verify_ms, 3), round(mldsa_verify_ms, 3))
line("Packet size, 100B msg", rsa_packet, pqc_packet)
print("-" * 64)

# Key-agreement object sizes
print(f"{'Key-agreement':<26}{'DH (2048-bit)':>14}{'ML-KEM-768':>16}")
print(f"{'  public value (bytes)':<26}{256:>14}{1184:>16}   {1184/256:>6.1f}x")
print("=" * 64)

# Throughput impact estimate (signing dominates)
rsa_pps = 1000.0 / (rsa_sign_ms + rsa_verify_ms)
pqc_pps = 1000.0 / (mldsa_sign_ms + mldsa_verify_ms)
print(f"\nApprox. packets/sec (sign+verify bound):")
print(f"  Classical : {rsa_pps:>8,.0f}")
print(f"  Post-quantum: {pqc_pps:>6,.0f}")
print(f"\nKEY FINDING: ML-DSA signatures are ~{mldsa_sig_size/rsa_sig_size:.0f}x larger than RSA,")
print(f"which inflates every packet -- the central challenge for PQC on the")
print(f"bandwidth-constrained LDACS link. Timings are machine-specific;")
print(f"the SIZE ratio is fixed by the standards and is the durable result.")
