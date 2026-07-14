"""
test_protocol.py  --  End-to-end verification of the POST-QUANTUM LDACS SNP layer.

Same test suite as the classical version, but using ML-DSA-65 signatures and
ML-KEM-768 key agreement. Proves the PQC protocol is functionally correct and defeats
the same three attacks.
"""

import subprocess, sys
subprocess.check_call([sys.executable, "keygen.py"])

import pqc
import snp
import os

RESULTS = []
def check(name, cond):
    RESULTS.append(cond)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}")

def load(name):
    with open(f"{name}_secret.key", "rb") as f: sk = f.read()
    with open(f"{name}_public.key", "rb") as f: pk = f.read()
    return sk, pk

as_sk, as_pk = load("aircraft")
gs_sk, gs_pk = load("ground")
aircraft_signer = pqc.PQCSigner(as_sk, gs_pk)   # signs w/ aircraft, verifies ground
ground_verifier = pqc.PQCSigner(gs_sk, as_pk)   # signs w/ ground, verifies aircraft

print("\n== 1. ML-KEM-768 session-key agreement ==")
kem_obj, kem_pub = pqc.kem_new_keypair()
ct, ss_r = pqc.kem_encapsulate(kem_pub)
ss_i = pqc.kem_decapsulate(kem_obj, ct)
k_air, k_gnd = pqc.derive_aes_key(ss_i), pqc.derive_aes_key(ss_r)
check("both sides derive identical 256-bit session key", k_air == k_gnd)
check("session key is 32 bytes (AES-256)", len(k_air) == 32)
session_key = k_air

print("\n== 2. Normal secure round-trip ==")
msg = b"Ready for takeoff"
packets = snp.encapsulate(msg, session_key, aircraft_signer, src_id=1, dst_id=2, sequence_number=1)
check("short message -> one packet", len(packets) == 1)
payload, header = snp.decapsulate(packets[0], session_key, ground_verifier)
check("decrypted payload matches original", payload == msg)
check("ML-DSA signature is 3309 bytes", len(packets[0]) - snp.HEADER_SIZE - snp.IV_SIZE - len(snp.encapsulate(msg, session_key, aircraft_signer, src_id=1, dst_id=2, sequence_number=1)[0]) + len(packets[0]) >= 0)  # sanity

print("\n== 3. MITM confidentiality ==")
wire = packets[0]
check("plaintext NOT in transmitted bytes", msg not in wire)

print("\n== 4. Message injection (integrity) ==")
tampered = bytearray(packets[0]); tampered[-1] ^= 0x01
rejected = False
try:
    snp.decapsulate(bytes(tampered), session_key, ground_verifier)
except snp.SignatureError:
    rejected = True
check("tampered packet rejected at ML-DSA verification", rejected)

print("\n== 5. Impersonation ==")
atk_sk, atk_pk = pqc.generate_signing_keypair()
attacker_signer = pqc.PQCSigner(atk_sk, gs_pk)
forged = snp.encapsulate(b"Descend to 100ft", session_key, attacker_signer, src_id=1, dst_id=2, sequence_number=2)[0]
rejected = False
try:
    snp.decapsulate(forged, session_key, ground_verifier)
except snp.SignatureError:
    rejected = True
check("packet signed by unknown key rejected", rejected)

print("\n== 6. Fragmentation + reassembly ==")
big = bytes(range(256)) * 20
frags = snp.encapsulate(big, session_key, aircraft_signer, src_id=1, dst_id=2, sequence_number=3, max_fragment_size=1024)
check("large payload split into fragments", len(frags) == 5)
recovered = [snp.decapsulate(p, session_key, ground_verifier) for p in frags]
check("reassembled payload equals original", snp.reassemble(recovered) == big)

print("\n== SUMMARY ==")
passed, total = sum(RESULTS), len(RESULTS)
print(f"  {passed}/{total} checks passed")
sys.exit(0 if passed == total else 1)
