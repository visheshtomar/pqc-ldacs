"""
throughput_socket.py  --  PQC throughput over real UDP sockets (network-limited view).

Unlike throughput.py (pure CPU), this sends every packet through actual UDP sockets
between two threads. The socket becomes part of the bottleneck, giving a "real-world
impact" view. Uses the post-quantum pipeline (AES-256 + ML-DSA-65).
"""

import os, sys, time, socket, threading, struct, subprocess

subprocess.check_call([sys.executable, "keygen.py"], stdout=subprocess.DEVNULL)

import pqc
import snp

def load(name):
    with open(f"{name}_secret.key", "rb") as f: sk = f.read()
    with open(f"{name}_public.key", "rb") as f: pk = f.read()
    return sk, pk

as_sk, as_pk = load("aircraft")
gs_sk, gs_pk = load("ground")
signer = pqc.PQCSigner(as_sk, gs_pk)
verifier = pqc.PQCSigner(gs_sk, as_pk)
session_key = os.urandom(32)

NUM_PACKETS = 3000
PAYLOAD_SIZE = 100
payload = os.urandom(PAYLOAD_SIZE)
RX = ("127.0.0.1", 5402)


def encapsulate_plain(payload, seq):
    header = struct.pack(snp._HEADER_FORMAT, 1, 1, 2, seq, 0,
                         int(time.time()) & 0xFFFFFFFF, 0, 0, 0, 1, len(payload))
    return header + payload


def receiver_thread(secure, done):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(RX)
    s.settimeout(5)
    count = 0
    try:
        while count < NUM_PACKETS:
            data, _ = s.recvfrom(65535)
            if secure:
                snp.decapsulate(data, session_key, verifier)
            else:
                _ = data[snp.HEADER_SIZE:]
            count += 1
    except socket.timeout:
        pass
    s.close()
    done["count"] = count


def run(secure: bool):
    done = {"count": 0}
    t = threading.Thread(target=receiver_thread, args=(secure, done), daemon=True)
    t.start()
    time.sleep(0.3)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    start = time.perf_counter()
    for i in range(NUM_PACKETS):
        if secure:
            pkt = snp.encapsulate(payload, session_key, signer,
                                  src_id=1, dst_id=2, sequence_number=i)[0]
        else:
            pkt = encapsulate_plain(payload, i)
        s.sendto(pkt, RX)
    elapsed = time.perf_counter() - start
    s.close()
    t.join(timeout=6)
    return NUM_PACKETS * PAYLOAD_SIZE, elapsed


def kbps(b, t):
    return (b * 8) / t / 1000

print(f"\nSending {NUM_PACKETS} packets x {PAYLOAD_SIZE} bytes over real UDP sockets.\n")
bb, bt = run(secure=False)
sb, st = run(secure=True)
base, sec = kbps(bb, bt), kbps(sb, st)

print(f"{'Mode':<34}{'Throughput':>15}")
print("-" * 49)
print(f"{'Baseline (no crypto, UDP)':<34}{base:>10,.0f} Kbps")
print(f"{'Secured (AES + ML-DSA, UDP)':<34}{sec:>10,.0f} Kbps")
print("-" * 49)
print(f"Throughput drop from cryptography: {(1 - sec/base)*100:.1f}%")
print("\nNetwork (socket) is part of the bottleneck here. Compare with")
print("throughput.py (CPU-only) and with the classical repo's numbers.")
