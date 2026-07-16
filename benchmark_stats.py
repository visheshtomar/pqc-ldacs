"""
benchmark_stats.py  --  STATISTICALLY RIGOROUS benchmarking (post-quantum LDACS).

Mirrors the classical repo's benchmark_stats.py exactly, but measures ML-DSA-65
(signing) and ML-KEM-768 (key agreement) instead of RSA-2048 and Diffie-Hellman.
Running each measurement many times and reporting mean +/- stdev (rather than a
single-run number) lets you tell a real difference apart from machine noise --
this matters especially here, since PQC timings vary a lot with the liboqs build
(optimised vs. minimal), as documented in the project README.
"""

import os
import statistics
import time
import subprocess
import sys

subprocess.check_call([sys.executable, "keygen.py"], stdout=subprocess.DEVNULL)

import pqc

N_RUNS = 200
PAYLOAD_SIZES = [64, 512, 1024, 1500]


def timed_runs(fn, n=N_RUNS):
    samples = []
    for _ in range(n):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000.0)
    return (statistics.mean(samples), statistics.stdev(samples),
            min(samples), max(samples))


def load(name):
    with open(f"{name}_secret.key", "rb") as f:
        sk = f.read()
    with open(f"{name}_public.key", "rb") as f:
        pk = f.read()
    return sk, pk


def main():
    as_sk, as_pk = load("aircraft")
    gs_sk, gs_pk = load("ground")
    signer = pqc.PQCSigner(as_sk, gs_pk)
    verifier = pqc.PQCSigner(gs_sk, as_pk)

    print(f"Each figure is mean +/- stdev over {N_RUNS} independent runs.\n")

    print("ML-KEM-768 (full ephemeral exchange, one side's cost)")
    def kem_full_exchange():
        kem_obj, kem_pub = pqc.kem_new_keypair()
        ct, ss = pqc.kem_encapsulate(kem_pub)
        pqc.kem_decapsulate(kem_obj, ct)
    m, s, lo, hi = timed_runs(kem_full_exchange, n=100)
    print(f"  {m:7.4f} +/- {s:.4f} ms   (min {lo:.4f}, max {hi:.4f})\n")

    print(f"{'':>8}{'ML-DSA-65 sign (ms)':>26}{'ML-DSA-65 verify (ms)':>26}")
    for size in PAYLOAD_SIZES:
        data = os.urandom(size)
        m_sg, s_sg, *_ = timed_runs(lambda: signer.sign(data))
        sig = signer.sign(data)
        m_vf, s_vf, *_ = timed_runs(lambda: verifier.verify(data, sig))
        print(f"{size:>8}{m_sg:>18.4f} +/- {s_sg:<6.4f}{m_vf:>18.4f} +/- {s_vf:<6.4f}")

    print("\nNote: report mean +/- stdev, not single-run figures, in any write-up.")
    print("If these numbers look much slower than expected, check whether liboqs")
    print("was built with -DOQS_MINIMAL_BUILD (unoptimised) vs. a full Release build.")


if __name__ == "__main__":
    main()
