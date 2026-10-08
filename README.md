# Post-Quantum LDACS — Securing the SNP Layer with ML-KEM & ML-DSA

A working, tested prototype that secures the L-band Digital Aeronautical Communications
System (LDACS) Sub-Network Protocol (SNP) layer using the **NIST post-quantum
cryptography standards**:

- **ML-DSA-65 (FIPS 204)** for digital signatures — replaces RSA-2048
- **ML-KEM-768 (FIPS 203)** for key agreement — replaces Diffie–Hellman
- **AES-256** for encryption — retained (already quantum-resistant)

It defends against man-in-the-middle interception, message injection, and impersonation,
supports fragmentation, and is verified by an automated test suite (**10/10 passing**).

> This is the post-quantum counterpart to a classical (RSA/DH) LDACS SNP prototype.
> Its purpose is to answer an open research question: **can post-quantum cryptography
> fit within the bandwidth and timing limits of an aircraft data link?**

---

## The headline finding

Running `compare.py` measures classical vs post-quantum on the same machine:

| Metric                      | Classical (RSA-2048 / DH) | Post-Quantum (ML-DSA-65 / ML-KEM-768) | Ratio    |
| --------------------------- | ------------------------- | ------------------------------------- | -------- |
| Signature size              | 256 B                     | 3,309 B                               | ~13x     |
| Sign time                   | 0.21 – 0.42 ms            | 0.41 – 0.59 ms                        | 1.4–1.9x |
| Verify time                 | 0.02 – 0.05 ms            | 0.10 – 0.18 ms                        | 3.7–4.7x |
| Packet size (100 B message) | 410 B                     | 3,463 B                               | 8.4x     |
| Key-agreement public value  | 256 B (DH)                | 1,184 B (ML-KEM)                      | 4.6x     |

Timings are from two runs of `compare.py` on one machine; they are shown as ranges because
they vary from run to run. Sizes are fixed by the standards.

**The insight:** ML-DSA-65 is slower than RSA-2048 at signing (about 1.4–1.9x) and at
verification (about 4x), but all operations stay well under a millisecond. Signing time
also varies a lot between runs (standard deviation close to the mean, consistent with
ML-DSA's rejection sampling). The larger cost is **size**: every packet grows about 8x.
On a bandwidth-constrained aeronautical link, size rather than CPU is the likely
bottleneck for post-quantum migration. Whether this fits ICAO real-time timing budgets
has **not** been tested here.

### Statistical benchmark (`benchmark_stats.py`)

Mean ± standard deviation over 200 independent runs (ML-KEM: 100 runs):

| Payload | ML-DSA-65 sign (ms) | ML-DSA-65 verify (ms) |
| ------- | ------------------- | --------------------- |
| 64 B    | 0.3551 ± 0.2169     | 0.0948 ± 0.0052       |
| 512 B   | 0.3487 ± 0.2445     | 0.0949 ± 0.0044       |
| 1024 B  | 0.3208 ± 0.2380     | 0.0961 ± 0.0023       |
| 1500 B  | 0.3790 ± 0.2606     | 0.0968 ± 0.0035       |

ML-KEM-768 full ephemeral exchange (one side's cost): 0.1342 ± 0.0316 ms.

### Back-of-envelope link limit (calculated, not measured)

At an assumed 615 kbps link, a 100 B message needs 410 B (classical) or 3,463 B
(post-quantum) on the wire, i.e. roughly 187 vs 22 packets per second. Compute in
`compare.py` (about 1,300–2,000 packets/s, sign+verify bound) is far above that, which is
why size, not computation, is the limiting factor in this setup. These timings come from a
modern laptop CPU; avionics-class hardware is much slower, so the computation share would
be larger there.

### Reproducibility

Measured on: AMD Ryzen 7 8845HS laptop (16 GB RAM), Windows, Python 3.12, liboqs 0.16.0
with liboqs-python 0.15.0 (the library prints a version-mismatch warning). Results depend
on the liboqs build (optimised vs minimal) and on the machine.

---

## Requirements

- **Python 3.10+**
- **`cryptography`** and **`liboqs-python`** (the post-quantum library)

`liboqs-python` wraps a C library (`liboqs`) that is built on first use, so it needs a
C compiler and CMake. The easiest ways to run this are below.

## Installation & running

### Option A — Google Colab (easiest, no local setup) ✅ recommended

Open a free Colab notebook and run:

```
!pip install liboqs-python cryptography
# upload the .py files (or clone your repo), then:
!python keygen.py
!python test_protocol.py
!python compare.py
```

Colab is Linux with build tools preinstalled, so `liboqs` builds automatically.

### Option B — Linux / WSL / macOS

```
# build tools (Debian/Ubuntu):
sudo apt install -y cmake gcc git libssl-dev
pip install liboqs-python cryptography

python keygen.py
python test_protocol.py
python compare.py
```

(On first import, `liboqs-python` downloads and builds `liboqs` — this takes a couple of
minutes once.)

### Option C — Native Windows

Building `liboqs` on Windows needs **CMake** and the **Visual Studio Build Tools (C++)**.
If you'd rather avoid that, use **Option A (Colab)** or **WSL** — both are far simpler.
Once the build tools are installed:

```
pip install liboqs-python cryptography
python keygen.py
python test_protocol.py
python compare.py
```

### Live two-terminal demo

```
python receiver.py      # terminal 1 (ground station)
python sender.py        # terminal 2 (aircraft)
```

> ⚠️ `keygen.py` writes ML-DSA **secret keys** (`*.key`). These are excluded by `.gitignore` — never commit secret keys.

---

## What the tests prove (`test_protocol.py`)

| Check                | Confirms                                        |
| -------------------- | ----------------------------------------------- |
| ML-KEM handshake     | Both sides derive the same 256-bit session key  |
| Round-trip           | Encrypt → ML-DSA sign → verify → decrypt works  |
| Signature size       | ML-DSA signature is 3309 bytes                  |
| MITM confidentiality | Plaintext never appears on the wire             |
| Message injection    | Tampered packet rejected at ML-DSA verification |
| Impersonation        | Packet signed by an unknown key rejected        |
| Fragmentation        | Large payload split and losslessly reassembled  |

---

## Files

| File                        | Role                                                                    |
| --------------------------- | ----------------------------------------------------------------------- |
| `pqc.py`                    | ML-DSA-65 signatures + ML-KEM-768 key agreement (the post-quantum core) |
| `keygen.py`                 | Generates ML-DSA identity keypairs for aircraft + ground                |
| `encryption.py`             | AES-256-CBC with a fresh IV per packet (unchanged, quantum-safe)        |
| `snp.py`                    | SNP encapsulate / decapsulate / reassemble (3309-byte signature)        |
| `handshake.py`              | Authenticated ML-KEM handshake                                          |
| `sender.py` / `receiver.py` | Live UDP demo                                                           |
| `test_protocol.py`          | Correctness + attack test suite                                         |
| `compare.py`                | Classical vs post-quantum comparison (sizes and timings)                |
| `benchmark_stats.py`        | Mean ± stdev timing over repeated runs (ML-DSA sign/verify, ML-KEM)     |
| `requirements.txt`          | Dependencies                                                            |

---

## Status and roadmap (honest)

This is a **research prototype / baseline**, not deployment-grade software. It runs in
software over UDP, not on a real LDACS radio link. The value is in **quantifying the
post-quantum size and overhead trade-off** for LDACS. To my knowledge this has not been
reported for LDACS specifically, but I have not done a systematic literature search, and
related work exists for other constrained links (for example PQC on automotive CAN buses).

Next steps toward real-world fidelity:

- Model the actual LDACS radio channel (real link rates, frame sizes, latency, loss),
  e.g. in **NS-3**.
- Check the ~8x packet inflation against **ICAO real-time timing budgets** for
  safety-of-life messages — the key deployability question.
- Evaluate **ASCON** (NIST lightweight standard) as an AES-256 alternative on
  avionics-class hardware.
- Study side-channel and fault resistance of the implementation.

---

*Built on the [Open Quantum Safe](https://openquantumsafe.org/) `liboqs` library.
ML-KEM (FIPS 203) and ML-DSA (FIPS 204) are the NIST post-quantum standards, 2024.*
