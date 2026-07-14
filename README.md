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

Running `compare.py` measures classical vs post-quantum on the same machine. The result:

| Metric | Classical (RSA-2048) | Post-Quantum (ML-DSA-65) | Ratio |
|---|---|---|---|
| Signature size | 256 B | **3309 B** | **~13×** |
| Sign time | ~0.37 ms | ~0.10 ms | **0.3× (PQC faster!)** |
| Packet size (100 B message) | 410 B | **3463 B** | **~8×** |
| Key-agreement public value | 256 B (DH) | 1184 B (ML-KEM) | ~4.6× |

**The insight:** post-quantum crypto is **not slower** — ML-DSA actually *signs faster*
than RSA. The real cost is **size**: every packet grows ~8×. On a bandwidth-constrained
aeronautical link, **bandwidth, not CPU, is the bottleneck** for post-quantum migration.
That is the finding this prototype exists to demonstrate.

---

## Requirements

- **Python 3.10+**
- **`cryptography`** and **`liboqs-python`** (the post-quantum library)

`liboqs-python` wraps a C library (`liboqs`) that is built on first use, so it needs a
C compiler and CMake. The easiest ways to run this are below.

## Installation & running

### Option A — Google Colab (easiest, no local setup) ✅ recommended
Open a free Colab notebook and run:
```python
!pip install liboqs-python cryptography
# upload the .py files (or clone your repo), then:
!python keygen.py
!python test_protocol.py
!python compare.py
```
Colab is Linux with build tools preinstalled, so `liboqs` builds automatically.

### Option B — Linux / WSL / macOS
```bash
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
```bash
python receiver.py      # terminal 1 (ground station)
python sender.py        # terminal 2 (aircraft)
```

> ⚠️ `keygen.py` writes ML-DSA **secret keys** (`*.key`). These are excluded by
> `.gitignore` — never commit secret keys.

---

## What the tests prove (`test_protocol.py`)

| Check | Confirms |
|-------|----------|
| ML-KEM handshake | Both sides derive the same 256-bit session key |
| Round-trip | Encrypt → ML-DSA sign → verify → decrypt works |
| Signature size | ML-DSA signature is 3309 bytes |
| MITM confidentiality | Plaintext never appears on the wire |
| Message injection | Tampered packet rejected at ML-DSA verification |
| Impersonation | Packet signed by an unknown key rejected |
| Fragmentation | Large payload split and losslessly reassembled |

---

## Files

| File | Role |
|------|------|
| `pqc.py` | ML-DSA-65 signatures + ML-KEM-768 key agreement (the post-quantum core) |
| `keygen.py` | Generates ML-DSA identity keypairs for aircraft + ground |
| `encryption.py` | AES-256-CBC with a fresh IV per packet (unchanged, quantum-safe) |
| `snp.py` | SNP encapsulate / decapsulate / reassemble (3309-byte signature) |
| `handshake.py` | Authenticated ML-KEM handshake |
| `sender.py` / `receiver.py` | Live UDP demo |
| `test_protocol.py` | Correctness + attack test suite |
| `compare.py` | **Classical vs post-quantum comparison — the headline result** |
| `requirements.txt` | Dependencies |

---

## Status and roadmap (honest)

This is a **research prototype / baseline**, not deployment-grade software. It runs in
software over UDP, not on a real LDACS radio link. The value is in **quantifying the
post-quantum size/overhead trade-off** for LDACS, which — to the author's knowledge —
has not been benchmarked before.

Next steps toward real-world fidelity:
- Model the actual LDACS radio channel (real link rates, frame sizes, latency, loss),
  e.g. in **NS-3**.
- Check the ~8× packet inflation against **ICAO real-time timing budgets** for
  safety-of-life messages — the key deployability question.
- Evaluate **ASCON** (NIST lightweight standard) as an AES-256 alternative on
  avionics-class hardware.

---

*Built on the [Open Quantum Safe](https://openquantumsafe.org/) `liboqs` library.
ML-KEM (FIPS 203) and ML-DSA (FIPS 204) are the NIST post-quantum standards, 2024.*
