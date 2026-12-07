# Post-quantum cryptography benchmarks with liboqs

[![tests](https://github.com/goncoco/PQC-Implementation/actions/workflows/tests.yml/badge.svg)](https://github.com/goncoco/PQC-Implementation/actions/workflows/tests.yml)

Code from my bachelor's thesis (TFG). It has two parts:

- **Benchmarks** of post-quantum KEMs (ML-KEM, BIKE, FrodoKEM) and signature schemes (ML-DSA, Dilithium, Falcon, SPHINCS+, MAYO, CROSS) using [liboqs-python](https://github.com/open-quantum-safe/liboqs-python), plus the scripts that turn the results into charts and LaTeX tables.
- **`tfg.py`**, an interactive CLI to create users with post-quantum key pairs, sign and verify files, and encrypt and decrypt files with a hybrid X25519 + ML-KEM-768 key exchange (or any single liboqs KEM) and AES-256-GCM.

## Key results

![Signature timings, NIST level 1](graphs/sig_level1.png)
![Signature scheme sizes](graphs/sizes_sig.png)

Mean of 1000 runs per operation (`results_1k/`), measured from Python on a VirtualBox VM (see [Limitations](#limitations)). KEM timings include AES over a 2 KiB message.

- **ML-KEM is the best all-round KEM.** At level 1 it encapsulates in 0.042 ms against 0.51 ms for FrodoKEM-640 and has the smallest public key and ciphertext (800 and 768 bytes, against 9.6 and 9.8 KB for FrodoKEM-640).
- **BIKE decapsulation is 15 to 23 times slower than its encapsulation**, depending on the level (1.55 ms against 0.10 ms at level 1).
- **Falcon verifies very fast but signs slowly:** 0.053 ms to verify and 3.5 ms to sign for Falcon-512, with compact 752-byte signatures. It fits workloads that verify much more often than they sign, such as certificates.
- **SPHINCS+ trades signature size and speed for a tiny public key.** Its 32-byte public key is the smallest, but SPHINCS+-SHA2-128f signs 6 to 39 times slower than the other level 1 schemes and produces 17 KB signatures.
- **MAYO is the opposite trade-off:** MAYO-2 has the smallest signature (186 bytes) but a 4.9 KB public key.
- **ML-DSA, the standardised version of Dilithium, performs on par with it:** at level 2 both have the same key and signature sizes and sign in 0.33 and 0.38 ms.

## Installation

Tested on Linux with Python 3.14, liboqs 0.16.0 and liboqs-python 0.16.0.2.

liboqs-python is a wrapper around the liboqs C library. On first import it downloads and builds liboqs into `~/_oqs` if it is not already installed, which needs a C compiler, CMake, git and the OpenSSL headers:

```bash
sudo apt install build-essential git libssl-dev   # Debian/Ubuntu

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt cmake ninja

# First import builds liboqs (takes several minutes)
PATH=$PWD/.venv/bin:$PATH .venv/bin/python -c "import oqs; print(oqs.oqs_version())"
```

## Using the CLI

```bash
.venv/bin/python tfg.py
```

The menu lets you create a user (choosing a signature algorithm and a KEM), sign and verify files, encrypt a file for a user and decrypt it with their private key, show key sizes and run quick benchmarks. Keys go to `users/<name>/`, signatures to `sigs/`, and encrypted and decrypted files to `encrypted/` and `decrypted/`.

### Hybrid encryption

The default KEM is `X25519+ML-KEM-768`, the same combination that Chrome and OpenSSH use to protect key exchange against future quantum computers. A file key depends on two shared secrets: one from ML-KEM-768 and one from an ephemeral X25519 exchange with the recipient. Reading the file requires breaking both: X25519 still protects it if a flaw is found in ML-KEM, which is young, and ML-KEM protects it against a quantum computer that breaks X25519. Any single liboqs KEM can also be chosen.

The AES-256 key is derived with HKDF-SHA256 from both secrets, together with the file header and the recipient's X25519 public key, so pieces of different files cannot be combined. Encrypted file formats:

```
hybrid:     version 2 | X25519 ephemeral public key (32) | ML-KEM-768 ciphertext | nonce (12) | AES-256-GCM ciphertext | tag (16)
single KEM: version 1 | KEM ciphertext | nonce (12) | AES-256-GCM ciphertext | tag (16)
```

Everything before the nonce is authenticated as associated data, so modifying any byte of the file makes decryption fail, and in that case nothing is written. The tests check this for every region of both formats, and that decryption fails if either shared secret is wrong.

Tests:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

## Reproducing charts and tables

The raw measurements are in `results*/`, one JSON per algorithm with every sample in milliseconds:

| Directory | Contents |
|---|---|
| `results_1k/` | 1000 iterations per algorithm. Used for every chart, boxplot and table. |
| `results_100/` | 100 iterations per algorithm. Used only for the 100-iteration family charts. |

```bash
.venv/bin/python graphs.py                           # graphs/: bar charts per NIST level and per family
.venv/bin/python boxplots.py                         # boxplots/: full distribution for ML-KEM and Dilithium
.venv/bin/python tables.py                           # tables/results_1k.tex: LaTeX tables with mean, stdev and 95% CI
```

Security levels come from `claimed_nist_level` in liboqs. Dilithium and SPHINCS+ are no longer shipped by liboqs 0.16, so their levels and sizes come from a fallback table in `algorithms.py`, taken from the liboqs 0.10.0 algorithm docs.

`graphs.py` produces three kinds of chart:

- `{kem,sig}_level{N}.png` compares every algorithm of the same NIST level (mean with 95% CI). These use a logarithmic time axis because timings within a level span several orders of magnitude.
- `sizes_kem.png` and `sizes_sig.png` show public key, ciphertext and signature sizes as reported by liboqs, on a logarithmic axis.
- `{mlkem,dilithium}_{ci95,stdev}_{100,1000}.png` shows how ML-KEM and Dilithium scale with the parameter set, for the 100 and 1000 iteration runs, with error bars for either the 95% CI of the mean or ±1 standard deviation.

### Running the benchmarks

```bash
.venv/bin/python benchmark.py --iterations 1000 --out results_new
```

Each algorithm's sign and verify, or encapsulation + AES and decapsulation + AES over a 2 KiB message, is timed with `time.perf_counter`. Algorithms not available in the installed liboqs are skipped with a warning, key pairs are generated if missing, and every JSON records the liboqs, Python, OS and CPU versions. The committed results predate this metadata.

The KEM benchmark still uses AES-CBC with a fixed IV, as when the results were measured, so that the script reproduces them. The CLI does not use that construction.

## Limitations

- The results were measured on a VirtualBox virtual machine. Absolute times depend on the host and on virtualisation noise, which shows up as long tails in the boxplots. Compare algorithms relative to each other rather than reading the numbers as reference values.
- Timings are taken from Python, so they include the cost of the liboqs-python wrapper and of the ctypes calls. For very fast operations such as ML-KEM (around 0.04 ms) this overhead is a significant share of the measured time. For a precise comparison of the algorithms themselves use liboqs' C benchmarks (`speed_kem`, `speed_sig`).
- `tfg.py` is a prototype. Private keys are stored unencrypted on disk, there is no secure key management, and usernames are used directly as directory names. Encryption guarantees confidentiality and integrity but not sender authentication: anyone with a user's public key can encrypt a valid file for them.

## Changes since the original thesis code

- **Security levels.** The tables guessed the NIST level from the algorithm name, which mislabelled some algorithms (e.g. ML-KEM-1024 as Level 1), and the charts grouped signatures by hand with errors (Falcon-1024 and MAYO-2 in the level 3 chart, ML-DSA-44 in level 1). Levels now come from liboqs and the charts are grouped by real level, adding a level 2 signature chart (Dilithium2, ML-DSA-44).
- **Boxplots.** They discarded every sample outside mean ± 95% CI of the mean, which removed most of the data (975 of 1000 samples for Dilithium2 signing). They now show all samples with standard 1.5 IQR whiskers.
- **CLI encryption.** Files were encrypted with AES-CBC, an all-zero IV and no integrity check, and the AES key was the first 32 bytes of the shared secret, which made it AES-128 or AES-192 for FrodoKEM-640 and FrodoKEM-976. It now uses HKDF-SHA256 and AES-256-GCM with a random nonce, and a test checks that flipping a single bit makes decryption fail.
- **Hybrid key exchange.** The CLI adds `X25519+ML-KEM-768` as its default KEM (it was Kyber512).

## License

[MIT](LICENSE)
