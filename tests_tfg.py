import os
import json
import platform
import argparse
import oqs
import time
from pathlib import Path
from statistics import mean, stdev
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


kem_algorithms = [
    'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024',
    'BIKE-L1', 'BIKE-L3', 'BIKE-L5',
    'FrodoKEM-640-AES', 'FrodoKEM-976-AES', 'FrodoKEM-1344-AES'
]

sig_algorithms = [
    'Dilithium2', 'Dilithium3', 'Dilithium5',
    'Falcon-512', 'Falcon-1024',
    'SPHINCS+-SHA2-128f-simple', 'SPHINCS+-SHA2-192f-simple', 'SPHINCS+-SHA2-256f-simple',
    'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87',
    'MAYO-1', 'MAYO-2', 'MAYO-3',
    'cross-rsdp-128-balanced', 'cross-rsdp-192-balanced', 'cross-rsdp-256-balanced'
]


# Benchmark config
# The KEM benchmark measures encapsulation/decapsulation plus AES-CBC with a
# fixed IV over a 2 KiB message, exactly as in the thesis, so that this script
# reproduces the published results. The CLI (tfg.py) uses AES-256-GCM instead.
iv = bytes(16)
msg = os.urandom(2048)


def cpu_model():
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def environment():
    return {
        'liboqs_version': oqs.oqs_version(),
        'liboqs_python_version': oqs.oqs_python_version(),
        'python_version': platform.python_version(),
        'os': platform.platform(),
        'cpu': cpu_model(),
    }


def available(algorithms, enabled):
    selected = []
    for alg in algorithms:
        if alg in enabled:
            selected.append(alg)
        else:
            print(f"WARNING: {alg} is not available in liboqs {oqs.oqs_version()}, skipping")
    return selected


# Create key pairs for the algorithms that do not have them yet
def create_missing_keys(sig_algs, kem_algs):
    for alg in sig_algs:
        user_dir = Path(f"users/{alg}")
        if (user_dir / "sig_priv.pem").exists() and (user_dir / "sig_pub.pem").exists():
            continue
        user_dir.mkdir(parents=True, exist_ok=True)
        (user_dir / "config.txt").write_text(f"sig={alg}\nkem=ML-KEM-512\n")  # Dummy KEM
        with oqs.Signature(alg) as sig:
            (user_dir / "sig_pub.pem").write_bytes(sig.generate_keypair())
            (user_dir / "sig_priv.pem").write_bytes(sig.export_secret_key())

    for alg in kem_algs:
        user_dir = Path(f"users/{alg}")
        if (user_dir / "kem_priv.bin").exists() and (user_dir / "kem_pub.bin").exists():
            continue
        user_dir.mkdir(parents=True, exist_ok=True)
        (user_dir / "config.txt").write_text(f"sig=ML-DSA-44\nkem={alg}\n")  # Dummy SIG
        with oqs.KeyEncapsulation(alg) as kem:
            (user_dir / "kem_pub.bin").write_bytes(kem.generate_keypair())
            (user_dir / "kem_priv.bin").write_bytes(kem.export_secret_key())


def benchmark_sig(alg, iterations):
    user_dir = f"users/{alg}"
    sign_times, verify_times = [], []
    sig_priv = Path(f"{user_dir}/sig_priv.pem").read_bytes()
    sig_pub = Path(f"{user_dir}/sig_pub.pem").read_bytes()
    for _ in range(iterations):
        with oqs.Signature(alg, secret_key=sig_priv) as sig:
            t0 = time.perf_counter()
            sig_data = sig.sign(msg)
            t1 = time.perf_counter()
            sign_times.append((t1 - t0) * 1000)

            t0 = time.perf_counter()
            sig.verify(msg, sig_data, sig_pub)
            t1 = time.perf_counter()
            verify_times.append((t1 - t0) * 1000)

    return {
        'sign': {'times': sign_times, 'mean': mean(sign_times), 'stdev': stdev(sign_times)},
        'verify': {'times': verify_times, 'mean': mean(verify_times), 'stdev': stdev(verify_times)},
    }


def benchmark_kem(alg, iterations):
    user_dir = f"users/{alg}"
    enc_times, dec_times = [], []
    kem_pub = Path(f"{user_dir}/kem_pub.bin").read_bytes()
    kem_priv = Path(f"{user_dir}/kem_priv.bin").read_bytes()
    for _ in range(iterations):
        with oqs.KeyEncapsulation(alg) as kem:
            t0 = time.perf_counter()
            ct, ss = kem.encap_secret(kem_pub)
            key = ss[:32]
            cipher = AES.new(key, AES.MODE_CBC, iv)
            enc = cipher.encrypt(pad(msg, 16))
            t1 = time.perf_counter()
            enc_times.append((t1 - t0) * 1000)

        with oqs.KeyEncapsulation(alg, secret_key=kem_priv) as kem:
            t0 = time.perf_counter()
            ss2 = kem.decap_secret(ct)
            key2 = ss2[:32]
            cipher = AES.new(key2, AES.MODE_CBC, iv)
            unpad(cipher.decrypt(enc), 16)
            t1 = time.perf_counter()
            dec_times.append((t1 - t0) * 1000)

    return {
        'encrypt': {'times': enc_times, 'mean': mean(enc_times), 'stdev': stdev(enc_times)},
        'decrypt': {'times': dec_times, 'mean': mean(dec_times), 'stdev': stdev(dec_times)},
    }


def main():
    parser = argparse.ArgumentParser(description="Benchmark PQC KEMs and signatures with liboqs")
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--out", default="results", help="directory for the JSON results")
    args = parser.parse_args()

    os.makedirs(args.out, exist_ok=True)
    sig_algs = available(sig_algorithms, oqs.get_enabled_sig_mechanisms())
    kem_algs = available(kem_algorithms, oqs.get_enabled_kem_mechanisms())
    create_missing_keys(sig_algs, kem_algs)
    env = environment()

    for alg in sig_algs + kem_algs:
        is_sig = alg in sig_algs
        result = {
            'username': alg,
            'signature_algorithm': alg if is_sig else None,
            'kem_algorithm': None if is_sig else alg,
            'iterations': args.iterations,
            'environment': env,
        }
        result.update(benchmark_sig(alg, args.iterations) if is_sig else benchmark_kem(alg, args.iterations))

        with open(f"{args.out}/{alg}.json", "w") as f:
            json.dump(result, f, indent=4)
        print(f"{alg}: done")


if __name__ == "__main__":
    main()
