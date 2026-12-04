import os
import json
import oqs
import time
from pathlib import Path
from statistics import mean, stdev
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


os.makedirs("users", exist_ok=True)
os.makedirs("results", exist_ok=True)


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
iterations = 1000
iv = bytes(16)
msg = os.urandom(2048)

# Create users
def create_users():
    for alg in sig_algorithms:
        user_dir = f"users/{alg}"
        os.makedirs(user_dir, exist_ok=True)
        with open(f"{user_dir}/config.txt", "w") as f:
            f.write(f"sig={alg}\nkem=ML-KEM-512\n")  # Dummy KEM
        with oqs.Signature(alg) as sig:
            pub = sig.generate_keypair()
            priv = sig.export_secret_key()
            Path(f"{user_dir}/sig_pub.pem").write_bytes(pub)
            Path(f"{user_dir}/sig_priv.pem").write_bytes(priv)

    for alg in kem_algorithms:
        user_dir = f"users/{alg}"
        os.makedirs(user_dir, exist_ok=True)
        with open(f"{user_dir}/config.txt", "w") as f:
            f.write(f"sig=Dilithium2\nkem={alg}\n")  # Dummy SIG
        with oqs.KeyEncapsulation(alg) as kem:
            pub = kem.generate_keypair()
            priv = kem.export_secret_key()
            Path(f"{user_dir}/kem_pub.bin").write_bytes(pub)
            Path(f"{user_dir}/kem_priv.bin").write_bytes(priv)

# Benchmark all
def benchmark_all_users():
    for username in os.listdir("users"):
        user_dir = f"users/{username}"
        config_path = f"{user_dir}/config.txt"
        if not os.path.exists(config_path):
            continue

        with open(config_path) as f:
            lines = f.read().splitlines()
            sig_alg = next((l.split("=")[1] for l in lines if l.startswith("sig=")), None)
            kem_alg = next((l.split("=")[1] for l in lines if l.startswith("kem=")), None)

        result = {
            'username': username,
            'signature_algorithm': sig_alg,
            'kem_algorithm': kem_alg,
            'iterations': iterations
        }

        if username in sig_algorithms:
            sign_times, verify_times = [], []
            sig_priv = Path(f"{user_dir}/sig_priv.pem").read_bytes()
            sig_pub = Path(f"{user_dir}/sig_pub.pem").read_bytes()
            for _ in range(iterations):
                
                with oqs.Signature(sig_alg, secret_key=sig_priv) as sig:
                    t0 = time.perf_counter()
                    sig_data = sig.sign(msg)
                    t1 = time.perf_counter()
                    sign_times.append((t1 - t0) * 1000)

                    t0 = time.perf_counter()
                    sig.verify(msg, sig_data, sig_pub)
                    t1 = time.perf_counter()
                    verify_times.append((t1 - t0) * 1000)

            result['sign'] = {'times': sign_times, 'mean': mean(sign_times), 'stdev': stdev(sign_times)}
            result['verify'] = {'times': verify_times, 'mean': mean(verify_times), 'stdev': stdev(verify_times)}

        if username in kem_algorithms:
            enc_times, dec_times = [], []
            kem_pub = Path(f"{user_dir}/kem_pub.bin").read_bytes()
            kem_priv = Path(f"{user_dir}/kem_priv.bin").read_bytes()
            for _ in range(iterations):
                with oqs.KeyEncapsulation(kem_alg) as kem:
                    t0 = time.perf_counter()
                    ct, ss = kem.encap_secret(kem_pub)
                    key = ss[:32]
                    cipher = AES.new(key, AES.MODE_CBC, iv)
                    enc = cipher.encrypt(pad(msg, 16))
                    t1 = time.perf_counter()
                    enc_times.append((t1 - t0) * 1000)

                with oqs.KeyEncapsulation(kem_alg, secret_key=kem_priv) as kem:
                    t0 = time.perf_counter()
                    ss2 = kem.decap_secret(ct)
                    key2 = ss2[:32]
                    cipher = AES.new(key2, AES.MODE_CBC, iv)
                    unpad(cipher.decrypt(enc), 16)
                    t1 = time.perf_counter()
                    dec_times.append((t1 - t0) * 1000)

            result['encrypt'] = {'times': enc_times, 'mean': mean(enc_times), 'stdev': stdev(enc_times)}
            result['decrypt'] = {'times': dec_times, 'mean': mean(dec_times), 'stdev': stdev(dec_times)}

        with open(f"results/{username}.json", "w") as f:
            json.dump(result, f, indent=4)

#create_users()
benchmark_all_users()
