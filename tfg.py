# Colours
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
BLUE = "\033[94m"
RESET = "\033[0m"

import oqs
import os
import time
from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.DH import import_x25519_private_key, import_x25519_public_key, key_agreement
from Crypto.Protocol.KDF import HKDF
from Crypto.PublicKey import ECC
from statistics import mean

#------------------------------------------------------------------------

# Encrypted file formats (all lengths in bytes):
#   v1, single KEM: version (1) | KEM ciphertext | nonce (12) | AES-256-GCM ciphertext | tag (16)
#   v2, hybrid:     version (1) | X25519 ephemeral public key (32) | ML-KEM-768 ciphertext
#                   | nonce (12) | AES-256-GCM ciphertext | tag (16)
# Everything before the nonce is the header: it is not encrypted but is
# authenticated as associated data, so tampering with any byte of the file
# makes decryption fail.
FORMAT_SINGLE = 1
FORMAT_HYBRID = 2
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32

# Hybrid KEM: the file key depends on both an X25519 and an ML-KEM-768 shared
# secret, so an attacker has to break both (as in TLS X25519MLKEM768).
HYBRID_KEM = "X25519+ML-KEM-768"
HYBRID_PQ_KEM = "ML-KEM-768"
X25519_LEN = 32


def derive_key(shared_secret, kem_alg, context=b""):
    # The KEM shared secret length depends on the algorithm (e.g. 16 bytes for
    # FrodoKEM-640, 32 for ML-KEM), so it is never used directly as an AES key.
    # HKDF always yields a 32-byte key and binds it to this use and this KEM.
    info = b"tfg-pqc file encryption v1|" + kem_alg.encode() + context
    return HKDF(shared_secret, KEY_LEN, salt=b"", hashmod=SHA256, context=info)


def _seal(key, header, data):
    nonce = os.urandom(NONCE_LEN)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(header)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return header + nonce + ciphertext + tag


def _open(key, header, body):
    # body = nonce | ciphertext | tag; raises ValueError if authentication fails
    cipher = AES.new(key, AES.MODE_GCM, nonce=body[:NONCE_LEN], mac_len=TAG_LEN)
    cipher.update(header)
    return cipher.decrypt_and_verify(body[NONCE_LEN:-TAG_LEN], body[-TAG_LEN:])


def _x25519(**keys):
    return key_agreement(kdf=lambda shared: shared, **keys)


def generate_kem_keypair(kem_alg):
    """Returns (public, private) as bytes; hybrid keys are X25519 || ML-KEM-768."""
    if kem_alg == HYBRID_KEM:
        x_priv = ECC.generate(curve="Curve25519")
        with oqs.KeyEncapsulation(HYBRID_PQ_KEM) as kem:
            pq_pub = kem.generate_keypair()
            pq_priv = kem.export_secret_key()
        return (x_priv.public_key().export_key(format="raw") + pq_pub,
                x_priv.seed + pq_priv)
    with oqs.KeyEncapsulation(kem_alg) as kem:
        return kem.generate_keypair(), kem.export_secret_key()


def encrypt_bytes(kem_alg, kem_pub, data):
    if kem_alg == HYBRID_KEM:
        return _encrypt_hybrid(kem_pub, data)

    with oqs.KeyEncapsulation(kem_alg) as kem:
        kem_ct, ss = kem.encap_secret(kem_pub)
    header = bytes([FORMAT_SINGLE]) + kem_ct
    return _seal(derive_key(ss, kem_alg), header, data)


def decrypt_bytes(kem_alg, kem_priv, blob):
    # Raises ValueError if the file is malformed or has been modified.
    if kem_alg == HYBRID_KEM:
        return _decrypt_hybrid(kem_priv, blob)

    with oqs.KeyEncapsulation(kem_alg, secret_key=kem_priv) as kem:
        header_len = 1 + kem.details["length_ciphertext"]
        if len(blob) < header_len + NONCE_LEN + TAG_LEN:
            raise ValueError("Encrypted file is too short")
        if blob[0] != FORMAT_SINGLE:
            raise ValueError(f"Unexpected file format version {blob[0]}")
        header = blob[:header_len]
        ss = kem.decap_secret(header[1:])
    return _open(derive_key(ss, kem_alg), header, blob[header_len:])


def _encrypt_hybrid(kem_pub, data):
    x_pub, pq_pub = kem_pub[:X25519_LEN], kem_pub[X25519_LEN:]

    with oqs.KeyEncapsulation(HYBRID_PQ_KEM) as kem:
        pq_ct, pq_ss = kem.encap_secret(pq_pub)
    eph = ECC.generate(curve="Curve25519")
    x_ss = _x25519(eph_priv=eph, static_pub=import_x25519_public_key(x_pub))

    header = bytes([FORMAT_HYBRID]) + eph.public_key().export_key(format="raw") + pq_ct
    # Both secrets feed the KDF together with the header and the recipient's
    # X25519 key, so neither secret alone determines the key and pieces of
    # different files cannot be mixed.
    key = derive_key(pq_ss + x_ss, HYBRID_KEM, context=b"|" + header + x_pub)
    return _seal(key, header, data)


def _decrypt_hybrid(kem_priv, blob):
    x_seed, pq_priv = kem_priv[:X25519_LEN], kem_priv[X25519_LEN:]

    with oqs.KeyEncapsulation(HYBRID_PQ_KEM, secret_key=pq_priv) as kem:
        header_len = 1 + X25519_LEN + kem.details["length_ciphertext"]
        if len(blob) < header_len + NONCE_LEN + TAG_LEN:
            raise ValueError("Encrypted file is too short")
        if blob[0] != FORMAT_HYBRID:
            raise ValueError(f"Unexpected file format version {blob[0]}")
        header = blob[:header_len]
        pq_ss = kem.decap_secret(header[1 + X25519_LEN:])

    x_priv = import_x25519_private_key(x_seed)
    # Raises ValueError for invalid (e.g. low-order) ephemeral public keys
    x_ss = _x25519(static_priv=x_priv, eph_pub=import_x25519_public_key(header[1:1 + X25519_LEN]))
    x_pub = x_priv.public_key().export_key(format="raw")
    key = derive_key(pq_ss + x_ss, HYBRID_KEM, context=b"|" + header + x_pub)
    return _open(key, header, blob[header_len:])

#------------------------------------------------------------------------

def create_user(username):
    user_dir = f"users/{username}"
    os.makedirs(user_dir, exist_ok=True)


    print(f"{BLUE}Choose signature algorithm:{RESET}")
    print(oqs.get_enabled_sig_mechanisms())
    sig_alg = input("Enter signature algorithm (default Falcon-512): ") or "Falcon-512"


    print(f"{BLUE}Choose KEM algorithm:{RESET}")
    print([HYBRID_KEM, *oqs.get_enabled_kem_mechanisms()])
    kem_alg = input(f"Enter KEM algorithm (default {HYBRID_KEM}): ") or HYBRID_KEM


    with open(f"{user_dir}/config.txt", "w") as f:
        f.write(f"sig={sig_alg}\nkem={kem_alg}\n")

    with oqs.Signature(sig_alg) as sig:
        pub = sig.generate_keypair()
        priv = sig.export_secret_key()
        with open(f"{user_dir}/sig_pub.pem", "wb") as f:
            f.write(pub)
        with open(f"{user_dir}/sig_priv.pem", "wb") as f:
            f.write(priv)

    pub, priv = generate_kem_keypair(kem_alg)
    with open(f"{user_dir}/kem_pub.bin", "wb") as f:
        f.write(pub)
    with open(f"{user_dir}/kem_priv.bin", "wb") as f:
        f.write(priv)

    print(f"{GREEN}User '{username}' created with:\n- Signature: {sig_alg}\n- KEM: {kem_alg}{RESET}")


#------------------------------------------------------------------------



def list_algorithms():
    print(f"{BLUE}Available KEM algorithms:{RESET}")
    print([HYBRID_KEM, *oqs.get_enabled_kem_mechanisms()])
    print(f"{BLUE}Available Signature algorithms:{RESET}")
    print(oqs.get_enabled_sig_mechanisms())

#------------------------------------------------------------------------


def get_user_algorithms(username):
    config_path = f"users/{username}/config.txt"
    if not os.path.exists(config_path):
        raise FileNotFoundError("User configuration not found.")

    with open(config_path) as f:
        lines = f.read().splitlines()
        sig_alg = next(line.split("=")[1] for line in lines if line.startswith("sig="))
        kem_alg = next(line.split("=")[1] for line in lines if line.startswith("kem="))
        return sig_alg, kem_alg

#------------------------------------------------------------------------


def sign_file(username, message_file):
    user_dir = f"users/{username}"
    try:
        sig_alg, _ = get_user_algorithms(username)

        with open(f"{user_dir}/sig_priv.pem", "rb") as f:
            sig_priv = f.read()
        with open(message_file, "rb") as f:
            msg = f.read()

        with oqs.Signature(sig_alg, secret_key=sig_priv) as sig:
            signature = sig.sign(msg)

        sig_path = f"sigs/{username}_{os.path.basename(message_file)}.sig"
        with open(sig_path, "wb") as f:
            f.write(signature)

        print(f"{GREEN}File signed by '{username}' with {sig_alg}. Signature saved as '{sig_path}'{RESET}")
    except FileNotFoundError:
        print(f"{RED}User not found. Create user first.{RESET}")


#------------------------------------------------------------------------


def verify_file(username, message_file):
    user_dir = f"users/{username}"
    try:
        sig_alg, _ = get_user_algorithms(username)

        with open(f"{user_dir}/sig_pub.pem", "rb") as f:
            sig_pub = f.read()
        with open(message_file, "rb") as f:
            msg = f.read()
        with open(f"sigs/{username}_{os.path.basename(message_file)}.sig", "rb") as f:
            sig_data = f.read()

        with oqs.Signature(sig_alg) as sig:
            valid = sig.verify(msg, sig_data, sig_pub)

        if valid:
            print(f"{GREEN}Signature by '{username}' is VALID (using {sig_alg}).{RESET}")
        else:
            print(f"{RED}Signature by '{username}' is INVALID.{RESET}")
    except FileNotFoundError:
        print(f"{RED}Required signature or key file not found.{RESET}")


#------------------------------------------------------------------------


def encrypt_file(username, infile, outfile):
    user_dir = f"users/{username}"
    try:
        _, kem_alg = get_user_algorithms(username)

        with open(f"{user_dir}/kem_pub.bin", "rb") as f:
            kem_pub = f.read()

        with open(infile, "rb") as f:
            data = f.read()

        encrypted = encrypt_bytes(kem_alg, kem_pub, data)

        with open(f"encrypted/{outfile}", "wb") as f:
            f.write(encrypted)

        print(f"{GREEN}File encrypted as 'encrypted/{outfile}' using {kem_alg}.{RESET}")
    except FileNotFoundError:
        print(f"{RED}User not found. Create user first.{RESET}")


#------------------------------------------------------------------------


def decrypt_file(username, infile, outfile):
    user_dir = f"users/{username}"
    try:
        _, kem_alg = get_user_algorithms(username)

        with open(f"{user_dir}/kem_priv.bin", "rb") as f:
            kem_priv = f.read()
        with open(f"encrypted/{infile}", "rb") as f:
            full_data = f.read()

        try:
            decrypted = decrypt_bytes(kem_alg, kem_priv, full_data)
        except ValueError:
            # Nothing is written: a modified file must not yield any plaintext.
            print(f"{RED}Decryption failed: the file is corrupted, was modified, or was not encrypted for '{username}'.{RESET}")
            return

        with open(f"decrypted/{outfile}", "wb") as f:
            f.write(decrypted)

        print(f"{GREEN}File decrypted as 'decrypted/{outfile}' using {kem_alg}.{RESET}")
    except FileNotFoundError:
        print(f"{RED}User or file not found.{RESET}")


#------------------------------------------------------------------------


def show_user_info(username):
    user_dir = f"users/{username}"
    try:
        sig_alg, kem_alg = get_user_algorithms(username)

        print(f"{BLUE}User: {username}{RESET}")
        print(f"Signature algorithm: {sig_alg}")
        print(f"KEM algorithm: {kem_alg}")

        paths = {
            "KEM Public Key": f"{user_dir}/kem_pub.bin",
            "KEM Private Key": f"{user_dir}/kem_priv.bin",
            "Signature Public Key": f"{user_dir}/sig_pub.pem",
            "Signature Private Key": f"{user_dir}/sig_priv.pem"
        }

        for label, path in paths.items():
            if os.path.exists(path):
                size = os.path.getsize(path)
                print(f"{label}: {size} bytes ({size/1024:.2f} KB)")
            else:
                print(f"{label}: Not found")

    except FileNotFoundError:
        print(f"{RED}User not found or config missing.{RESET}")


#------------------------------------------------------------------------


def benchmark_sign(username):
    try:
        sig_alg, _ = get_user_algorithms(username)
        with open(f"users/{username}/sig_priv.pem", "rb") as f:
            sig_priv = f.read()

        msg = os.urandom(2048)

        start = time.perf_counter()
        with oqs.Signature(sig_alg, secret_key=sig_priv) as sig:
            sig.sign(msg)
        end = time.perf_counter()

        print(f"{BLUE}Signing time with {sig_alg}: {(end - start) * 1000:.2f} ms{RESET}")
    except Exception as e:
        print(f"{RED}Benchmark sign failed: {e}{RESET}")



#------------------------------------------------------------------------


def benchmark_verify(username):
    try:
        sig_alg, _ = get_user_algorithms(username)
        with open(f"users/{username}/sig_pub.pem", "rb") as f:
            sig_pub = f.read()
        with open(f"users/{username}/sig_priv.pem", "rb") as f:
            sig_priv = f.read()

        msg = os.urandom(2048)
        with oqs.Signature(sig_alg, secret_key=sig_priv) as sig:
            sig_data = sig.sign(msg)

        start = time.perf_counter()
        with oqs.Signature(sig_alg) as sig:
            sig.verify(msg, sig_data, sig_pub)
        end = time.perf_counter()

        print(f"{BLUE}Verification time with {sig_alg}: {(end - start) * 1000:.2f} ms{RESET}")
    except Exception as e:
        print(f"{RED}Benchmark verify failed: {e}{RESET}")

#------------------------------------------------------------------------


def benchmark_encrypt_full(username, infile):
    try:
        _, kem_alg = get_user_algorithms(username)
        with open(f"users/{username}/kem_pub.bin", "rb") as f:
            kem_pub = f.read()
        with open(infile, "rb") as f:
            data = f.read()

        start = time.perf_counter()
        encrypt_bytes(kem_alg, kem_pub, data)
        end = time.perf_counter()
        print(f"{BLUE}Full encryption (encap + AES-GCM) with {kem_alg}: {(end - start) * 1000:.2f} ms{RESET}")
    except Exception as e:
        print(f"{RED}Benchmark encrypt full failed: {e}{RESET}")


#------------------------------------------------------------------------


def benchmark_decrypt_full(username, infile):
    try:
        _, kem_alg = get_user_algorithms(username)
        with open(f"users/{username}/kem_priv.bin", "rb") as f:
            kem_priv = f.read()
        with open(f"encrypted/{infile}", "rb") as f:
            full_data = f.read()

        start = time.perf_counter()
        decrypt_bytes(kem_alg, kem_priv, full_data)
        end = time.perf_counter()
        print(f"{BLUE}Full decryption (decap + AES-GCM) with {kem_alg}: {(end - start) * 1000:.2f} ms{RESET}")
    except Exception as e:
        print(f"{RED}Benchmark decrypt full failed: {e}{RESET}")



#------------------------------------------------------------------------


def benchmark_massive(username, infile, iterations=100):
    try:
        sig_alg, kem_alg = get_user_algorithms(username)
        sign_times, verify_times, enc_times, dec_times = [], [], [], []

        user_dir = f"users/{username}"
        with open(f"{user_dir}/sig_pub.pem", "rb") as f:
            pub = f.read()
        with open(f"{user_dir}/sig_priv.pem", "rb") as f:
            priv = f.read()
        with open(f"{user_dir}/kem_pub.bin", "rb") as f:
            kem_pub = f.read()
        with open(f"{user_dir}/kem_priv.bin", "rb") as f:
            kem_priv = f.read()
        with open(infile, "rb") as f:
            data = f.read()

        for _ in range(iterations):
            msg = os.urandom(2048)

            with oqs.Signature(sig_alg, secret_key=priv) as sig:
                t0 = time.perf_counter()
                sig_data = sig.sign(msg)
                t1 = time.perf_counter()
                sign_times.append((t1 - t0) * 1000)

                t0 = time.perf_counter()
                sig.verify(msg, sig_data, pub)
                t1 = time.perf_counter()
                verify_times.append((t1 - t0) * 1000)

            t0 = time.perf_counter()
            encrypted_data = encrypt_bytes(kem_alg, kem_pub, data)
            t1 = time.perf_counter()
            enc_times.append((t1 - t0) * 1000)

            t0 = time.perf_counter()
            decrypt_bytes(kem_alg, kem_priv, encrypted_data)
            t1 = time.perf_counter()
            dec_times.append((t1 - t0) * 1000)

        print(f"{BLUE}Realistic Massive Benchmark ({iterations} iterations):{RESET}")
        print(f"{BLUE}Avg sign:        {mean(sign_times):.2f} ms{RESET}")
        print(f"{BLUE}Avg verify:      {mean(verify_times):.2f} ms{RESET}")
        print(f"{BLUE}Avg encrypt full:{mean(enc_times):.2f} ms{RESET}")
        print(f"{BLUE}Avg decrypt full:{mean(dec_times):.2f} ms{RESET}")
    except Exception as e:
        print(f"{RED}Benchmark massive (realistic) failed: {e}{RESET}")




#------------------------------------------------------------------------


#main menu
def main():
    for d in ("users", "sigs", "encrypted", "decrypted"):
        os.makedirs(d, exist_ok=True)

    while True:
        print(f"{YELLOW}\nPQC SECURE SYSTEM{RESET}")
        print("1. Create user")
        print("2. List available algorithms")
        print("3. Sign file")
        print("4. Verify file")
        print("5. Encrypt file")
        print("6. Decrypt file")
        print("7. Show user algorithm and key sizes")
        print("8. Benchmark operations")
        print("9. Exit")

        option = input("Select an option: ")

        if option == "1":
            username = input("Enter username: ")
            create_user(username)

        elif option == "2":
            list_algorithms()

        elif option == "3":
            username = input("Enter username: ")
            file = input("Enter file to sign: ")
            sign_file(username, file)

        elif option == "4":
            username = input("Enter username: ")
            file = input("Enter file to verify: ")
            verify_file(username, file)

        elif option == "5":
            username = input("Enter username: ")
            infile = input("Enter input file: ")
            outfile = input("Enter output encrypted file: ")
            encrypt_file(username, infile, outfile)

        elif option == "6":
            username = input("Enter username: ")
            infile = input("Enter encrypted file: ")
            outfile = input("Enter output decrypted file: ")
            decrypt_file(username, infile, outfile)

        elif option == "7":
            username = input("Enter username: ")
            show_user_info(username)

        elif option == "8":
            mode = input("Benchmark what? (sign / verify / encrypt / decrypt / massive): ").strip().lower()
            username = input("Enter username: ")

            if mode in ["encrypt", "decrypt", "massive"]:
                infile = input("Enter input file: ")

            if mode == "sign":
                benchmark_sign(username)
            elif mode == "verify":
                benchmark_verify(username)
            elif mode == "encrypt":
                benchmark_encrypt_full(username, infile)
            elif mode == "decrypt":
                benchmark_decrypt_full(username, infile)
            elif mode == "massive":
                benchmark_massive(username, infile)
            else:
                print(f"{RED}Invalid benchmark type.{RESET}")

        elif option == "9":
            print(f"{YELLOW}Goodbye!{RESET}")
            break

        else:
            print(f"{RED}Invalid option.{RESET}")

if __name__ == "__main__":
    main()

