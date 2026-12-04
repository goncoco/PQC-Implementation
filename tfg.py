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
from Crypto.Protocol.KDF import HKDF
from statistics import mean

#------------------------------------------------------------------------

# Encrypted file format (all lengths in bytes):
#   version (1) | KEM ciphertext | nonce (12) | AES-256-GCM ciphertext | tag (16)
# version and KEM ciphertext are not encrypted but are authenticated as
# associated data, so tampering with any byte of the file makes decryption fail.
FORMAT_VERSION = 1
NONCE_LEN = 12
TAG_LEN = 16
KEY_LEN = 32


def derive_key(shared_secret, kem_alg):
    # The KEM shared secret length depends on the algorithm (e.g. 16 bytes for
    # FrodoKEM-640, 32 for ML-KEM), so it is never used directly as an AES key.
    # HKDF always yields a 32-byte key and binds it to this use and this KEM.
    info = b"tfg-pqc file encryption v1|" + kem_alg.encode()
    return HKDF(shared_secret, KEY_LEN, salt=b"", hashmod=SHA256, context=info)


def encrypt_bytes(kem_alg, kem_pub, data):
    with oqs.KeyEncapsulation(kem_alg) as kem:
        kem_ct, ss = kem.encap_secret(kem_pub)

    header = bytes([FORMAT_VERSION]) + kem_ct
    nonce = os.urandom(NONCE_LEN)
    cipher = AES.new(derive_key(ss, kem_alg), AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(header)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return header + nonce + ciphertext + tag


def decrypt_bytes(kem_alg, kem_priv, blob):
    # Raises ValueError if the file is malformed or has been modified.
    with oqs.KeyEncapsulation(kem_alg, secret_key=kem_priv) as kem:
        ct_len = kem.details["length_ciphertext"]
        if len(blob) < 1 + ct_len + NONCE_LEN + TAG_LEN:
            raise ValueError("Encrypted file is too short")
        if blob[0] != FORMAT_VERSION:
            raise ValueError(f"Unsupported file format version {blob[0]}")
        header = blob[:1 + ct_len]
        ss = kem.decap_secret(header[1:])

    nonce = blob[len(header):len(header) + NONCE_LEN]
    ciphertext = blob[len(header) + NONCE_LEN:-TAG_LEN]
    tag = blob[-TAG_LEN:]
    cipher = AES.new(derive_key(ss, kem_alg), AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(header)
    return cipher.decrypt_and_verify(ciphertext, tag)

#------------------------------------------------------------------------

def create_user(username):
    user_dir = f"users/{username}"
    os.makedirs(user_dir, exist_ok=True)


    print(f"{BLUE}Choose signature algorithm:{RESET}")
    print(oqs.get_enabled_sig_mechanisms())
    sig_alg = input("Enter signature algorithm (default Falcon-512): ") or "Falcon-512"


    print(f"{BLUE}Choose KEM algorithm:{RESET}")
    print(oqs.get_enabled_kem_mechanisms())
    kem_alg = input("Enter KEM algorithm (default Kyber512): ") or "Kyber512"


    with open(f"{user_dir}/config.txt", "w") as f:
        f.write(f"sig={sig_alg}\nkem={kem_alg}\n")

    with oqs.Signature(sig_alg) as sig:
        pub = sig.generate_keypair()
        priv = sig.export_secret_key()
        with open(f"{user_dir}/sig_pub.pem", "wb") as f:
            f.write(pub)
        with open(f"{user_dir}/sig_priv.pem", "wb") as f:
            f.write(priv)

    with oqs.KeyEncapsulation(kem_alg) as kem:
        pub = kem.generate_keypair()
        priv = kem.export_secret_key()
        with open(f"{user_dir}/kem_pub.bin", "wb") as f:
            f.write(pub)
        with open(f"{user_dir}/kem_priv.bin", "wb") as f:
            f.write(priv)

    print(f"{GREEN}User '{username}' created with:\n- Signature: {sig_alg}\n- KEM: {kem_alg}{RESET}")


#------------------------------------------------------------------------



def list_algorithms():
    print(f"{BLUE}Available KEM algorithms:{RESET}")
    print(oqs.get_enabled_kem_mechanisms())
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

