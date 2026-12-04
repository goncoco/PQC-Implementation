import oqs

# Algorithms benchmarked in the thesis that recent liboqs releases no longer ship
# (Dilithium was superseded by ML-DSA, SPHINCS+ by SLH-DSA). Values taken from the
# liboqs 0.10.0 algorithm docs (docs/algorithms/sig/{dilithium,sphincs}.yml).
FALLBACK = {
    "Dilithium2": {"level": 2, "public_key": 1312, "signature": 2420},
    "Dilithium3": {"level": 3, "public_key": 1952, "signature": 3293},
    "Dilithium5": {"level": 5, "public_key": 2592, "signature": 4595},
    "SPHINCS+-SHA2-128f-simple": {"level": 1, "public_key": 32, "signature": 17088},
    "SPHINCS+-SHA2-192f-simple": {"level": 3, "public_key": 48, "signature": 35664},
    "SPHINCS+-SHA2-256f-simple": {"level": 5, "public_key": 64, "signature": 49856},
}


def _details(alg):
    if alg in oqs.get_enabled_kem_mechanisms():
        with oqs.KeyEncapsulation(alg) as kem:
            d = kem.details
            return {"level": d["claimed_nist_level"], "public_key": d["length_public_key"],
                    "ciphertext": d["length_ciphertext"]}
    if alg in oqs.get_enabled_sig_mechanisms():
        with oqs.Signature(alg) as sig:
            d = sig.details
            return {"level": d["claimed_nist_level"], "public_key": d["length_public_key"],
                    "signature": d["length_signature"]}
    if alg in FALLBACK:
        return FALLBACK[alg]
    raise KeyError(f"Unknown algorithm {alg}: not in liboqs nor in FALLBACK")


def nist_level(alg):
    """Claimed NIST security category (1-5) as reported by liboqs."""
    return _details(alg)["level"]


def sizes(alg):
    """Public key and ciphertext (KEM) or signature (signature scheme) sizes in bytes."""
    return {k: v for k, v in _details(alg).items() if k != "level"}
