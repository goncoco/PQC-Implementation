import oqs

# Algorithms benchmarked in the thesis that recent liboqs releases no longer ship
# (Dilithium was superseded by ML-DSA, SPHINCS+ by SLH-DSA). Levels from their
# NIST round 3 submissions.
FALLBACK_LEVELS = {
    "Dilithium2": 2,
    "Dilithium3": 3,
    "Dilithium5": 5,
    "SPHINCS+-SHA2-128f-simple": 1,
    "SPHINCS+-SHA2-192f-simple": 3,
    "SPHINCS+-SHA2-256f-simple": 5,
}


def nist_level(alg):
    """Claimed NIST security category (1-5) as reported by liboqs."""
    if alg in oqs.get_enabled_kem_mechanisms():
        with oqs.KeyEncapsulation(alg) as kem:
            return kem.details["claimed_nist_level"]
    if alg in oqs.get_enabled_sig_mechanisms():
        with oqs.Signature(alg) as sig:
            return sig.details["claimed_nist_level"]
    if alg in FALLBACK_LEVELS:
        return FALLBACK_LEVELS[alg]
    raise KeyError(f"Unknown NIST level for {alg}: not in liboqs nor in FALLBACK_LEVELS")
