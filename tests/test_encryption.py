import unittest

import oqs

from tfg import NONCE_LEN, TAG_LEN, decrypt_bytes, encrypt_bytes

MESSAGE = b"Pay 100 EUR to Ana. " * 10


def generate_kem_keypair(kem_alg):
    with oqs.KeyEncapsulation(kem_alg) as kem:
        return kem.generate_keypair(), kem.export_secret_key()


class EncryptionTest(unittest.TestCase):
    kem_alg = "ML-KEM-768"

    def setUp(self):
        self.pub, self.priv = generate_kem_keypair(self.kem_alg)
        self.blob = encrypt_bytes(self.kem_alg, self.pub, MESSAGE)

    def test_round_trip(self):
        self.assertEqual(decrypt_bytes(self.kem_alg, self.priv, self.blob), MESSAGE)

    def test_each_encryption_uses_fresh_randomness(self):
        self.assertNotEqual(encrypt_bytes(self.kem_alg, self.pub, MESSAGE), self.blob)

    def test_flipping_one_bit_anywhere_makes_decryption_fail(self):
        with oqs.KeyEncapsulation(self.kem_alg) as kem:
            ct_len = kem.details["length_ciphertext"]
        body_start = 1 + ct_len + NONCE_LEN
        positions = {
            "version": 0,
            "kem ciphertext": 1 + ct_len // 2,
            "nonce": 1 + ct_len,
            "aes ciphertext": body_start + len(MESSAGE) // 2,
            "tag": len(self.blob) - TAG_LEN // 2,
        }
        for region, pos in positions.items():
            with self.subTest(region=region):
                tampered = bytearray(self.blob)
                tampered[pos] ^= 0x01
                with self.assertRaises(ValueError):
                    decrypt_bytes(self.kem_alg, self.priv, bytes(tampered))

    def test_truncated_file_is_rejected(self):
        with self.assertRaises(ValueError):
            decrypt_bytes(self.kem_alg, self.priv, self.blob[:-1])
        with self.assertRaises(ValueError):
            decrypt_bytes(self.kem_alg, self.priv, self.blob[:10])


class ShortSharedSecretTest(unittest.TestCase):
    # FrodoKEM-640 has a 16-byte shared secret; HKDF must still give AES-256.
    kem_alg = "FrodoKEM-640-AES"

    def test_round_trip(self):
        if self.kem_alg not in oqs.get_enabled_kem_mechanisms():
            self.skipTest(f"{self.kem_alg} not enabled in this liboqs build")
        pub, priv = generate_kem_keypair(self.kem_alg)
        blob = encrypt_bytes(self.kem_alg, pub, MESSAGE)
        self.assertEqual(decrypt_bytes(self.kem_alg, priv, blob), MESSAGE)


if __name__ == "__main__":
    unittest.main()
