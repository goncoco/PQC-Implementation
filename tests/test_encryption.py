import unittest
from unittest import mock

import oqs

from tfg import (HYBRID_KEM, HYBRID_PQ_KEM, NONCE_LEN, TAG_LEN, X25519_LEN,
                 decrypt_bytes, encrypt_bytes, generate_kem_keypair)

MESSAGE = b"Pay 100 EUR to Ana. " * 10


def flip_bit(blob, pos):
    tampered = bytearray(blob)
    tampered[pos] ^= 0x01
    return bytes(tampered)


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
                with self.assertRaises(ValueError):
                    decrypt_bytes(self.kem_alg, self.priv, flip_bit(self.blob, pos))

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


class HybridEncryptionTest(unittest.TestCase):
    def setUp(self):
        self.pub, self.priv = generate_kem_keypair(HYBRID_KEM)
        self.blob = encrypt_bytes(HYBRID_KEM, self.pub, MESSAGE)

    def test_round_trip(self):
        self.assertEqual(decrypt_bytes(HYBRID_KEM, self.priv, self.blob), MESSAGE)

    def test_flipping_one_bit_anywhere_makes_decryption_fail(self):
        with oqs.KeyEncapsulation(HYBRID_PQ_KEM) as kem:
            ct_len = kem.details["length_ciphertext"]
        pq_ct_start = 1 + X25519_LEN
        body_start = pq_ct_start + ct_len + NONCE_LEN
        positions = {
            "version": 0,
            "x25519 ephemeral key": 1 + X25519_LEN // 2,
            "ml-kem ciphertext": pq_ct_start + ct_len // 2,
            "nonce": pq_ct_start + ct_len,
            "aes ciphertext": body_start + len(MESSAGE) // 2,
            "tag": len(self.blob) - TAG_LEN // 2,
        }
        for region, pos in positions.items():
            with self.subTest(region=region):
                with self.assertRaises(ValueError):
                    decrypt_bytes(HYBRID_KEM, self.priv, flip_bit(self.blob, pos))

    def test_both_private_keys_are_needed(self):
        # Mix the right key for one component with another user's key for the other
        _, other_priv = generate_kem_keypair(HYBRID_KEM)
        wrong_x25519 = other_priv[:X25519_LEN] + self.priv[X25519_LEN:]
        wrong_ml_kem = self.priv[:X25519_LEN] + other_priv[X25519_LEN:]
        for name, priv in [("wrong X25519 key", wrong_x25519), ("wrong ML-KEM key", wrong_ml_kem)]:
            with self.subTest(name):
                with self.assertRaises(ValueError):
                    decrypt_bytes(HYBRID_KEM, priv, self.blob)

    def test_x25519_shared_secret_feeds_the_key(self):
        # Someone who broke ML-KEM knows the ML-KEM secret and every public value.
        # If only the X25519 shared secret differs, decryption must still fail.
        with mock.patch("tfg._x25519", return_value=bytes(32)):
            with self.assertRaises(ValueError):
                decrypt_bytes(HYBRID_KEM, self.priv, self.blob)

    def test_hybrid_file_is_not_accepted_as_single_kem(self):
        with self.assertRaises(ValueError):
            decrypt_bytes(HYBRID_PQ_KEM, self.priv[X25519_LEN:], self.blob)


if __name__ == "__main__":
    unittest.main()
