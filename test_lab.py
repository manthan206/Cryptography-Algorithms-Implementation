"""Unit tests for key_utils, digital_signature, and hybrid_encryption."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidTag

from digital_signature import sign_data, sign_file, verify_data, verify_file
from hybrid_encryption import (
    decrypt_file,
    encrypt_file,
    hybrid_decrypt,
    hybrid_encrypt,
)
from key_utils import generate_and_save_rsa_keys, load_or_generate_rsa_keys


class CryptographyLabTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.keys_dir = self.root / "keys"
        self.private_key, self.public_key = generate_and_save_rsa_keys(self.keys_dir)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_load_or_generate_reuses_existing_keys(self) -> None:
        loaded_priv, loaded_pub = load_or_generate_rsa_keys(self.keys_dir)
        self.assertEqual(
            loaded_priv.private_numbers().d,
            self.private_key.private_numbers().d,
        )
        self.assertEqual(
            loaded_pub.public_numbers().n,
            self.public_key.public_numbers().n,
        )

    def test_digital_signature_roundtrip_and_tamper_detection(self) -> None:
        message = b"Authentic message"
        sig = sign_data(self.private_key, message)
        self.assertTrue(verify_data(self.public_key, message, sig))
        self.assertFalse(verify_data(self.public_key, b"Tampered message", sig))

    def test_digital_signature_file_and_cli(self) -> None:
        sample = self.root / "doc.txt"
        sample.write_bytes(b"Document body for signing")
        sig_path = self.root / "doc.txt.sig"

        sign_file(self.private_key, sample, sig_path)
        self.assertTrue(verify_file(self.public_key, sample, sig_path))

        lab_dir = Path(__file__).resolve().parent
        res_sign = subprocess.run(
            [
                sys.executable,
                str(lab_dir / "digital_signature.py"),
                "--keys-dir",
                str(self.keys_dir),
                "--sign",
                str(sample),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("Signed", res_sign.stdout)

        res_verify = subprocess.run(
            [
                sys.executable,
                str(lab_dir / "digital_signature.py"),
                "--keys-dir",
                str(self.keys_dir),
                "--verify",
                str(sample),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("VALID", res_verify.stdout)

    def test_hybrid_encryption_large_and_empty_payloads(self) -> None:
        for payload in (b"", b"short", b"A" * 10_000):
            encrypted = hybrid_encrypt(self.public_key, payload)
            decrypted = hybrid_decrypt(self.private_key, encrypted)
            self.assertEqual(decrypted, payload)

    def test_hybrid_encryption_tamper_and_malformed_errors(self) -> None:
        encrypted = bytearray(hybrid_encrypt(self.public_key, b"Sensitive payload"))
        encrypted[-1] ^= 0xFF
        with self.assertRaises(InvalidTag):
            hybrid_decrypt(self.private_key, bytes(encrypted))

        with self.assertRaises(ValueError):
            hybrid_decrypt(self.private_key, b"BAD!")

        with self.assertRaises(ValueError):
            hybrid_decrypt(self.private_key, b"HYB1\x01\x00short")

    def test_hybrid_file_roundtrip_and_cli(self) -> None:
        src = self.root / "plain.bin"
        enc = self.root / "plain.bin.hyb"
        dec = self.root / "plain.dec.bin"
        src.write_bytes(b"0123456789abcdef" * 500)

        encrypt_file(self.public_key, src, enc)
        decrypt_file(self.private_key, enc, dec)
        self.assertEqual(dec.read_bytes(), src.read_bytes())

        lab_dir = Path(__file__).resolve().parent
        cli_enc = self.root / "cli.hyb"
        cli_dec = self.root / "cli.dec"
        subprocess.run(
            [
                sys.executable,
                str(lab_dir / "hybrid_encryption.py"),
                "--keys-dir",
                str(self.keys_dir),
                "--encrypt",
                str(src),
                "--out",
                str(cli_enc),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        subprocess.run(
            [
                sys.executable,
                str(lab_dir / "hybrid_encryption.py"),
                "--keys-dir",
                str(self.keys_dir),
                "--decrypt",
                str(cli_enc),
                "--out",
                str(cli_dec),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(cli_dec.read_bytes(), src.read_bytes())


if __name__ == "__main__":
    unittest.main()
