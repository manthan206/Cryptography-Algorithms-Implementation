"""Hybrid encryption combining RSA-OAEP key wrapping with AES-256-GCM."""

import argparse
import os
import struct
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from key_utils import load_or_generate_rsa_keys, load_private_key, load_public_key

MAGIC = b"HYB1"
NONCE_SIZE = 12
HEADER_STRUCT = struct.Struct("!4sH")


def _oaep_padding() -> padding.OAEP:
    """Build standard RSA-OAEP padding with SHA-256."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def hybrid_encrypt(public_key: rsa.RSAPublicKey, plaintext: bytes) -> bytes:
    """Encrypt arbitrary-length bytes using an ephemeral AES-256-GCM key wrapped with RSA."""
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, MAGIC)
    wrapped_key = public_key.encrypt(aes_key, _oaep_padding())

    header = HEADER_STRUCT.pack(MAGIC, len(wrapped_key))
    return header + wrapped_key + nonce + ciphertext


def hybrid_decrypt(private_key: rsa.RSAPrivateKey, payload: bytes) -> bytes:
    """Decrypt a hybrid-encrypted payload produced by hybrid_encrypt."""
    if len(payload) < HEADER_STRUCT.size:
        raise ValueError("Payload is too short to contain a hybrid header.")

    magic, wrapped_key_len = HEADER_STRUCT.unpack_from(payload, 0)
    if magic != MAGIC:
        raise ValueError("Invalid hybrid payload magic header.")

    key_end = HEADER_STRUCT.size + wrapped_key_len
    nonce_end = key_end + NONCE_SIZE
    if len(payload) <= nonce_end:
        raise ValueError("Payload is truncated.")

    wrapped_key = payload[HEADER_STRUCT.size:key_end]
    nonce = payload[key_end:nonce_end]
    ciphertext = payload[nonce_end:]

    aes_key = private_key.decrypt(wrapped_key, _oaep_padding())
    return AESGCM(aes_key).decrypt(nonce, ciphertext, MAGIC)


def encrypt_file(
    public_key: rsa.RSAPublicKey,
    input_path: str | Path,
    output_path: str | Path,
) -> Path:
    """Encrypt input_path into output_path using hybrid encryption."""
    out_file = Path(output_path)
    encrypted = hybrid_encrypt(public_key, Path(input_path).read_bytes())
    out_file.write_bytes(encrypted)
    return out_file


def decrypt_file(
    private_key: rsa.RSAPrivateKey,
    input_path: str | Path,
    output_path: str | Path,
) -> Path:
    """Decrypt a hybrid-encrypted file into output_path."""
    out_file = Path(output_path)
    decrypted = hybrid_decrypt(private_key, Path(input_path).read_bytes())
    out_file.write_bytes(decrypted)
    return out_file


def run_demo(keys_dir: str | Path = "keys") -> None:
    """Demonstrate hybrid encryption/decryption on a payload larger than RSA's limit."""
    private_key, public_key = load_or_generate_rsa_keys(keys_dir)
    message = (
        b"Hybrid encryption wraps a fresh AES-256-GCM key with RSA-OAEP, "
        b"allowing arbitrary-length messages and files to be encrypted securely. "
    ) * 10

    payload = hybrid_encrypt(public_key, message)
    recovered = hybrid_decrypt(private_key, payload)

    print("===== HYBRID ENCRYPTION (RSA-OAEP + AES-256-GCM) =====")
    print("Original Length:", len(message), "bytes")
    print("Encrypted Payload Length:", len(payload), "bytes")
    print("Payload Preview (hex):", payload[:32].hex() + "...")
    print("\n===== HYBRID DECRYPTION =====")
    print("Recovered Matches Original:", recovered == message)


def main() -> None:
    parser = argparse.ArgumentParser(description="Hybrid RSA-OAEP + AES-256-GCM encryption")
    parser.add_argument("--keys-dir", default="keys", help="Directory for PEM keys")
    parser.add_argument("--encrypt", help="Path to plaintext file to encrypt")
    parser.add_argument("--decrypt", help="Path to encrypted file to decrypt")
    parser.add_argument("--out", help="Output file path")
    args = parser.parse_args()

    if args.encrypt and args.decrypt:
        parser.error("Specify either --encrypt or --decrypt, not both.")

    if args.encrypt:
        out_path = args.out or f"{args.encrypt}.hyb"
        pub_path = Path(args.keys_dir) / "public.pem"
        public_key = (
            load_public_key(pub_path)
            if pub_path.exists()
            else load_or_generate_rsa_keys(args.keys_dir)[1]
        )
        out = encrypt_file(public_key, args.encrypt, out_path)
        print(f"Encrypted {args.encrypt} -> {out}")
    elif args.decrypt:
        out_path = args.out or (
            args.decrypt[:-4] if args.decrypt.endswith(".hyb") else f"{args.decrypt}.dec"
        )
        priv_path = Path(args.keys_dir) / "private.pem"
        private_key = load_private_key(priv_path)
        out = decrypt_file(private_key, args.decrypt, out_path)
        print(f"Decrypted {args.decrypt} -> {out}")
    else:
        run_demo(args.keys_dir)


if __name__ == "__main__":
    main()
