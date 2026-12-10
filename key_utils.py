"""Shared RSA key generation and PEM persistence helpers."""

from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def generate_and_save_rsa_keys(
    keys_dir: str | Path = "keys",
    key_size: int = 2048,
) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Generate an RSA key pair and save both keys as PEM files."""
    keys_path = Path(keys_dir)
    keys_path.mkdir(parents=True, exist_ok=True)

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
    )
    public_key = private_key.public_key()

    (keys_path / "private.pem").write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    (keys_path / "public.pem").write_bytes(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return private_key, public_key


def load_private_key(path: str | Path) -> rsa.RSAPrivateKey:
    """Load a PEM-encoded RSA private key from disk."""
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError(f"Expected RSA private key in {path}")
    return key


def load_public_key(path: str | Path) -> rsa.RSAPublicKey:
    """Load a PEM-encoded RSA public key from disk."""
    key = serialization.load_pem_public_key(Path(path).read_bytes())
    if not isinstance(key, rsa.RSAPublicKey):
        raise TypeError(f"Expected RSA public key in {path}")
    return key


def load_or_generate_rsa_keys(
    keys_dir: str | Path = "keys",
    key_size: int = 2048,
) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """Load existing RSA keys from keys_dir, or generate a new pair if absent."""
    keys_path = Path(keys_dir)
    private_path = keys_path / "private.pem"
    public_path = keys_path / "public.pem"

    if private_path.exists() and public_path.exists():
        return load_private_key(private_path), load_public_key(public_path)

    return generate_and_save_rsa_keys(keys_path, key_size=key_size)
