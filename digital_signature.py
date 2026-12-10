"""RSA-PSS digital signature generation and verification."""

import argparse
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from key_utils import load_or_generate_rsa_keys, load_private_key, load_public_key


def _pss_padding() -> padding.PSS:
    """Build standard RSA-PSS padding with SHA-256."""
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def sign_data(private_key: rsa.RSAPrivateKey, data: bytes) -> bytes:
    """Sign raw bytes using RSA-PSS with SHA-256."""
    return private_key.sign(data, _pss_padding(), hashes.SHA256())


def verify_data(public_key: rsa.RSAPublicKey, data: bytes, signature: bytes) -> bool:
    """Verify an RSA-PSS signature; return True if valid, False otherwise."""
    try:
        public_key.verify(signature, data, _pss_padding(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def sign_file(
    private_key: rsa.RSAPrivateKey,
    input_path: str | Path,
    signature_path: str | Path,
) -> Path:
    """Sign the contents of input_path and write the signature to signature_path."""
    sig_out = Path(signature_path)
    signature = sign_data(private_key, Path(input_path).read_bytes())
    sig_out.write_bytes(signature)
    return sig_out


def verify_file(
    public_key: rsa.RSAPublicKey,
    input_path: str | Path,
    signature_path: str | Path,
) -> bool:
    """Verify the signature file against input_path."""
    data = Path(input_path).read_bytes()
    signature = Path(signature_path).read_bytes()
    return verify_data(public_key, data, signature)


def run_demo(keys_dir: str | Path = "keys") -> None:
    """Demonstrate RSA-PSS signing, valid verification, and tamper detection."""
    private_key, public_key = load_or_generate_rsa_keys(keys_dir)
    message = b"Approve transfer of $1,000 to Alice"

    signature = sign_data(private_key, message)
    is_valid = verify_data(public_key, message, signature)

    print("===== RSA-PSS DIGITAL SIGNATURE =====")
    print("Message:", message.decode())
    print("Signature (hex):", signature.hex()[:64] + "...")
    print("Signature Length:", len(signature), "bytes")
    print("Signature Valid:", is_valid)

    tampered = b"Approve transfer of $9,000 to Alice"
    tampered_valid = verify_data(public_key, tampered, signature)
    print("\n===== TAMPER DETECTION =====")
    print("Tampered Message:", tampered.decode())
    print("Signature Valid:", tampered_valid)


def main() -> None:
    parser = argparse.ArgumentParser(description="RSA-PSS digital signatures")
    parser.add_argument("--keys-dir", default="keys", help="Directory for PEM keys")
    parser.add_argument("--sign", help="Path to a file to sign")
    parser.add_argument("--verify", help="Path to a file to verify")
    parser.add_argument("--sig", help="Signature file path (used with --sign/--verify)")
    args = parser.parse_args()

    if args.sign and args.verify:
        parser.error("Specify either --sign or --verify, not both.")

    if args.sign:
        sig_path = args.sig or f"{args.sign}.sig"
        priv_path = Path(args.keys_dir) / "private.pem"
        private_key = (
            load_private_key(priv_path)
            if priv_path.exists()
            else load_or_generate_rsa_keys(args.keys_dir)[0]
        )
        out = sign_file(private_key, args.sign, sig_path)
        print(f"Signed {args.sign} -> {out}")
    elif args.verify:
        sig_path = args.sig or f"{args.verify}.sig"
        pub_path = Path(args.keys_dir) / "public.pem"
        public_key = load_public_key(pub_path)
        valid = verify_file(public_key, args.verify, sig_path)
        print(f"Verification for {args.verify}: {'VALID' if valid else 'INVALID'}")
        if not valid:
            raise SystemExit(1)
    else:
        run_demo(args.keys_dir)


if __name__ == "__main__":
    main()
