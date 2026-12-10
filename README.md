# CryptographyLab

A Python cryptography lab demonstrating symmetric encryption, asymmetric encryption, cryptographic hashing, digital signatures, and hybrid encryption using the [`cryptography`](https://cryptography.io/) library and Python's standard library.

## Project Structure

```text
CryptographyLab/
├── aes_encryption.py      # AES-256-GCM symmetric encryption & decryption demo
├── rsa_encryption.py      # RSA-2048 OAEP encryption & decryption demo
├── sha256_hashing.py      # Interactive SHA-256 hashing & integrity verification
├── digital_signature.py   # RSA-PSS (SHA-256) digital signatures (demo + CLI)
├── hybrid_encryption.py   # Hybrid RSA-OAEP + AES-256-GCM encryption (demo + CLI)
├── key_utils.py           # Shared RSA PEM key generation and loading helpers
├── test_lab.py            # Unit tests for key_utils, digital_signature, hybrid_encryption
├── requirements.txt       # Python dependencies
├── keys/                  # Generated RSA PEM key pair (private.pem, public.pem)
└── Outputs/               # Lab screenshots and architecture diagram
```

*(Root `.txt`, `.bin`, and `.pem` files are sample inputs/outputs from earlier OpenSSL/lab exercises.)*

## Setup

Install dependencies in your Python environment:

```powershell
pip install -r requirements.txt
```

## Usage

### 1. AES-256-GCM Encryption
Encrypts and decrypts a sample message with an ephemeral 256-bit key and 12-byte nonce:

```powershell
python aes_encryption.py
```

### 2. RSA-2048 OAEP Encryption
Generates an RSA-2048 key pair in `keys/` and encrypts/decrypts a sample message:

```powershell
python rsa_encryption.py
```

### 3. SHA-256 Hashing
Prompts for two messages and compares their SHA-256 digests to verify integrity:

```powershell
python sha256_hashing.py
```

### 4. RSA-PSS Digital Signatures
Run the built-in signing and tamper-detection demo:

```powershell
python digital_signature.py
```

Or sign and verify files from the CLI (uses `keys/private.pem` and `keys/public.pem` by default):

```powershell
python digital_signature.py --sign message.txt
python digital_signature.py --verify message.txt
```

Optional flags: `--sig <path>` (defaults to `<file>.sig`), `--keys-dir <dir>` (defaults to `keys`).

### 5. Hybrid Encryption (RSA-OAEP + AES-256-GCM)
Run the built-in demo encrypting a payload larger than RSA's single-block limit:

```powershell
python hybrid_encryption.py
```

Or encrypt and decrypt files from the CLI:

```powershell
python hybrid_encryption.py --encrypt message.txt --out message.hyb
python hybrid_encryption.py --decrypt message.hyb --out message_recovered.txt
```

Optional flags: `--out <path>` (defaults to `<file>.hyb` on encrypt and strips `.hyb` or appends `.dec` on decrypt), `--keys-dir <dir>` (defaults to `keys`).

## Running Tests

```powershell
python -m unittest -v test_lab.py
```
