
import os

from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization

# Create keys folder
os.makedirs("keys", exist_ok=True)

# Generate RSA 2048-bit private key
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

# Extract public key
public_key = private_key.public_key()

# Save private key
with open("keys/private.pem", "wb") as file:
    file.write(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
    )

# Save public key
with open("keys/public.pem", "wb") as file:
    file.write(
        public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    )

# Original message
message = b"Hello RSA Cryptography"

# Encrypt using public key
encrypted_message = public_key.encrypt(
    message,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

print("===== RSA ENCRYPTION =====")
print("Original Message:", message.decode())
print("Encrypted Message:", encrypted_message.hex())

# Decrypt using private key
decrypted_message = private_key.decrypt(
    encrypted_message,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None
    )
)

print("\n===== RSA DECRYPTION =====")
print("Decrypted Message:", decrypted_message.decode())

print("\nPublic Key Saved: keys/public.pem")
print("Private Key Saved: keys/private.pem")
print("RSA Encryption Successful!")
