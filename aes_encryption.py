
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
# Original message
message = b"Hello Cybersecurity"
# Generate AES-256 key
key = AESGCM.generate_key(bit_length=256)
# Create AES-GCM object
aesgcm = AESGCM(key)
# Generate unique nonce
nonce = os.urandom(12)
# Encrypt message
ciphertext = aesgcm.encrypt(nonce, message, None)
print("===== AES ENCRYPTION =====")
print("Original Message:", message.decode())
print("Secret Key:", key.hex())
print("Nonce:", nonce.hex())
print("Encrypted Message:", ciphertext.hex())
# Decrypt message
decrypted_message = aesgcm.decrypt(
    nonce, ciphertext, None
)
print("\n===== AES DECRYPTION =====")
print("Decrypted Message:", decrypted_message.decode())
print("Integrity Verified: True")