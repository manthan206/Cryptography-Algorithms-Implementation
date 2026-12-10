import hashlib
# Original message
message = input("Enter a message: ")
# Generate SHA-256 hash
hash_object = hashlib.sha256(
    message.encode("utf-8")
)

hash_value = hash_object.hexdigest()

print("\n===== SHA-256 HASHING =====")
print("Original Message:", message)
print("SHA-256 Hash:", hash_value)
print("Hash Length:", len(hash_value), "characters")

# Verify message integrity
new_message = input("\nEnter message to verify: ")

new_hash = hashlib.sha256(
    new_message.encode("utf-8")
).hexdigest()

print("\n===== INTEGRITY VERIFICATION =====")
if hash_value == new_hash:
    print("Result: Messages match.")
    print("Integrity Verified: True")
else:
    print("Result: Messages do not match.")
    print("Integrity Verified: False")
