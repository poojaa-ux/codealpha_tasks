
# Secure Login System - Improved Version

import hashlib
import secrets
import hmac
import getpass

username = "admin"

print("===== SECURE LOGIN SYSTEM =====")

# Set a password at runtime
print("Create a password for the demo account.")
new_password = getpass.getpass("Set password: ")

if len(new_password) < 8:
    print("Password must contain at least 8 characters.")
    exit()

# Generate a random salt
salt = secrets.token_bytes(16)

# Store the password as a hash
stored_hash = hashlib.pbkdf2_hmac(
    "sha256",
    new_password.encode("utf-8"),
    salt,
    600000
)

print("\nAccount created. Please log in.")

max_attempts = 3
attempts = 0

while attempts < max_attempts:

    user_input = input("Enter username: ").strip()
    pass_input = getpass.getpass("Enter password: ")

    # Validate input
    if not user_input or not pass_input:
        print("Fields cannot be empty.")
        attempts += 1
        continue

    # Hash the entered password
    entered_hash = hashlib.pbkdf2_hmac(
        "sha256",
        pass_input.encode("utf-8"),
        salt,
        600000
    )

    # Verify login details
    if user_input == username and hmac.compare_digest(
        entered_hash, stored_hash
    ):
        print("Login Successful!")
        break

    else:
        print("Invalid username or password.")
        attempts += 1

if attempts == max_attempts:
    print("Maximum login attempts reached.")

