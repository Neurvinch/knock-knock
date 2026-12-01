"""
Step 1: Shared Secret Key Generator
----------------------------------
Generates a symmetric Fernet key and saves it to 'secret.key'.
Both the server and the client must have a copy of this exact key.
"""

from cryptography.fernet import Fernet


def main() -> None:
    # Fernet.generate_key() creates a 32-byte (256-bit) cryptographically random key
    # encoded in URL-safe base64.
    key = Fernet.generate_key()

    with open("secret.key", "wb") as key_file:
        key_file.write(key)

    print("Generated 'secret.key' successfully.")
    print("Keep this file private and copy it to both the client and server.")


if __name__ == "__main__":
    main()
