"""
Step 1: Key Generator (RSA Keypair + Shared HMAC Secret)
--------------------------------------------------------
Generates three files:
1. rsa_private.pem : Server's private key (KEEP ONLY ON SERVER).
2. rsa_public.pem  : Server's public key (copy to Client so it can encrypt).
3. hmac.key        : Shared 32-byte secret (copy to BOTH Client and Server).
"""

import secrets
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def main() -> None:
    # 1. Generate a 2048-bit RSA private key on the server.
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()

    # 2. Save the RSA private key (PKCS8 PEM format, unencrypted for local testing).
    with open("rsa_private.pem", "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )

    # 3. Save the RSA public key so the client can encrypt knocks for this server.
    with open("rsa_public.pem", "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )

    # 4. Generate a 32-byte (256-bit) cryptographically random shared HMAC secret.
    hmac_secret = secrets.token_bytes(32)
    with open("hmac.key", "wb") as f:
        f.write(hmac_secret)

    print("Generated keys successfully:")
    print("  - rsa_private.pem  (Server only — keep secret!)")
    print("  - rsa_public.pem   (Share with Client)")
    print("  - hmac.key         (Share with both Client and Server — keep secret!)")


if __name__ == "__main__":
    main()
