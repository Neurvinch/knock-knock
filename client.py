"""
Step 2: SPA Client (The Knocker)
--------------------------------
Builds a knock payload (current timestamp + target port), encrypts it with
the shared Fernet key, and sends it as a single silent UDP packet.
"""

import argparse
import json
import socket
import time
from cryptography.fernet import Fernet


def load_key(key_path: str) -> bytes:
    with open(key_path, "rb") as f:
        return f.read().strip()


def send_knock(
    server_ip: str,
    knock_port: int,
    target_port: int,
    key_path: str = "secret.key",
) -> None:
    # 1. Load the shared secret key and initialize the Fernet cipher.
    key = load_key(key_path)
    cipher = Fernet(key)

    # 2. Build the payload with the current UTC Unix timestamp and requested port.
    #    The timestamp stops attackers from replaying a captured packet later.
    payload = {
        "timestamp": time.time(),
        "port": target_port,
    }
    payload_bytes = json.dumps(payload).encode("utf-8")

    # 3. Encrypt (and sign with HMAC) the payload.
    encrypted_packet = cipher.encrypt(payload_bytes)

    # 4. Create a UDP socket (SOCK_DGRAM) and fire one packet.
    #    UDP is connectionless: no SYN/ACK handshake, no waiting for a reply.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(encrypted_packet, (server_ip, knock_port))

    print(
        f"Sent encrypted knock to {server_ip}:{knock_port} "
        f"requesting port {target_port}."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="SPA Client (Knocker)")
    parser.add_argument("--server", default="127.0.0.1", help="Server IP address")
    parser.add_argument(
        "--knock-port", type=int, default=31337, help="UDP port the server listens on"
    )
    parser.add_argument(
        "--port", type=int, required=True, help="Target port to temporarily open"
    )
    parser.add_argument("--key", default="secret.key", help="Path to secret.key")
    args = parser.parse_args()

    send_knock(args.server, args.knock_port, args.port, args.key)


if __name__ == "__main__":
    main()
