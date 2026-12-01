"""
Step 2: SPA Client (RSA Encryption + HMAC Authentication)
---------------------------------------------------------
1. Builds a knock message (timestamp + target port).
2. Signs it with the shared HMAC-SHA256 secret key (proves client identity).
3. Encrypts (HMAC tag + message) using the Server's RSA public key (confidentiality).
4. Fires the encrypted 256-byte payload as a single silent UDP packet.
"""

import argparse
import hashlib
import hmac
import json
import socket
import time
import urllib.error
import urllib.request
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def get_real_coordinates() -> tuple[float, float]:
    """Fetch approximate real latitude & longitude from public IP geolocation."""
    urls = [
        ("https://ipapi.co/json/", "latitude", "longitude"),
        ("http://ip-api.com/json/", "lat", "lon"),
    ]
    for url, lat_key, lon_key in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "spa-client/1.0"})
            with urllib.request.urlopen(req, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                lat = data.get(lat_key)
                lon = data.get(lon_key)
                if isinstance(lat, (int, float)) and isinstance(lon, (int, float)):
                    return round(float(lat), 6), round(float(lon), 6)
        except (urllib.error.URLError, TimeoutError, ValueError, json.JSONDecodeError):
            continue
    raise RuntimeError(
        "Could not auto-detect lat/lon (offline or blocked). "
        "Pass --lat and --lon manually."
    )


def load_public_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def load_hmac_key(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def send_knock(
    server_ip: str,
    knock_port: int,
    target_port: int,
    lat: float,
    lon: float,
    pub_key_path: str = "rsa_public.pem",
    hmac_key_path: str = "hmac.key",
) -> None:
    public_key = load_public_key(pub_key_path)
    hmac_key = load_hmac_key(hmac_key_path)

    # 1. Build the JSON payload with timestamp (anti-replay), port, and real lat/lon.
    payload = {
        "timestamp": time.time(),
        "port": target_port,
        "lat": lat,
        "lon": lon,
    }
    message_bytes = json.dumps(payload).encode("utf-8")
    if len(message_bytes) > 158:
        raise ValueError("Payload too large for RSA-2048 OAEP.")

    # 2. Compute a 32-byte HMAC-SHA256 tag over the message using the shared secret.
    tag = hmac.new(hmac_key, message_bytes, hashlib.sha256).digest()

    # 3. Combine [32-byte HMAC tag] + [JSON message] and encrypt with RSA-OAEP.
    #    RSA-2048 OAEP produces a fixed 256-byte ciphertext.
    plaintext = tag + message_bytes
    encrypted_packet = public_key.encrypt(
        plaintext,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # 4. Send as a single connectionless UDP packet.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(encrypted_packet, (server_ip, knock_port))

    print(
        f"Sent RSA+HMAC encrypted knock ({len(encrypted_packet)} bytes) "
        f"to {server_ip}:{knock_port} requesting port {target_port} "
        f"(lat={lat}, lon={lon})."
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="SPA Client (RSA + HMAC Knocker)")
    parser.add_argument("--server", default="127.0.0.1", help="Server IP address")
    parser.add_argument(
        "--knock-port", type=int, default=31337, help="UDP port the server listens on"
    )
    parser.add_argument(
        "--port", type=int, required=True, help="Target port to temporarily open"
    )
    parser.add_argument("--lat", type=float, default=None, help="Latitude (auto-detected if omitted)")
    parser.add_argument("--lon", type=float, default=None, help="Longitude (auto-detected if omitted)")
    parser.add_argument(
        "--pub-key", default="rsa_public.pem", help="Path to server's RSA public key"
    )
    parser.add_argument(
        "--hmac-key", default="hmac.key", help="Path to shared HMAC secret key"
    )
    args = parser.parse_args()

    if args.lat is not None and args.lon is not None:
        lat, lon = args.lat, args.lon
    else:
        lat, lon = get_real_coordinates()
        print(f"Detected coordinates: lat={lat}, lon={lon}")

    send_knock(
        args.server,
        args.knock_port,
        args.port,
        lat,
        lon,
        args.pub_key,
        args.hmac_key,
    )


if __name__ == "__main__":
    main()
