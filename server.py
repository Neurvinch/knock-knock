"""
Step 3: SPA Server (RSA Decryption + HMAC Verification)
-------------------------------------------------------
Listens silently on a UDP port. When a packet arrives:
1. Decrypts it using the Server's RSA private key (OAEP-SHA256).
2. Splits out the 32-byte HMAC tag and verifies it against the shared hmac.key.
3. Checks that the timestamp is within 10 seconds (anti-replay).
4. Validates the requested port and sender IP.
5. Opens the firewall port ONLY for the sender's IP, then closes it after 30s.
"""

import argparse
import hashlib
import hmac
import ipaddress
import json
import math
import platform
import socket
import subprocess
import threading
import time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

MAX_CLOCK_SKEW_SECONDS = 10
OPEN_DURATION_SECONDS = 30
HMAC_TAG_BYTES = 32  # SHA-256 produces a 32-byte digest


def load_private_key(path: str):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_hmac_key(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def validate_ip(ip_str: str) -> str:
    return str(ipaddress.ip_address(ip_str))


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance in kilometers between two (lat, lon) points."""
    r = 6371.0
    d_lat = math.radians(lat2 - lat1)
    d_lon = math.radians(lon2 - lon1)
    a = (
        math.sin(d_lat / 2) ** 2
        + math.cos(math.radians(lat1))
        * math.cos(math.radians(lat2))
        * math.sin(d_lon / 2) ** 2
    )
    return 2 * r * math.atan2(math.sqrt(a), math.sqrt(1 - a))


def run_firewall_command(cmd: list[str], dry_run: bool) -> None:
    if dry_run:
        print(f"[DRY-RUN] Would execute: {' '.join(cmd)}")
        return
    subprocess.run(cmd, check=True)


def open_port_for_ip(client_ip: str, port: int, dry_run: bool) -> None:
    system = platform.system()
    rule_name = f"SPA_Allow_{client_ip}_{port}"

    if system == "Windows":
        cmd = [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={rule_name}",
            "dir=in",
            "action=allow",
            "protocol=TCP",
            f"localport={port}",
            f"remoteip={client_ip}",
        ]
    elif system == "Linux":
        cmd = [
            "ufw", "allow", "from", client_ip, "to", "any",
            "port", str(port), "proto", "tcp",
        ]
    else:
        raise RuntimeError(f"Unsupported OS: {system}")

    run_firewall_command(cmd, dry_run)
    print(f"[OPEN] Port {port} opened for {client_ip} for {OPEN_DURATION_SECONDS}s.")


def close_port_for_ip(client_ip: str, port: int, dry_run: bool) -> None:
    system = platform.system()
    rule_name = f"SPA_Allow_{client_ip}_{port}"

    if system == "Windows":
        cmd = [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={rule_name}",
        ]
    elif system == "Linux":
        cmd = [
            "ufw", "delete", "allow", "from", client_ip, "to", "any",
            "port", str(port), "proto", "tcp",
        ]
    else:
        return

    try:
        run_firewall_command(cmd, dry_run)
        print(f"[CLOSED] Port {port} closed for {client_ip}.")
    except subprocess.CalledProcessError as exc:
        print(f"[ERROR] Failed to close port {port} for {client_ip}: {exc}")


def handle_packet(
    data: bytes,
    sender_ip: str,
    private_key,
    hmac_key: bytes,
    dry_run: bool,
    center_lat: float | None = None,
    center_lon: float | None = None,
    radius_km: float = 50.0,
) -> None:
    # 1. Decrypt with the Server's RSA private key. Wrong key or bad packet -> drop silently.
    try:
        plaintext = private_key.decrypt(
            data,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError:
        return

    if len(plaintext) <= HMAC_TAG_BYTES:
        return

    # 2. Split [32-byte HMAC tag] + [JSON message] and verify HMAC in constant time.
    received_tag = plaintext[:HMAC_TAG_BYTES]
    message_bytes = plaintext[HMAC_TAG_BYTES:]
    expected_tag = hmac.new(hmac_key, message_bytes, hashlib.sha256).digest()

    if not hmac.compare_digest(received_tag, expected_tag):
        print(f"[DROPPED] Invalid HMAC from {sender_ip}.")
        return

    # 3. Parse JSON payload and check timestamp (anti-replay) + port range.
    try:
        payload = json.loads(message_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return

    knock_time = payload.get("timestamp")
    port = payload.get("port")
    lat = payload.get("lat")
    lon = payload.get("lon")
    if (
        not isinstance(knock_time, (int, float))
        or isinstance(port, bool)
        or not isinstance(port, int)
        or isinstance(lat, bool)
        or not isinstance(lat, (int, float))
        or isinstance(lon, bool)
        or not isinstance(lon, (int, float))
    ):
        return
    if not (1 <= port <= 65535):
        return
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return

    age = abs(time.time() - knock_time)
    if age > MAX_CLOCK_SKEW_SECONDS:
        print(f"[DROPPED] Stale knock from {sender_ip} (age={age:.2f}s).")
        return

    if center_lat is not None and center_lon is not None:
        dist = haversine_km(float(lat), float(lon), center_lat, center_lon)
        if dist > radius_km:
            print(
                f"[DROPPED] Outside geofence from {sender_ip}: "
                f"({lat}, {lon}) is {dist:.1f} km away (max {radius_km} km)."
            )
            return

    # 4. Validate sender IP and open the firewall port.
    safe_ip = validate_ip(sender_ip)
    print(f"[VERIFIED] Knock from {safe_ip} (lat={lat}, lon={lon}) for port {port}.")
    try:
        open_port_for_ip(safe_ip, port, dry_run)
    except subprocess.CalledProcessError as exc:
        print(f"[ERROR] Firewall open failed (need Admin/root?): {exc}")
        return

    # 5. Schedule automatic port closure in 30 seconds.
    timer = threading.Timer(
        OPEN_DURATION_SECONDS,
        close_port_for_ip,
        args=(safe_ip, port, dry_run),
    )
    timer.daemon = True
    timer.start()


def serve(
    host: str,
    knock_port: int,
    priv_key_path: str,
    hmac_key_path: str,
    dry_run: bool,
    center_lat: float | None = None,
    center_lon: float | None = None,
    radius_km: float = 50.0,
) -> None:
    private_key = load_private_key(priv_key_path)
    hmac_key = load_hmac_key(hmac_key_path)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind((host, knock_port))
        except PermissionError as exc:
            raise SystemExit(
                f"Cannot bind UDP {host}:{knock_port} ({exc}). "
                "On Windows, this port may be reserved by Hyper-V/WSL2 or blocked. "
                "Try another port with --knock-port (e.g., --knock-port 31337)."
            ) from exc

        mode = "DRY-RUN" if dry_run else "LIVE FIREWALL"
        print(f"SPA Server (RSA+HMAC) listening silently on UDP {host}:{knock_port} ({mode})")

        while True:
            data, (sender_ip, _sender_port) = sock.recvfrom(2048)
            handle_packet(
                data,
                sender_ip,
                private_key,
                hmac_key,
                dry_run,
                center_lat,
                center_lon,
                radius_km,
            )


def main() -> None:
    parser = argparse.ArgumentParser(description="SPA Server (RSA + HMAC Listener)")
    parser.add_argument("--host", default="0.0.0.0", help="Interface to bind")
    parser.add_argument(
        "--knock-port", type=int, default=31337, help="UDP port to listen on"
    )
    parser.add_argument(
        "--priv-key", default="rsa_private.pem", help="Path to server's RSA private key"
    )
    parser.add_argument(
        "--hmac-key", default="hmac.key", help="Path to shared HMAC secret key"
    )
    parser.add_argument(
        "--center-lat", type=float, default=None, help="Optional geofence center latitude"
    )
    parser.add_argument(
        "--center-lon", type=float, default=None, help="Optional geofence center longitude"
    )
    parser.add_argument(
        "--radius-km", type=float, default=50.0, help="Allowed geofence radius in km"
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print firewall commands instead of executing them (safe for testing)",
    )
    args = parser.parse_args()

    serve(
        args.host,
        args.knock_port,
        args.priv_key,
        args.hmac_key,
        args.dry_run,
        args.center_lat,
        args.center_lon,
        args.radius_km,
    )


if __name__ == "__main__":
    main()
