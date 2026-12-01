"""
Step 3: SPA Server (The Listener)
---------------------------------
Listens silently on a UDP port. When a packet arrives:
1. Attempts to decrypt & verify it with the shared Fernet key.
2. Checks that the timestamp is within 10 seconds (anti-replay).
3. Validates the requested port number.
4. Opens the firewall port ONLY for the sender's IP, then closes it after 30s.
"""

import argparse
import ipaddress
import json
import platform
import socket
import subprocess
import threading
import time
from cryptography.fernet import Fernet, InvalidToken

MAX_CLOCK_SKEW_SECONDS = 10
OPEN_DURATION_SECONDS = 30


def load_key(key_path: str) -> bytes:
    with open(key_path, "rb") as f:
        return f.read().strip()


def validate_ip(ip_str: str) -> str:
    # Ensures the IP string is a valid IPv4/IPv6 address before using it.
    return str(ipaddress.ip_address(ip_str))


def run_firewall_command(cmd: list[str], dry_run: bool) -> None:
    if dry_run:
        print(f"[DRY-RUN] Would execute: {' '.join(cmd)}")
        return
    # Using a list (not shell=True) prevents command-injection vulnerabilities.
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
    cipher: Fernet,
    dry_run: bool,
) -> None:
    # 1. Decrypt and verify authenticity. Wrong key or tampered data -> ignore silently.
    try:
        decrypted = cipher.decrypt(data)
        payload = json.loads(decrypted.decode("utf-8"))
    except (InvalidToken, UnicodeDecodeError, json.JSONDecodeError):
        return

    # 2. Validate timestamp to block replay attacks.
    knock_time = payload.get("timestamp")
    port = payload.get("port")
    if not isinstance(knock_time, (int, float)) or not isinstance(port, int):
        return
    if not (1 <= port <= 65535):
        return

    age = abs(time.time() - knock_time)
    if age > MAX_CLOCK_SKEW_SECONDS:
        print(f"[REJECTED] Stale knock from {sender_ip} (age={age:.2f}s).")
        return

    # 3. Validate sender IP and open the firewall port.
    safe_ip = validate_ip(sender_ip)
    try:
        open_port_for_ip(safe_ip, port, dry_run)
    except subprocess.CalledProcessError as exc:
        print(f"[ERROR] Firewall open failed (need Admin/root?): {exc}")
        return

    # 4. Schedule automatic port closure in 30 seconds without blocking the listener.
    timer = threading.Timer(
        OPEN_DURATION_SECONDS,
        close_port_for_ip,
        args=(safe_ip, port, dry_run),
    )
    timer.daemon = True
    timer.start()


def serve(host: str, knock_port: int, key_path: str, dry_run: bool) -> None:
    cipher = Fernet(load_key(key_path))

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
        print(f"SPA Server listening silently on UDP {host}:{knock_port} ({mode})")

        while True:
            # 2048 bytes is plenty for a small encrypted JSON knock packet.
            data, (sender_ip, _sender_port) = sock.recvfrom(2048)
            handle_packet(data, sender_ip, cipher, dry_run)


def main() -> None:
    parser = argparse.ArgumentParser(description="SPA Server (Listener)")
    parser.add_argument("--host", default="0.0.0.0", help="Interface to bind")
    parser.add_argument(
        "--knock-port", type=int, default=31337, help="UDP port to listen on"
    )
    parser.add_argument("--key", default="secret.key", help="Path to secret.key")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print firewall commands instead of executing them (safe for testing)",
    )
    args = parser.parse_args()

    serve(args.host, args.knock_port, args.key, args.dry_run)


if __name__ == "__main__":
    main()
