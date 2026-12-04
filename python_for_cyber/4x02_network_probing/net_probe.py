#!/usr/bin/env python3
"""NetProbe: a lightweight TCP port scanner with banner grabbing.

This module is the entry point of the NetProbe tool. It scans a target
IP address for open ports using only the standard ``socket`` library.
"""
import socket
import sys

VERSION = "1.0"
CONNECT_TIMEOUT_SECONDS = 1.0
SWEEP_PORT = 80
FIRST_HOST = 1
LAST_HOST = 254


def check_port(ip: str, port: int) -> bool:
    """Check whether a TCP port is open on a target host.

    A port is considered open when the TCP three-way handshake
    completes, i.e. when ``connect()`` succeeds.

    Input: ip (str) is the target IP address or hostname,
           port (int) is the TCP port number to test (1-65535).
    Output: True if the connection succeeds, False if it is refused,
            times out, or fails for any other network reason.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_socket:
            tcp_socket.settimeout(CONNECT_TIMEOUT_SECONDS)
            tcp_socket.connect((ip, port))
            return True
    except (socket.timeout, ConnectionRefusedError):
        return False
    except (OSError, OverflowError, TypeError):
        return False


def get_subnet_prefix(subnet: str) -> str:
    """Normalize a /24 subnet into its first three octets.

    Input: subnet (str) such as "192.168.1", "192.168.1.0"
           or "192.168.1.0/24".
    Output: the prefix "192.168.1".
    Raises: ValueError if the subnet is not a valid IPv4 /24 prefix.
    """
    network_part = subnet.strip().split("/")[0]
    octets = network_part.split(".")
    if len(octets) == 4:
        octets = octets[:3]
    if len(octets) != 3:
        raise ValueError(f"invalid subnet '{subnet}'")
    for octet in octets:
        if not octet.isdigit() or int(octet) > 255:
            raise ValueError(f"invalid subnet '{subnet}'")
    return ".".join(octets)


def ping_sweep(subnet: str) -> list:
    """Find live hosts in a /24 subnet by probing TCP port 80.

    Every address from .1 to .254 is tested with check_port().

    Input: subnet (str), the first three octets, e.g. "192.168.1".
    Output: list of live IP addresses (str), in ascending order.
            An empty list is returned if the subnet is invalid.
    """
    try:
        prefix = get_subnet_prefix(subnet)
    except (ValueError, AttributeError):
        print(f"[ERROR] Invalid subnet: {subnet}", file=sys.stderr)
        return []
    live_hosts = []
    for host_number in range(FIRST_HOST, LAST_HOST + 1):
        ip_address = f"{prefix}.{host_number}"
        if check_port(ip_address, SWEEP_PORT):
            live_hosts.append(ip_address)
    return live_hosts


def main() -> int:
    """Start NetProbe and print the initialization message.

    Input: none (command-line arguments will be added later).
    Output: returns 0 on success, 1 on error (used as the exit code).
    """
    try:
        print(f"NetProbe v{VERSION} initialized...")
    except (OSError, KeyboardInterrupt):
        print("[ERROR] NetProbe could not start.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
