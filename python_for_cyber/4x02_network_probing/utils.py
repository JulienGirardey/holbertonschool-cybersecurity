#!/usr/bin/env python3
"""NetProbe utils: shared settings and small helper functions.

This module holds what the other modules share: the stealth settings
(delay, source IP), port range helpers, the random port order, input
validation and the vulnerable-version check. It has no scanning logic.
"""
import ipaddress
import random
import socket
import time
from typing import Optional, Tuple

UNKNOWN_SERVICE = "Unknown"
MIN_PORT = 1
MAX_PORT = 65535
VULNERABLE_SIGNATURES = [
    "vsftpd 2.3.4",
    "Apache 2.2.8",
    "OpenSSH 7.2p1",
    "ProFTPD 1.3.3c",
    "UnrealIRCd 3.2.8.1",
]
VULNERABLE_TAG = "[VULNERABLE]"
NO_DELAY = 0.0
scan_delay_seconds = NO_DELAY
EPHEMERAL_PORT = 0
source_ip_address = None


def wait_before_packet(delay: Optional[float] = None) -> None:
    """Sleep before sending a packet, to slow the scan down (stealth).

    Input: delay (float), the pause in seconds; when None, the module
           setting scan_delay_seconds (set by -d/--delay) is used.
    Output: none. Prints a [DEBUG] line and sleeps if delay > 0.
    """
    if delay is None:
        delay = scan_delay_seconds
    if delay > 0:
        print(f"[DEBUG] Sleeping {delay}s before next packet...")
        time.sleep(delay)


def bind_to_source_ip(network_socket: socket.socket) -> None:
    """Force the source IP of a socket to the chosen local interface.

    The socket is bound to (source_ip_address, 0): port 0 lets the OS
    pick a free source port. Nothing is done when no interface was
    chosen with -i/--interface.

    Input: network_socket, a new socket that is not connected yet.
    Output: none. Raises OSError if the IP is not a local address.
    """
    if source_ip_address:
        network_socket.bind((source_ip_address, EPHEMERAL_PORT))


def build_port_list(start_port: int, end_port: int,
                    randomize: bool = False) -> list:
    """Build the list of ports to scan, optionally in random order.

    Scanning 21, 22, 23... in sequence is easy for a firewall to spot;
    a shuffled order looks less like a scan.

    Input: start_port (int) and end_port (int), the inclusive bounds;
           randomize (bool), True to shuffle the ports.
    Output: list of ints, every port of the range exactly once.
    """
    ports_to_scan = list(range(start_port, end_port + 1))
    if randomize:
        random.shuffle(ports_to_scan)
    return ports_to_scan


def is_valid_port_range(start_port: int, end_port: int) -> bool:
    """Check that a port range is made of valid, ordered port numbers.

    Input: start_port (int) and end_port (int), the range bounds.
    Output: True if MIN_PORT <= start_port <= end_port <= MAX_PORT.
    """
    if not isinstance(start_port, int) or not isinstance(end_port, int):
        return False
    return MIN_PORT <= start_port <= end_port <= MAX_PORT


def parse_port_range(port_range: str) -> Tuple[int, int]:
    """Convert a port range string into two integer bounds.

    Input: port_range (str), such as "1-1000" or a single port "80".
    Output: a tuple (start_port, end_port) of ints.
    Raises: ValueError if the text is not a valid, ordered range.
    """
    parts = port_range.strip().split("-")
    if len(parts) == 1:
        parts = [parts[0], parts[0]]
    if len(parts) != 2:
        raise ValueError(f"invalid port range '{port_range}'")
    try:
        start_port, end_port = int(parts[0]), int(parts[1])
    except ValueError:
        raise ValueError(f"invalid port range '{port_range}'") from None
    if not is_valid_port_range(start_port, end_port):
        raise ValueError(f"invalid port range '{port_range}'")
    return start_port, end_port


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


def validate_source_ip(local_ip: str) -> str:
    """Check that the -i/--interface value is a valid IPv4 address.

    Input: local_ip (str), the IP address of a local interface.
    Output: the same IP (str), without surrounding spaces.
    Raises: ValueError if it is not a valid IPv4 address.
    """
    try:
        return str(ipaddress.IPv4Address(local_ip.strip()))
    except (ValueError, AttributeError):
        raise ValueError(f"invalid interface IP '{local_ip}'") from None


def is_local_ip(local_ip: str) -> bool:
    """Tell whether an IP address is assigned to a local interface.

    Input: local_ip (str), a valid IPv4 address.
    Output: True if a socket can be bound to it, False otherwise.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as test_socket:
            test_socket.bind((local_ip, EPHEMERAL_PORT))
    except OSError:
        return False
    return True


def normalize_banner_text(text: str) -> str:
    """Normalize a banner or signature so they can be compared.

    Lowercases the text and turns "/" and "_" into spaces, so that
    "Apache/2.2.8" and "OpenSSH_7.2p1" match "Apache 2.2.8" and
    "OpenSSH 7.2p1".

    Input: text (str), a banner or a signature.
    Output: the normalized text (str).
    """
    return text.lower().replace("/", " ").replace("_", " ")


def check_vulnerability(banner: str) -> str:
    """Flag a banner that matches a known vulnerable version.

    Input: banner (str), the service banner grabbed from a port.
    Output: "[VULNERABLE]" if the banner contains one of the
            VULNERABLE_SIGNATURES (case-insensitive), "" otherwise.
    """
    if not isinstance(banner, str):
        return ""
    normalized_banner = normalize_banner_text(banner)
    for signature in VULNERABLE_SIGNATURES:
        if normalize_banner_text(signature) in normalized_banner:
            return VULNERABLE_TAG
    return ""
