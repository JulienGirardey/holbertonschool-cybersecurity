#!/usr/bin/env python3
"""PySniffer: a lightweight packet sniffer built with Scapy.

Entry point of the tool. It captures a few packets on the default
interface with Scapy's sniff() and prints a one-line summary of each
one, using a callback function (packet_handler).
Input: live network traffic (needs root privileges: run with sudo).
Output: "[INFO] PySniffer initialized." then one summary line per
        packet on stdout, e.g.
        "Ether / IP / TCP 192.168.1.5:54321 > 1.1.1.1:http S",
        or an [ERROR] message on stderr if something goes wrong.
"""
import os
import sys
from typing import Any

try:
    from scapy.all import sniff
except ImportError:
    sniff = None

INIT_MESSAGE = "[INFO] PySniffer initialized."
PACKET_COUNT = 5


def has_root_privileges() -> bool:
    """Check whether the script runs as root (needed to sniff).

    Input: none.
    Output: True if the effective user id is 0 (root), False otherwise.
            On systems without os.geteuid (Windows), True is returned and
            the permission is checked when sniffing starts.
    """
    if not hasattr(os, "geteuid"):
        return True
    return os.geteuid() == 0


def packet_handler(packet: Any) -> None:
    """Print a one-line summary of a captured packet.

    This is the callback given to sniff(prn=...): Scapy calls it once
    for every captured packet.
    Input: packet, a Scapy packet.
    Output: none; prints packet.summary() on stdout, e.g.
            "Ether / IP / UDP 192.168.1.5:ntp > 8.8.8.8:ntp".
    """
    try:
        print(packet.summary(), flush=True)
    except Exception as error:  # a malformed packet must not stop sniffing
        print(f"[ERROR] Could not read packet: {error}", file=sys.stderr)


def start_sniffing(count: int = PACKET_COUNT) -> bool:
    """Capture packets and print a summary of each one.

    Input: count, the number of packets to capture (default 5).
    Output: True if the capture ran, False if it failed (Scapy missing,
            no root privileges, network error or Ctrl+C); the error is
            printed on stderr.
    """
    if sniff is None:
        print("[ERROR] Scapy is not installed. Run: pip install scapy",
              file=sys.stderr)
        return False
    try:
        sniff(count=count, prn=packet_handler)
    except PermissionError:
        print("[ERROR] Permission denied. Run PySniffer with sudo.",
              file=sys.stderr)
        return False
    except KeyboardInterrupt:
        print("\n[INFO] Capture stopped by user.", file=sys.stderr)
        return False
    except (OSError, RuntimeError) as error:
        print(f"[ERROR] Capture failed: {error}", file=sys.stderr)
        return False
    return True


def main() -> int:
    """Start PySniffer: check privileges, then sniff 5 packets.

    Input: none.
    Output: the exit code: 0 on success, 1 on error.
    """
    print(INIT_MESSAGE, flush=True)
    if not has_root_privileges():
        print("[ERROR] Root privileges required. Run: sudo ./sniffer.py",
              file=sys.stderr)
        return 1
    return 0 if start_sniffing() else 1


if __name__ == "__main__":
    if main() != 0:
        sys.exit(1)
