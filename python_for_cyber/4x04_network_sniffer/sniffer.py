#!/usr/bin/env python3
"""PySniffer: a lightweight packet sniffer built with Scapy.

Entry point of the tool. It captures packets on the default interface
with Scapy's sniff(), without stopping, until the user presses Ctrl+C.
For every packet, a callback
function (packet_handler) finds its transport protocol (TCP, UDP or
ICMP) by looking at its layers.
Input: live network traffic (needs root privileges: run with sudo).
Output: "[INFO] PySniffer initialized." then one line per IP packet on
        stdout, e.g. "[TCP] 192.168.1.5:49812 -> 1.1.1.1:80 | Flags: S"
        or "[UDP] 192.168.1.5 -> 8.8.8.8",
        and "[INFO] Stopping capture..." when the user presses Ctrl+C,
        or an [ERROR] message on stderr if something goes wrong.
"""
import os
import sys
from typing import Any, Optional

try:
    import scapy.all as scapy_all
except ImportError:
    scapy_all = None

# Each name is read on its own: a missing layer does not hide sniff().
sniff = getattr(scapy_all, "sniff", None)
IP = getattr(scapy_all, "IP", None)
TCP = getattr(scapy_all, "TCP", None)
UDP = getattr(scapy_all, "UDP", None)
ICMP = getattr(scapy_all, "ICMP", None)

INIT_MESSAGE = "[INFO] PySniffer initialized."
STOP_MESSAGE = "[INFO] Stopping capture..."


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


def get_protocol_name(packet: Any) -> Optional[str]:
    """Find the transport protocol carried by an IP packet.

    Input: packet, a Scapy packet that has an IP layer.
    Output: "TCP", "UDP" or "ICMP", or None for any other protocol.
    """
    for layer, name in ((TCP, "TCP"), (UDP, "UDP"), (ICMP, "ICMP")):
        if packet.haslayer(layer):
            return name
    return None


def format_tcp(packet: Any) -> str:
    """Describe a TCP packet with its ports and flags.

    Input: packet, a Scapy packet that has IP and TCP layers.
    Output: a line such as
            "[TCP] 192.168.1.5:49812 -> 1.1.1.1:80 | Flags: S".
            Flags are Scapy's letters: S (SYN), A (ACK), F (FIN),
            R (RST), P (PSH), U (URG), e.g. "SA" for SYN-ACK.
    """
    ip_layer = packet[IP]
    tcp_layer = packet[TCP]
    return (f"[TCP] {ip_layer.src}:{tcp_layer.sport} -> "
            f"{ip_layer.dst}:{tcp_layer.dport} | Flags: {tcp_layer.flags}")


def packet_handler(packet: Any) -> None:
    """Print the protocol, source and destination of a captured packet.

    This is the callback given to sniff(prn=...): Scapy calls it once
    for every captured packet.
    Input: packet, a Scapy packet.
    Output: none; prints one line on stdout for an IP packet carrying
            TCP ("[TCP] SRC:PORT -> DST:PORT | Flags: X"), UDP or ICMP
            ("[PROTOCOL] SRC -> DST"). Other packets (ARP, IPv6, other
            IP protocols) are ignored.
    """
    try:
        if not packet.haslayer(IP):
            return
        protocol = get_protocol_name(packet)
        if protocol is None:
            return
        if protocol == "TCP":
            line = format_tcp(packet)
        else:
            ip_layer = packet[IP]
            line = f"[{protocol}] {ip_layer.src} -> {ip_layer.dst}"
        print(line, flush=True)
    except Exception as error:  # a malformed packet must not stop sniffing
        print(f"[ERROR] Could not read packet: {error}", file=sys.stderr)


def start_sniffing() -> bool:
    """Capture packets forever and describe each one, until Ctrl+C.

    sniff() has no count: it runs like "tail -f". Ctrl+C raises
    KeyboardInterrupt; Scapy may also catch it itself and simply return.
    In both cases the capture ends cleanly with STOP_MESSAGE.
    Input: none.
    Output: True if the capture ran and was stopped (Ctrl+C), False if it
            failed (Scapy missing, no root privileges, network error);
            the error is printed on stderr.
    """
    if sniff is None:
        print("[ERROR] Scapy is not installed. Run: pip install scapy",
              file=sys.stderr)
        return False
    try:
        sniff(prn=packet_handler)
    except PermissionError:
        print("[ERROR] Permission denied. Run PySniffer with sudo.",
              file=sys.stderr)
        return False
    except KeyboardInterrupt:
        pass
    except (OSError, RuntimeError) as error:
        print(f"[ERROR] Capture failed: {error}", file=sys.stderr)
        return False
    print(STOP_MESSAGE, flush=True)
    return True


def main() -> int:
    """Start PySniffer: check privileges, then sniff until Ctrl+C.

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
