#!/usr/bin/env python3
"""NetProbe: a lightweight TCP port scanner with banner grabbing.

This module is the entry point of the NetProbe tool. It scans a target
IP address for open ports using only the standard ``socket`` library.
"""
import socket
import sys

VERSION = "1.0"
CONNECT_TIMEOUT_SECONDS = 1.0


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
