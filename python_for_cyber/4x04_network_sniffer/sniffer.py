#!/usr/bin/env python3
"""PySniffer: a lightweight packet sniffer built with Scapy.

Entry point of the tool. For now it only checks that Scapy can be
imported and prints a start-up message.
Input: none.
Output: "[INFO] PySniffer initialized." on stdout, plus a [WARNING]
        on stderr when Scapy is not installed.
"""
import importlib.util
import sys

INIT_MESSAGE = "[INFO] PySniffer initialized."


def scapy_available() -> bool:
    """Check that the Scapy library can be imported.

    Input: none.
    Output: True if "import scapy" works, False otherwise.
    """
    try:
        return importlib.util.find_spec("scapy") is not None
    except (ImportError, ValueError):
        return False


def main() -> int:
    """Start PySniffer and print the initialization message.

    Input: none.
    Output: the exit code (0).
    """
    print(INIT_MESSAGE)
    if not scapy_available():
        print("[WARNING] Scapy is not installed. Run: pip install scapy",
              file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
