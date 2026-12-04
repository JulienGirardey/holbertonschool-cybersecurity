#!/usr/bin/env python3
"""NetProbe: a lightweight TCP port scanner with banner grabbing.

This module is the entry point of the NetProbe tool. It scans a target
IP address for open ports using only the standard ``socket`` library.
"""
import sys

VERSION = "1.0"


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
