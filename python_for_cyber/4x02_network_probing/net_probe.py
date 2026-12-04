#!/usr/bin/env python3
"""NetProbe: a lightweight TCP port scanner with banner grabbing.

This module is the command-line entry point of the NetProbe tool. It
reads the arguments and runs the scan. The work is split into modules:
- scanner.py: the socket logic (TCP/UDP scans, banners, DNS);
- utils.py: helpers (port ranges, random order, delay, source IP);
- reporter.py: console lines and the JSON report.
"""
import argparse
import math
import sys
import time

import utils
from reporter import (
    build_report,
    format_port_result,
    format_target_header,
    save_json_report,
)
from scanner import (
    check_port,
    get_banner,
    get_service_info,
    guess_service,
    ping_sweep,
    resolve_hostname,
    scan_ports,
    scan_udp,
)
from utils import (
    NO_DELAY,
    build_port_list,
    check_vulnerability,
    is_local_ip,
    parse_port_range,
    validate_source_ip,
    wait_before_packet,
)

__all__ = [
    "build_port_list", "build_report", "check_port", "check_vulnerability",
    "format_port_result", "get_banner", "get_service_info", "guess_service",
    "main", "parse_arguments", "ping_sweep", "resolve_hostname",
    "save_json_report", "scan_ports", "scan_udp", "time",
]

VERSION = "1.0"
DEFAULT_PORT_RANGE = "1-1024"


def parse_arguments() -> argparse.Namespace:
    """Define and parse the NetProbe command-line arguments.

    Input: none (reads sys.argv).
    Output: an argparse.Namespace with target, ports, output,
            delay, random and interface.
    """
    parser = argparse.ArgumentParser(
        description="NetProbe: TCP port scanner with banner grabbing.")
    parser.add_argument("-t", "--target",
                        help="target IP address to scan")
    parser.add_argument("-p", "--ports", default=DEFAULT_PORT_RANGE,
                        help="port range, e.g. 1-1000 (default: 1-1024)")
    parser.add_argument("-o", "--output",
                        help="save the results to this JSON file")
    parser.add_argument("-d", "--delay", type=float, default=NO_DELAY,
                        help="seconds to sleep before each scan attempt "
                             "(stealth mode, default: 0)")
    parser.add_argument("-r", "--random", action="store_true",
                        help="scan the ports in random order")
    parser.add_argument("-i", "--interface",
                        help="IP address of the local interface to scan "
                             "from (source IP)")
    return parser.parse_args()


def main() -> int:
    """Run NetProbe from the command line.

    Input: command-line arguments -t/--target, -p/--ports,
           -o/--output, -d/--delay, -r/--random and -i/--interface
           (see parse_arguments()).
    Output: returns 0 on success, 1 on error (used as the exit code).
    """
    arguments = parse_arguments()
    try:
        print(f"NetProbe v{VERSION} initialized...")
        if not arguments.target:
            return 0
        if not math.isfinite(arguments.delay) or arguments.delay < 0:
            raise ValueError(f"invalid delay '{arguments.delay}'")
        utils.scan_delay_seconds = arguments.delay
        start_port, end_port = parse_port_range(arguments.ports)
        print(format_target_header(arguments.target,
                                   resolve_hostname(arguments.target)))
        if arguments.interface:
            source_ip = validate_source_ip(arguments.interface)
            utils.source_ip_address = source_ip
            print(f"[INFO] Scanning from source IP: {source_ip}")
            if not is_local_ip(source_ip):
                print(f"[WARNING] {source_ip} is not a local "
                      "address: every port will look closed.",
                      file=sys.stderr)
        wait_before_packet()
        scan_options = {"delay": arguments.delay}
        if arguments.random:
            scan_options["randomize"] = True
        scan_results = scan_ports(arguments.target, start_port, end_port,
                                  **scan_options)
        if arguments.output:
            report = build_report(scan_results)
            if not save_json_report(report, arguments.output):
                return 1
            print(f"[*] Report saved to {arguments.output}")
    except ValueError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[ERROR] Scan interrupted by user.", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
