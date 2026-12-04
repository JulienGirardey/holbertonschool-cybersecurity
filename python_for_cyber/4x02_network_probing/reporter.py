#!/usr/bin/env python3
"""NetProbe reporter: everything that formats or saves scan results.

Console lines ("[+] Port 22 Open: ..."), the target header and the
JSON report written with -o/--output.
"""
import json
import sys

from utils import check_vulnerability


def format_port_result(port: int, service: str) -> str:
    """Build the console line for an open port.

    Input: port (int), the open port; service (str), its banner
           or guessed service name.
    Output: "[+] Port <port> Open: <service>", followed by
            " [VULNERABLE]" when the service is a known bad version.
    """
    line = f"[+] Port {port} Open: {service}"
    vulnerability_status = check_vulnerability(service)
    if vulnerability_status:
        line = f"{line} {vulnerability_status}"
    return line


def format_target_header(ip: str, hostname: str) -> str:
    """Build the report header line for a target.

    Input: ip (str), the target IP address; hostname (str), its
           reverse DNS name (see scanner.resolve_hostname()).
    Output: "Target: <ip> (<hostname>)", e.g.
            "Target: 8.8.8.8 (dns.google)".
    """
    return f"Target: {ip} ({hostname})"


def build_report(scan_results: list) -> list:
    """Turn scan results into report entries for the JSON export.

    Input: scan_results (list) of dicts {"port": int, "service": str}.
    Output: list of dicts {"port", "state", "service", "vulnerability"}
            where state is "open" and vulnerability is "YES" or "NO".
    """
    report = []
    for result in scan_results:
        is_vulnerable = bool(check_vulnerability(result["service"]))
        report.append({
            "port": result["port"],
            "state": "open",
            "service": result["service"],
            "vulnerability": "YES" if is_vulnerable else "NO",
        })
    return report


def save_json_report(report: list, output_path: str) -> bool:
    """Write the report to a file in JSON format.

    Input: report (list) of dicts to save; output_path (str), the
           destination file.
    Output: True if the file was written, False otherwise (an error
            message is printed instead of raising).
    """
    try:
        with open(output_path, "w", encoding="utf-8") as report_file:
            json.dump(report, report_file, indent=2)
            report_file.write("\n")
    except (OSError, TypeError, ValueError) as error:
        print(f"[ERROR] Could not write report to {output_path}: {error}",
              file=sys.stderr)
        return False
    return True
