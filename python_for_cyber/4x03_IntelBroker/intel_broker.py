#!/usr/bin/env python3
"""IntelBroker: automated threat intelligence for an IP address.

Command-line entry point. It runs Nmap and queries the threat
intelligence APIs (VirusTotal, Shodan, AbuseIPDB) in parallel with
asyncio, aggregates the results into a TargetDossier, prints a summary
and can save a JSON report. The code is split into modules:
- api_client.py: async HTTP logic (aiohttp), cache, rate limiter;
- scanner.py: the Nmap wrapper (subprocess + XML parsing);
- models.py: the TargetDossier class;
- utils.py: shared helpers (status messages, cache file, errors).
"""
import argparse
import asyncio
import json
import os
import subprocess
import sys
import time
from typing import List, Optional

import utils
from api_client import (
    aiohttp,
    fetch_api,
    gather_intel,
    query_abuseipdb,
    query_api,
    query_virustotal,
    requests,
)
from models import TargetDossier
from scanner import (
    NmapError,
    parse_nmap_status,
    parse_nmap_xml,
    run_nmap,
    run_nmap_async,
    scan_nmap_async,
    scan_open_ports,
)
from utils import JSON_INDENT, NORMAL, QUIET, VERBOSE, log_status

__all__ = [
    "NmapError", "TargetDossier", "aiohttp", "build_dossier", "fetch_api",
    "gather_all", "gather_intel", "main", "parse_nmap_status",
    "parse_nmap_xml", "query_abuseipdb", "query_api", "query_virustotal",
    "requests", "run_nmap", "run_nmap_async", "save_report",
    "scan_open_ports", "subprocess",
]


async def gather_all(ip: str) -> TargetDossier:
    """Run nmap AND the three API queries at the same time.

    Input: ip (str), the target IP address.
    Output: a TargetDossier filled with all the results; the total
            time is about the time of the slowest source.
    """
    api_results, nmap_result = await asyncio.gather(
        gather_intel(ip), scan_nmap_async(ip))
    vt_data, shodan_data, abuse_data = api_results
    nmap_ports, nmap_status = nmap_result
    return TargetDossier(ip=ip, vt_data=vt_data, abuse_data=abuse_data,
                         nmap_ports=nmap_ports, shodan_data=shodan_data,
                         nmap_status=nmap_status)


def build_dossier(ip: str) -> TargetDossier:
    """Gather all the intelligence on a target into a TargetDossier.

    Nmap and the three APIs (VirusTotal, Shodan, AbuseIPDB) all run in
    parallel inside one asyncio event loop (see gather_all()).

    Input: ip (str), the target IP address.
    Output: a TargetDossier filled with all the results.
    """
    return asyncio.run(gather_all(ip))


def save_report(dossier: TargetDossier, output_path: str) -> bool:
    """Save the dossier as a JSON intelligence report.

    Input: dossier (TargetDossier), the gathered intelligence;
           output_path (str), the JSON file to write, e.g. report.json.
    Output: True if the file was written, False otherwise (a
            user-friendly [ERROR] line is printed instead of raising).
    """
    try:
        with open(output_path, "w", encoding="utf-8") as report_file:
            json.dump(dossier.to_report(), report_file, indent=JSON_INDENT)
            report_file.write("\n")
    except (OSError, TypeError, ValueError) as error:
        print(f"[ERROR] Could not write the report to {output_path}: "
              f"{error}", file=sys.stderr)
        return False
    return True


def parse_arguments(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Define and parse the IntelBroker command-line arguments.

    Input: argv (list of str), the arguments to parse; None reads
           sys.argv[1:].
    Output: an argparse.Namespace with the target IP (ip), the
            optional JSON report path (output) and the verbosity
            flags (verbose, quiet).
    """
    parser = argparse.ArgumentParser(
        description="IntelBroker: automated threat intelligence on an IP.")
    parser.add_argument("ip", help="target IP address, e.g. 45.33.22.11")
    parser.add_argument("-o", "--output",
                        help="save the full dossier to this JSON file")
    verbosity_group = parser.add_mutually_exclusive_group()
    verbosity_group.add_argument("-v", "--verbose", action="store_true",
                                 help="show more details (timings)")
    verbosity_group.add_argument("-q", "--quiet", action="store_true",
                                 help="hide the status messages")
    return parser.parse_args(argv)


def silence_stdout() -> None:
    """Send stdout to /dev/null after its reader went away.

    Called when the output is piped to a command that stops reading
    early (e.g. "| head"), so Python exits without a BrokenPipeError
    traceback.

    Input: none.
    Output: none.
    """
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
    except (OSError, ValueError):
        pass


def main(argv=None) -> Optional[TargetDossier]:
    """Build and print the intelligence dossier of a target IP.

    Nmap and the APIs (VirusTotal, Shodan, AbuseIPDB) run in parallel;
    the results are stored in a TargetDossier, summarized on stdout,
    and saved as JSON when -o/--output is given.

    Status messages ("[+] Querying VirusTotal...", "[+] Nmap
    finished.", "[SUCCESS] Report generated.") are shown by default;
    -v adds timings, -q hides them.

    Input: argv, the command-line arguments: None reads sys.argv
           (./intel_broker.py <ip> [-o report.json] [-v | -q]); a list
           such as ["1.2.3.4", "-o", "report.json"] or a single IP
           string such as "1.2.3.4" can also be given.
    Output: the filled TargetDossier, or None if the run was
            interrupted or the report could not be saved.
    """
    if isinstance(argv, str):
        argv = [argv]
    arguments = parse_arguments(argv)
    utils.verbosity = NORMAL
    if arguments.verbose:
        utils.verbosity = VERBOSE
    elif arguments.quiet:
        utils.verbosity = QUIET
    start_time = time.perf_counter()
    try:
        dossier = build_dossier(arguments.ip)
    except KeyboardInterrupt:
        print("\n[ERROR] Interrupted by user.", file=sys.stderr)
        return None
    except BrokenPipeError:
        silence_stdout()
        return None
    try:
        dossier.print_summary()
        if arguments.output:
            if not save_report(dossier, arguments.output):
                return None
            log_status(f"[*] Report saved to {arguments.output}")
        log_status(f"[*] Total time: {time.perf_counter() - start_time:.2f}s",
                   VERBOSE)
        log_status("[SUCCESS] Report generated.")
    except BrokenPipeError:
        silence_stdout()
    return dossier


if __name__ == "__main__":
    sys.exit(0 if main() is not None else 1)
