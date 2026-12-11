#!/usr/bin/env python3
"""IntelBroker: automated threat intelligence for an IP address.

This module queries threat intelligence APIs (a local mock of
VirusTotal, Shodan and AbuseIPDB on localhost:5000) and returns
their answers as Python dictionaries.
"""
import subprocess
import sys
import xml.etree.ElementTree as ElementTree
from typing import List

import requests

API_BASE_URL = "http://localhost:5000"
REQUEST_TIMEOUT_SECONDS = 5
HTTP_OK = 200
NMAP_BINARY = "nmap"
NMAP_PORTS = "22,80"
NMAP_TIMEOUT_SECONDS = 300
COMMAND_NOT_FOUND = 127
OPEN_STATE = "open"


def query_api(api_name: str, ip: str) -> dict:
    """Send a GET request to one threat intelligence API of the mock.

    Sends GET http://localhost:5000/<api_name>/<ip>, checks that the
    status is 200 and decodes the JSON body.

    Input: api_name (str), the route of the API, e.g. "virustotal";
           ip (str), the IP address to look up.
    Output: the JSON answer as a dict; an empty dict if the API is
            unreachable, does not answer with status 200, or sends
            invalid JSON (a user-friendly [ERROR] line is printed).
    """
    url = f"{API_BASE_URL}/{api_name}/{ip}"
    try:
        response = requests.get(url, timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.exceptions.ConnectionError:
        print(f"[ERROR] Cannot reach the {api_name} API "
              f"({API_BASE_URL}). Is mock_api.py running?",
              file=sys.stderr)
        return {}
    except requests.exceptions.RequestException as error:
        print(f"[ERROR] {api_name} request failed: {error}", file=sys.stderr)
        return {}
    if response.status_code != HTTP_OK:
        print(f"[ERROR] {api_name} answered with status "
              f"{response.status_code}.", file=sys.stderr)
        return {}
    try:
        payload = response.json()
    except ValueError:
        print(f"[ERROR] {api_name} sent an invalid JSON answer.",
              file=sys.stderr)
        return {}
    if not isinstance(payload, dict):
        print(f"[ERROR] {api_name} sent an unexpected JSON answer.",
              file=sys.stderr)
        return {}
    return payload


def query_virustotal(ip: str) -> dict:
    """Ask the VirusTotal mock API for the reputation of an IP.

    Input: ip (str), the IP address to look up, e.g. "1.2.3.4".
    Output: the JSON answer as a dict, e.g.
            {"ip": "1.2.3.4", "reputation_score": 2, "malicious": False};
            an empty dict on error.
    """
    return query_api("virustotal", ip)


def query_abuseipdb(ip: str) -> dict:
    """Ask the AbuseIPDB mock API how often an IP was reported.

    Input: ip (str), the IP address to look up, e.g. "1.2.3.4".
    Output: the JSON answer as a dict, with the abuse_confidence_score
            (0-100) and the number of reports, e.g.
            {"ip": "1.2.3.4", "abuse_confidence_score": 42, "reports": 5};
            an empty dict on error.
    """
    return query_api("abuseipdb", ip)


class NmapError(subprocess.CalledProcessError, RuntimeError):
    """Raised when the nmap command cannot run or ends with an error.

    It is both a subprocess.CalledProcessError (it keeps returncode,
    cmd and stderr) and a RuntimeError.
    """

    def __str__(self) -> str:
        """Return a readable message with the return code and stderr.

        Input: none.
        Output: the error message (str).
        """
        details = (self.stderr or "").strip()
        message = f"nmap failed with return code {self.returncode}"
        return f"{message}: {details}" if details else message


def build_nmap_command(ip: str) -> List[str]:
    """Build the nmap command line for a target.

    The command is a list (no shell), so the target cannot inject
    extra shell commands.

    Input: ip (str), the IP address or hostname to scan.
    Output: ["nmap", "-p", "22,80", <ip>, "-oX", "-"]; "-oX -" writes
            the XML report to stdout.
    Raises: ValueError if the target is empty or starts with "-"
            (it would be read by nmap as an option).
    """
    target = ip.strip() if isinstance(ip, str) else ""
    if not target or target.startswith("-"):
        raise ValueError(f"invalid nmap target '{ip}'")
    return [NMAP_BINARY, "-p", NMAP_PORTS, target, "-oX", "-"]


def run_nmap(ip: str) -> str:
    """Run nmap on ports 22 and 80 of a target and return its XML.

    Executes: nmap -p 22,80 <ip> -oX -

    Input: ip (str), the IP address or hostname to scan.
    Output: the raw XML report (str) printed by nmap on stdout.
    Raises: NmapError if nmap is missing, times out, or exits with a
            non-zero return code; ValueError if the target is invalid.
    """
    command = build_nmap_command(ip)
    try:
        completed = subprocess.run(command, capture_output=True, text=True,
                                   timeout=NMAP_TIMEOUT_SECONDS)
    except FileNotFoundError:
        raise NmapError(COMMAND_NOT_FOUND, command,
                        stderr="nmap is not installed") from None
    except subprocess.TimeoutExpired:
        raise NmapError(-1, command, stderr="nmap timed out") from None
    if completed.returncode != 0:
        raise NmapError(completed.returncode, command,
                        output=completed.stdout, stderr=completed.stderr)
    xml_output = completed.stdout
    if isinstance(xml_output, bytes):
        xml_output = xml_output.decode("utf-8", errors="replace")
    return xml_output


def parse_nmap_xml(xml_data: str) -> list:
    """Extract the open ports from an nmap XML report.

    Walks every host/ports/port element, reads its "portid" attribute
    and the "state" attribute of its <state> child, and keeps the
    ports whose state is "open".

    Input: xml_data (str), the XML printed by "nmap ... -oX -".
    Output: list of open port numbers (int) in report order,
            e.g. [22, 80]; an empty list if the XML is empty or
            invalid (a user-friendly [ERROR] line is printed).
    """
    try:
        root = ElementTree.fromstring(xml_data)
    except (ElementTree.ParseError, TypeError, ValueError):
        print("[ERROR] Invalid nmap XML output.", file=sys.stderr)
        return []
    port_elements = (root.findall("host/ports/port")
                     or root.findall("ports/port"))
    open_ports = []
    for port_element in port_elements:
        state_element = port_element.find("state")
        if state_element is None:
            continue
        if state_element.get("state") != OPEN_STATE:
            continue
        try:
            open_ports.append(int(port_element.get("portid", "")))
        except ValueError:
            continue
    return open_ports


def main() -> int:
    """Query the threat intelligence APIs for the IP on the command line.

    Input: sys.argv[1], the IP address to look up.
    Output: prints one answer dict per API; returns 0 if every API
            answered, 1 otherwise.
    """
    if len(sys.argv) != 2:
        print("Usage: ./intel_broker.py <ip>", file=sys.stderr)
        return 1
    results = [query_virustotal(sys.argv[1]), query_abuseipdb(sys.argv[1])]
    for result in results:
        print(result)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
