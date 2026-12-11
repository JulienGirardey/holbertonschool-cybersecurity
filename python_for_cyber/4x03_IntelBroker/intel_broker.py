#!/usr/bin/env python3
"""IntelBroker: automated threat intelligence for an IP address.

This module queries threat intelligence APIs (a local mock of
VirusTotal, Shodan and AbuseIPDB on localhost:5000) and returns
their answers as Python dictionaries.
"""
import sys

import requests

API_BASE_URL = "http://localhost:5000"
REQUEST_TIMEOUT_SECONDS = 5
HTTP_OK = 200


def query_virustotal(ip: str) -> dict:
    """Ask the VirusTotal mock API for the reputation of an IP.

    Sends GET http://localhost:5000/virustotal/<ip>.

    Input: ip (str), the IP address to look up, e.g. "1.2.3.4".
    Output: the JSON answer as a dict, e.g.
            {"ip": "1.2.3.4", "reputation_score": 2, "malicious": False};
            an empty dict if the API is unreachable, does not answer
            with status 200, or sends invalid JSON.
    """
    url = f"{API_BASE_URL}/virustotal/{ip}"
    try:
        response = requests.get(url, timeout=REQUEST_TIMEOUT_SECONDS)
    except requests.exceptions.ConnectionError:
        print("[ERROR] Cannot reach the VirusTotal API "
              f"({API_BASE_URL}). Is mock_api.py running?",
              file=sys.stderr)
        return {}
    except requests.exceptions.RequestException as error:
        print(f"[ERROR] VirusTotal request failed: {error}", file=sys.stderr)
        return {}
    if response.status_code != HTTP_OK:
        print(f"[ERROR] VirusTotal answered with status "
              f"{response.status_code}.", file=sys.stderr)
        return {}
    try:
        payload = response.json()
    except ValueError:
        print("[ERROR] VirusTotal sent an invalid JSON answer.",
              file=sys.stderr)
        return {}
    if not isinstance(payload, dict):
        print("[ERROR] VirusTotal sent an unexpected JSON answer.",
              file=sys.stderr)
        return {}
    return payload


def main() -> int:
    """Query VirusTotal for the IP given on the command line.

    Input: sys.argv[1], the IP address to look up.
    Output: prints the answer dict; returns 0 on success, 1 on error.
    """
    if len(sys.argv) != 2:
        print("Usage: ./intel_broker.py <ip>", file=sys.stderr)
        return 1
    result = query_virustotal(sys.argv[1])
    print(result)
    return 0 if result else 1


if __name__ == "__main__":
    sys.exit(main())
