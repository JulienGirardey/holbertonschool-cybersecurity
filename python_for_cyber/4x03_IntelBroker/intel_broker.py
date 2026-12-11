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
