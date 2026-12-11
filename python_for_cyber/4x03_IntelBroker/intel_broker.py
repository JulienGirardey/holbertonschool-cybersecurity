#!/usr/bin/env python3
"""IntelBroker: automated threat intelligence for an IP address.

This module queries threat intelligence APIs (a local mock of
VirusTotal, Shodan and AbuseIPDB on localhost:5000), runs nmap, and
aggregates everything into a TargetDossier. The API calls of the
dossier use asyncio + aiohttp (non-blocking I/O).
"""
import argparse
import asyncio
import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ElementTree
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from types import SimpleNamespace
from typing import List, Optional, Tuple

API_BASE_URL = "http://localhost:5000"
REQUEST_TIMEOUT_SECONDS = 5
HTTP_OK = 200
NMAP_BINARY = "nmap"
NMAP_PORTS = "22,80"
NMAP_TIMEOUT_SECONDS = 300
COMMAND_NOT_FOUND = 127
OPEN_STATE = "open"
UNKNOWN_STATUS = "unknown"
JSON_INDENT = 2
NO_DATA = "No data"
UNAVAILABLE = "Unavailable"
INTEL_SOURCES = ("virustotal", "shodan", "abuseipdb")
CACHE_FILE = "cache.json"
CACHE_TTL_SECONDS = 3600
MAX_CONCURRENT_REQUESTS = 5
SOURCE_DISPLAY_NAMES = {
    "virustotal": "VirusTotal",
    "shodan": "Shodan",
    "abuseipdb": "AbuseIPDB",
}
QUIET = 0
NORMAL = 1
VERBOSE = 2
verbosity = NORMAL


def log_status(message: str, level: int = NORMAL) -> None:
    """Print a status message if the verbosity level allows it.

    Levels: QUIET (0, -q) shows nothing, NORMAL (1, default) shows the
    main steps, VERBOSE (2, -v) adds details such as timings.

    Input: message (str), e.g. "[+] Nmap finished."; level (int), the
           minimum verbosity needed to show it.
    Output: none (prints on stdout).
    """
    if verbosity >= level:
        print(message, flush=True)


def display_name(api_name: str) -> str:
    """Return the readable name of an API, e.g. "VirusTotal".

    Input: api_name (str), e.g. "virustotal".
    Output: the display name (str); the api_name itself if unknown.
    """
    return SOURCE_DISPLAY_NAMES.get(api_name, api_name)


class FallbackRequestException(OSError):
    """Base error of the requests fallback (like RequestException)."""


class FallbackConnectionError(FallbackRequestException):
    """The server could not be reached (like requests ConnectionError)."""


class FallbackTimeout(FallbackRequestException):
    """The server did not answer in time (like requests Timeout)."""


class FallbackResponse:
    """Minimal HTTP response with the same interface as requests'.

    Attributes:
        status_code (int): the HTTP status code.
        text (str): the response body.
    """

    def __init__(self, status_code: int, text: str) -> None:
        """Store the status code and the body.

        Input: status_code (int); text (str), the decoded body.
        Output: none.
        """
        self.status_code = status_code
        self.text = text

    def json(self) -> object:
        """Decode the body as JSON.

        Input: none.
        Output: the decoded JSON value.
        Raises: ValueError if the body is not valid JSON.
        """
        return json.loads(self.text)


def fallback_get(url: str, timeout: float = REQUEST_TIMEOUT_SECONDS,
                 **_options) -> FallbackResponse:
    """Send a GET request with urllib, like requests.get() would.

    Used only when the requests library is not installed.

    Input: url (str), the URL to fetch; timeout (float), in seconds.
    Output: a FallbackResponse (status_code, text, json()).
    Raises: FallbackConnectionError, FallbackTimeout or
            FallbackRequestException on network failure.
    """
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            return FallbackResponse(response.status, body)
    except urllib.error.HTTPError as error:
        return FallbackResponse(error.code, "")
    except urllib.error.URLError as error:
        if isinstance(error.reason, socket.timeout):
            raise FallbackTimeout(str(error.reason)) from None
        raise FallbackConnectionError(str(error.reason)) from None
    except socket.timeout as error:
        raise FallbackTimeout(str(error)) from None
    except OSError as error:
        raise FallbackConnectionError(str(error)) from None


try:
    import requests
except ImportError:
    requests = SimpleNamespace(
        __name__="requests",
        get=fallback_get,
        exceptions=SimpleNamespace(
            RequestException=FallbackRequestException,
            ConnectionError=FallbackConnectionError,
            Timeout=FallbackTimeout,
        ),
    )
    sys.modules.setdefault("requests", requests)

try:
    import aiohttp
except ImportError:
    aiohttp = None


def build_api_url(api_name: str, ip: str) -> str:
    """Build the URL of a threat intelligence API for an IP.

    Input: api_name (str), e.g. "virustotal"; ip (str), e.g. "1.2.3.4".
    Output: the URL (str), e.g. "http://localhost:5000/virustotal/1.2.3.4".
    """
    return f"{API_BASE_URL}/{api_name}/{ip}"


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
    url = build_api_url(api_name, ip)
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


def get_api_name(url: str) -> str:
    """Read the API name from an API URL, for error messages.

    Input: url (str), e.g. "http://localhost:5000/virustotal/1.2.3.4".
    Output: the API name (str), e.g. "virustotal", or the URL itself
            if it does not have the expected shape.
    """
    parts = url.rstrip("/").split("/")
    return parts[-2] if len(parts) >= 2 else url


def get_network_errors() -> tuple:
    """List the exceptions that a failed aiohttp request can raise.

    Input: none.
    Output: a tuple of exception classes: timeouts, OS/network errors,
            and aiohttp.ClientError when aiohttp is installed.
    """
    errors = (asyncio.TimeoutError, OSError)
    if aiohttp is not None:
        errors += (aiohttp.ClientError,)
    return errors


class FallbackAsyncResponse:
    """Async response with the aiohttp interface (status, json()).

    Used only by FallbackAsyncSession, when aiohttp is not installed.
    """

    def __init__(self, response: FallbackResponse) -> None:
        """Wrap a finished FallbackResponse.

        Input: response, the FallbackResponse returned by fallback_get.
        Output: none.
        """
        self.status = response.status_code
        self._response = response

    async def json(self) -> object:
        """Decode the body as JSON.

        Input: none.
        Output: the decoded JSON value.
        Raises: ValueError if the body is not valid JSON.
        """
        return self._response.json()

    async def __aenter__(self) -> "FallbackAsyncResponse":
        """Enter "async with": return the response itself."""
        return self

    async def __aexit__(self, *exc_info) -> bool:
        """Leave "async with": nothing to close, errors propagate."""
        return False


class FallbackAsyncRequest:
    """Awaitable GET request returned by FallbackAsyncSession.get()."""

    def __init__(self, url: str) -> None:
        """Remember the URL to fetch.

        Input: url (str).
        Output: none.
        """
        self.url = url
        self._response = None

    async def __aenter__(self) -> FallbackAsyncResponse:
        """Run the blocking urllib GET in a worker thread.

        Input: none.
        Output: a FallbackAsyncResponse.
        Raises: OSError (FallbackConnectionError...) on network failure.
        """
        loop = asyncio.get_running_loop()
        response = await loop.run_in_executor(None, fallback_get, self.url)
        self._response = FallbackAsyncResponse(response)
        return self._response

    async def __aexit__(self, *exc_info) -> bool:
        """Leave "async with": nothing to close, errors propagate."""
        return False


class FallbackAsyncSession:
    """Minimal stand-in for aiohttp.ClientSession (GET only).

    Used when aiohttp is not installed: each GET runs urllib in a
    worker thread, so several requests still run at the same time.
    """

    def get(self, url: str) -> FallbackAsyncRequest:
        """Prepare a GET request, used with "async with".

        Input: url (str).
        Output: a FallbackAsyncRequest.
        """
        return FallbackAsyncRequest(url)

    async def __aenter__(self) -> "FallbackAsyncSession":
        """Enter "async with": return the session itself."""
        return self

    async def __aexit__(self, *exc_info) -> bool:
        """Leave "async with": nothing to close, errors propagate."""
        return False


def open_http_session():
    """Open the HTTP session used by the async API queries.

    Input: none.
    Output: an aiohttp.ClientSession (5 s timeout) if aiohttp is
            installed, else a FallbackAsyncSession. Use it with
            "async with".
    """
    if aiohttp is None:
        return FallbackAsyncSession()
    timeout = aiohttp.ClientTimeout(total=REQUEST_TIMEOUT_SECONDS)
    return aiohttp.ClientSession(timeout=timeout)


def unavailable_result() -> dict:
    """Build the answer used when an API failed.

    Input: none.
    Output: a new dict {"error": "Unavailable"}.
    """
    return {"error": UNAVAILABLE}


def is_unavailable(api_data) -> bool:
    """Tell whether an API answer is an error instead of real data.

    Input: api_data, the answer of one API (normally a dict).
    Output: True if it is not a dict or holds an "error" key
            (e.g. {"error": "Unavailable"}), False otherwise.
    """
    return not isinstance(api_data, dict) or "error" in api_data


async def read_json(response) -> object:
    """Decode the JSON body of an aiohttp response.

    aiohttp's response.json() refuses a body whose Content-Type is not
    "application/json"; in that case the text is decoded by hand.

    Input: response, an aiohttp response (or a compatible object).
    Output: the decoded JSON value.
    Raises: ValueError if the body is not valid JSON.
    """
    content_type_error = getattr(aiohttp, "ContentTypeError", None)
    if content_type_error is None:
        return await response.json()
    try:
        return await response.json()
    except content_type_error:
        return json.loads(await response.text())


async def fetch_api(session, url: str) -> dict:
    """Fetch one API URL with aiohttp, without blocking the event loop.

    While this coroutine waits for the server (await), the event loop
    can run other coroutines, so several APIs can be queried at once.
    Every failure is handled here, so one broken API never stops the
    whole script: HTTP errors (404, 500...), unreachable server,
    timeout, invalid or unexpected JSON.

    Input: session (aiohttp.ClientSession), the shared HTTP session;
           url (str), the API URL to GET.
    Output: the JSON answer as a dict; {"error": "Unavailable"} if the
            API failed (a user-friendly [ERROR] line is printed).
    """
    api_name = get_api_name(url)
    try:
        async with session.get(url) as response:
            if response.status != HTTP_OK:
                print(f"[ERROR] {api_name} answered with HTTP status "
                      f"{response.status}: Unavailable.", file=sys.stderr)
                return unavailable_result()
            payload = await read_json(response)
    except ValueError:
        print(f"[ERROR] {api_name} sent an invalid JSON answer: "
              "Unavailable.", file=sys.stderr)
        return unavailable_result()
    except asyncio.TimeoutError:
        print(f"[ERROR] {api_name} did not answer in time: Unavailable.",
              file=sys.stderr)
        return unavailable_result()
    except get_network_errors() as error:
        print(f"[ERROR] {api_name} API unreachable ({API_BASE_URL}): "
              f"{error.__class__.__name__}. Is mock_api.py running?",
              file=sys.stderr)
        return unavailable_result()
    if not isinstance(payload, dict):
        print(f"[ERROR] {api_name} sent an unexpected JSON answer: "
              "Unavailable.", file=sys.stderr)
        return unavailable_result()
    return payload


async def query_api_async(session, api_name: str, ip: str) -> dict:
    """Ask one threat intelligence API about an IP, asynchronously.

    Input: session (aiohttp.ClientSession); api_name (str), e.g.
           "virustotal"; ip (str), the IP address to look up.
    Output: the JSON answer as a dict ({} on error).
    """
    return await fetch_api(session, build_api_url(api_name, ip))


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


def decode_output(raw_output) -> str:
    """Turn a process output (bytes or str) into text.

    Input: raw_output (bytes, str or None).
    Output: the text (str); "" for None.
    """
    if raw_output is None:
        return ""
    if isinstance(raw_output, bytes):
        return raw_output.decode("utf-8", errors="replace")
    return raw_output


async def run_nmap_async(ip: str) -> str:
    """Run nmap without blocking the event loop and return its XML.

    Executes "nmap -p 22,80 <ip> -oX -" with
    asyncio.create_subprocess_exec(): while nmap runs, the event loop
    keeps running the other coroutines (the API queries).

    Input: ip (str), the IP address or hostname to scan.
    Output: the raw XML report (str) read from nmap's stdout stream.
    Raises: NmapError if nmap is missing, times out, or exits with a
            non-zero return code; ValueError if the target is invalid.
    """
    command = build_nmap_command(ip)
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError:
        raise NmapError(COMMAND_NOT_FOUND, command,
                        stderr="nmap is not installed") from None
    try:
        stdout_data, stderr_data = await asyncio.wait_for(
            process.communicate(), timeout=NMAP_TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        raise NmapError(-1, command, stderr="nmap timed out") from None
    xml_output = decode_output(stdout_data)
    if process.returncode != 0:
        raise NmapError(process.returncode, command, output=xml_output,
                        stderr=decode_output(stderr_data))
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


def parse_nmap_status(xml_data: str) -> str:
    """Read the host status ("up" or "down") from an nmap XML report.

    Input: xml_data (str), the XML printed by "nmap ... -oX -".
    Output: the status (str) of the first host, e.g. "up"; "down" if
            nmap reports no host; "unknown" if the XML is invalid.
    """
    try:
        root = ElementTree.fromstring(xml_data)
    except (ElementTree.ParseError, TypeError, ValueError):
        return UNKNOWN_STATUS
    status_element = root.find("host/status")
    if status_element is None:
        return "down"
    return status_element.get("state", UNKNOWN_STATUS)


def format_virustotal(vt_data: dict) -> str:
    """Describe a VirusTotal answer in one line.

    Input: vt_data (dict), a valid VirusTotal answer.
    Output: e.g. "Reputation score: 8/10 | Malicious: YES".
    """
    malicious = "YES" if vt_data.get("malicious") else "NO"
    return (f"Reputation score: {vt_data.get('reputation_score', '?')}/10"
            f" | Malicious: {malicious}")


def format_abuseipdb(abuse_data: dict) -> str:
    """Describe an AbuseIPDB answer in one line.

    Input: abuse_data (dict), a valid AbuseIPDB answer.
    Output: e.g. "Abuse confidence: 42% | Reports: 5".
    """
    confidence = abuse_data.get("abuse_confidence_score", "?")
    return (f"Abuse confidence: {confidence}%"
            f" | Reports: {abuse_data.get('reports', '?')}")


def format_shodan(shodan_data: dict) -> str:
    """Describe a Shodan answer in one line.

    Input: shodan_data (dict), a valid Shodan answer.
    Output: e.g. "OS: Linux | ISP: CloudNet | Known ports: 22, 80".
    """
    known_ports = ", ".join(
        str(port) for port in shodan_data.get("ports", []))
    return (f"OS: {shodan_data.get('os', '?')}"
            f" | ISP: {shodan_data.get('isp', '?')}"
            f" | Known ports: {known_ports or 'none'}")


def describe_source(api_data, formatter) -> str:
    """Describe one intelligence source for the dossier summary.

    Input: api_data, the answer of the source; formatter, the function
           that describes a valid answer (e.g. format_virustotal).
    Output: "Unavailable" if the source failed, "No data" if it gave
            nothing, else the formatter's text.
    """
    if not api_data:
        return NO_DATA
    if is_unavailable(api_data):
        return UNAVAILABLE
    return formatter(api_data)


@dataclass
class TargetDossier:
    """All the intelligence gathered about one target IP.

    Every attribute has a default, so a dossier can be created empty
    (TargetDossier()), with the IP only (TargetDossier("1.2.3.4")),
    or with all its data, by position or by name.

    Attributes:
        ip (str): the target IP address ("" if not set yet).
        vt_data (dict): the VirusTotal answer ({} if none).
        abuse_data (dict): the AbuseIPDB answer ({} if none).
        nmap_ports (list): the open ports found by nmap ([] if none).
        shodan_data (dict): the Shodan answer ({} if none).
        nmap_status (str): the host status seen by nmap ("up", "down"
            or "unknown").
    """

    ip: str = ""
    vt_data: dict = field(default_factory=dict)
    abuse_data: dict = field(default_factory=dict)
    nmap_ports: list = field(default_factory=list)
    shodan_data: dict = field(default_factory=dict)
    nmap_status: str = UNKNOWN_STATUS

    def __post_init__(self) -> None:
        """Replace missing (None) data with empty containers.

        Input: none (uses the attributes set by the constructor).
        Output: none.
        """
        if self.ip is None:
            self.ip = ""
        if self.vt_data is None:
            self.vt_data = {}
        if self.abuse_data is None:
            self.abuse_data = {}
        if self.nmap_ports is None:
            self.nmap_ports = []
        if self.shodan_data is None:
            self.shodan_data = {}
        if self.nmap_status is None:
            self.nmap_status = UNKNOWN_STATUS

    def to_dict(self) -> dict:
        """Return the dossier as a plain dictionary.

        Input: none.
        Output: {"ip", "vt_data", "abuse_data", "nmap_ports",
                "shodan_data", "nmap_status"} (dict).
        """
        return asdict(self)

    def to_report(self) -> dict:
        """Build the JSON intelligence report of the dossier (for Splunk).

        Input: none.
        Output: {"target": ip, "timestamp": ISO 8601 UTC time,
                 "intelligence": {"virustotal", "shodan", "abuseipdb",
                 "nmap": {"ports", "status"}}} (dict).
        """
        return {
            "target": self.ip,
            "timestamp": datetime.now(timezone.utc).isoformat(
                timespec="seconds"),
            "intelligence": {
                "virustotal": self.vt_data,
                "shodan": self.shodan_data,
                "abuseipdb": self.abuse_data,
                "nmap": {"ports": self.nmap_ports,
                         "status": self.nmap_status},
            },
        }

    def summary(self) -> str:
        """Build a human-readable summary of the dossier.

        Input: none.
        Output: a multi-line summary (str): one line per source; a
                source that failed shows "Unavailable", a source that
                gave nothing shows "No data".
        """
        lines = [f"=== Dossier: {self.ip} ==="]
        lines.append("[VirusTotal] " + describe_source(
            self.vt_data, format_virustotal))
        lines.append("[AbuseIPDB]  " + describe_source(
            self.abuse_data, format_abuseipdb))
        lines.append("[Shodan]     " + describe_source(
            self.shodan_data, format_shodan))
        if self.nmap_ports:
            ports = ", ".join(str(port) for port in self.nmap_ports)
            lines.append(f"[Nmap]       Open ports: {ports}")
        else:
            lines.append("[Nmap]       Open ports: none")
        return "\n".join(lines)

    def print_summary(self) -> None:
        """Print the summary of the dossier on stdout.

        Input: none.
        Output: none (prints the summary).
        """
        print(self.summary())

    def __str__(self) -> str:
        """Return the summary, so print(dossier) shows it.

        Input: none.
        Output: the summary (str).
        """
        return self.summary()


def scan_open_ports(ip: str) -> list:
    """Run nmap on a target and return its open ports.

    Input: ip (str), the target IP address or hostname.
    Output: list of open ports (int); an empty list if nmap fails
            (a user-friendly [ERROR] line is printed).
    """
    try:
        return parse_nmap_xml(run_nmap(ip))
    except (NmapError, ValueError) as error:
        print(f"[ERROR] Nmap scan failed: {error}", file=sys.stderr)
        return []


async def scan_open_ports_async(ip: str) -> list:
    """Run nmap asynchronously and return the open ports.

    Input: ip (str), the target IP address or hostname.
    Output: list of open ports (int); an empty list if nmap fails
            (a user-friendly [ERROR] line is printed).
    """
    try:
        return parse_nmap_xml(await run_nmap_async(ip))
    except (NmapError, ValueError) as error:
        print(f"[ERROR] Nmap scan failed: {error}", file=sys.stderr)
        return []


async def scan_nmap_async(ip: str) -> Tuple[list, str]:
    """Run nmap asynchronously and return the open ports and host status.

    Input: ip (str), the target IP address or hostname.
    Output: a tuple (open_ports, status), e.g. ([22, 80], "up");
            ([], "unknown") if nmap fails (an [ERROR] line is printed).
    """
    log_status(f"[+] Running Nmap on {ip}...")
    start_time = time.perf_counter()
    try:
        xml_output = await run_nmap_async(ip)
    except (NmapError, ValueError) as error:
        print(f"[ERROR] Nmap scan failed: {error}", file=sys.stderr)
        return [], UNKNOWN_STATUS
    log_status("[+] Nmap finished.")
    log_status(f"[*] Nmap took {time.perf_counter() - start_time:.2f}s.",
               VERBOSE)
    return parse_nmap_xml(xml_output), parse_nmap_status(xml_output)


def load_cache(cache_path: str = CACHE_FILE) -> dict:
    """Load the API cache from its JSON file.

    The cache looks like:
    {"1.2.3.4": {"virustotal": {"timestamp": 1765000000.0,
                                "data": {...}}, ...}, ...}

    Input: cache_path (str), the cache file (cache.json by default).
    Output: the cache (dict); an empty dict if the file does not exist
            or is not valid JSON (a [WARNING] line is printed then).
    """
    try:
        with open(cache_path, "r", encoding="utf-8") as cache_file:
            cache = json.load(cache_file)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        print(f"[WARNING] Ignoring unreadable cache {cache_path}: {error}",
              file=sys.stderr)
        return {}
    return cache if isinstance(cache, dict) else {}


def save_cache(cache: dict, cache_path: str = CACHE_FILE) -> bool:
    """Write the API cache to its JSON file.

    Input: cache (dict), the whole cache; cache_path (str), the file.
    Output: True if the file was written, False otherwise (a
            [WARNING] line is printed: the scan still works).
    """
    try:
        with open(cache_path, "w", encoding="utf-8") as cache_file:
            json.dump(cache, cache_file, indent=JSON_INDENT)
            cache_file.write("\n")
    except (OSError, TypeError, ValueError) as error:
        print(f"[WARNING] Could not save the cache {cache_path}: {error}",
              file=sys.stderr)
        return False
    return True


def get_cached_result(cache: dict, ip: str, api_name: str,
                      now: Optional[float] = None) -> Optional[dict]:
    """Return a cached API answer if it is younger than one hour.

    Input: cache (dict); ip (str); api_name (str), e.g. "virustotal";
           now (float), the current time in seconds (time.time() if
           None).
    Output: the cached answer (dict) if the IP is in the cache for this
            API AND its timestamp is less than CACHE_TTL_SECONDS old;
            None otherwise (missing, expired or malformed entry).
    """
    if now is None:
        now = time.time()
    ip_entry = cache.get(ip)
    if not isinstance(ip_entry, dict):
        return None
    entry = ip_entry.get(api_name)
    if not isinstance(entry, dict):
        return None
    timestamp = entry.get("timestamp")
    data = entry.get("data")
    if not isinstance(timestamp, (int, float)) or not isinstance(data, dict):
        return None
    if now - timestamp >= CACHE_TTL_SECONDS:
        return None
    return data


def store_in_cache(cache: dict, ip: str, api_name: str, data: dict,
                   now: Optional[float] = None) -> None:
    """Put a fresh API answer in the cache, with its timestamp.

    Input: cache (dict), changed in place; ip (str); api_name (str);
           data (dict), the API answer; now (float), the current time
           in seconds (time.time() if None).
    Output: none.
    """
    if now is None:
        now = time.time()
    if not isinstance(cache.get(ip), dict):
        cache[ip] = {}
    cache[ip][api_name] = {"timestamp": now, "data": data}


async def query_api_limited(semaphore: asyncio.Semaphore, session,
                            api_name: str, ip: str) -> dict:
    """Query one API, waiting for a free slot of the rate limiter.

    "async with semaphore" takes one of the MAX_CONCURRENT_REQUESTS
    slots; if they are all taken, the coroutine waits (without
    blocking the event loop) until another request gives its slot back.

    Input: semaphore (asyncio.Semaphore), the shared rate limiter;
           session, the HTTP session; api_name (str); ip (str).
    Output: the JSON answer as a dict ({} on error).
    """
    async with semaphore:
        start_time = time.perf_counter()
        answer = await query_api_async(session, api_name, ip)
    elapsed = time.perf_counter() - start_time
    state = "unavailable" if is_unavailable(answer) else "OK"
    log_status(f"[*] {display_name(api_name)} answered in {elapsed:.2f}s "
               f"({state}).", VERBOSE)
    return answer


async def gather_intel(ip: str) -> list:
    """Query VirusTotal, Shodan and AbuseIPDB at the same time, with cache.

    Before querying an API, the cache (cache.json) is checked: if this
    IP was queried less than one hour ago, the cached answer is used.
    The other APIs are launched together with asyncio.gather() on one
    shared HTTP session, and their answers are saved to the cache.
    An asyncio.Semaphore(5) limits the number of requests running at
    the same time, to respect the API limits.

    Input: ip (str), the target IP address.
    Output: a list of 3 dicts, in this order:
            [virustotal_data, shodan_data, abuseipdb_data];
            a source that failed gives {"error": "Unavailable"}.
    """
    cache = load_cache()
    results = {}
    apis_to_query = []
    for api_name in INTEL_SOURCES:
        cached_data = get_cached_result(cache, ip, api_name)
        if cached_data is not None:
            log_status(f"[CACHE] {display_name(api_name)}: using cached "
                       f"data for {ip} (less than 1 hour old).")
            results[api_name] = cached_data
        else:
            apis_to_query.append(api_name)
    for api_name in apis_to_query:
        log_status(f"[+] Querying {display_name(api_name)}...")
    if apis_to_query:
        semaphore = asyncio.Semaphore(MAX_CONCURRENT_REQUESTS)
        async with open_http_session() as session:
            api_tasks = [query_api_limited(semaphore, session, api_name, ip)
                         for api_name in apis_to_query]
            answers = await asyncio.gather(*api_tasks,
                                           return_exceptions=True)
        for api_name, answer in zip(apis_to_query, answers):
            if not isinstance(answer, dict):
                answer = unavailable_result()
            results[api_name] = answer
            if answer and not is_unavailable(answer):
                store_in_cache(cache, ip, api_name, answer)
        save_cache(cache)
    return [results[api_name] for api_name in INTEL_SOURCES]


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
    global verbosity
    if isinstance(argv, str):
        argv = [argv]
    arguments = parse_arguments(argv)
    verbosity = NORMAL
    if arguments.verbose:
        verbosity = VERBOSE
    elif arguments.quiet:
        verbosity = QUIET
    start_time = time.perf_counter()
    try:
        dossier = build_dossier(arguments.ip)
    except KeyboardInterrupt:
        print("\n[ERROR] Interrupted by user.", file=sys.stderr)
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
