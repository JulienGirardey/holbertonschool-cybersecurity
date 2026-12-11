#!/usr/bin/env python3
"""IntelBroker scanner: the Nmap wrapper.

Runs "nmap -p 22,80 <ip> -oX -" with subprocess (blocking) or with
asyncio.create_subprocess_exec (non-blocking), and parses its XML
report with ElementTree (open ports and host status).
"""
import asyncio
import subprocess
import sys
import time
import xml.etree.ElementTree as ElementTree
from typing import List, Tuple

from utils import UNKNOWN_STATUS, VERBOSE, decode_output, log_status

NMAP_BINARY = "nmap"
NMAP_PORTS = "22,80"
NMAP_TIMEOUT_SECONDS = 300
COMMAND_NOT_FOUND = 127
OPEN_STATE = "open"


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
