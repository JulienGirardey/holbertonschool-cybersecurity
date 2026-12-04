#!/usr/bin/env python3
"""NetProbe: a lightweight TCP port scanner with banner grabbing.

This module is the entry point of the NetProbe tool. It scans a target
IP address for open ports using only the standard ``socket`` library.
"""
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

VERSION = "1.0"
CONNECT_TIMEOUT_SECONDS = 1.0
SWEEP_PORT = 80
FIRST_HOST = 1
LAST_HOST = 254
BANNER_TIMEOUT_SECONDS = 2.0
BANNER_BUFFER_SIZE = 1024
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
UNKNOWN_SERVICE = "Unknown"
MIN_PORT = 1
MAX_PORT = 65535
MAX_THREADS = 50
COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
}
VULNERABLE_SIGNATURES = [
    "vsftpd 2.3.4",
    "Apache 2.2.8",
    "OpenSSH 7.2p1",
    "ProFTPD 1.3.3c",
    "UnrealIRCd 3.2.8.1",
]
VULNERABLE_TAG = "[VULNERABLE]"


def check_port(ip: str, port: int) -> bool:
    """Check whether a TCP port is open on a target host.

    A port is considered open when the TCP three-way handshake
    completes, i.e. when ``connect()`` succeeds.

    Input: ip (str) is the target IP address or hostname,
           port (int) is the TCP port number to test (1-65535).
    Output: True if the connection succeeds, False if it is refused,
            times out, or fails for any other network reason.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_socket:
            tcp_socket.settimeout(CONNECT_TIMEOUT_SECONDS)
            tcp_socket.connect((ip, port))
            return True
    except (socket.timeout, ConnectionRefusedError):
        return False
    except (OSError, OverflowError, TypeError):
        return False


def receive_data(tcp_socket: socket.socket) -> bytes:
    """Read up to BANNER_BUFFER_SIZE bytes from a connected socket.

    Input: tcp_socket, an already connected TCP socket with a timeout.
    Output: the bytes received, or b"" on timeout or closed connection.
    """
    try:
        return tcp_socket.recv(BANNER_BUFFER_SIZE)
    except (socket.timeout, OSError):
        return b""


def parse_banner(raw_data: bytes) -> str:
    """Turn raw bytes received from a service into a readable banner.

    For an HTTP response, the value of the "Server" header is returned
    when present. Otherwise the first non-empty line is returned.

    Input: raw_data (bytes) received from the service.
    Output: the banner (str) without newlines, or "Unknown" if empty.
    """
    text = raw_data.decode("utf-8", errors="ignore")
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines:
        return UNKNOWN_SERVICE
    if lines[0].startswith("HTTP/"):
        for line in lines[1:]:
            header_name, _, header_value = line.partition(":")
            if header_name.strip().lower() == "server" and header_value:
                return header_value.strip()
    return lines[0]


def get_banner(ip: str, port: int) -> str:
    """Grab the banner of the service listening on a TCP port.

    The function sends a generic HTTP HEAD probe, then reads the
    answer. Services that talk first (SSH, FTP, SMTP) have already
    sent their banner, so recv() returns it; HTTP servers answer
    the probe.

    Input: ip (str) is the target IP address or hostname,
           port (int) is the open TCP port to probe.
    Output: the service banner (str) stripped of newlines,
            or "Unknown" if no banner could be read.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_socket:
            tcp_socket.settimeout(BANNER_TIMEOUT_SECONDS)
            tcp_socket.connect((ip, port))
            tcp_socket.sendall(HTTP_PROBE)
            raw_data = receive_data(tcp_socket)
            return parse_banner(raw_data)
    except (socket.timeout, ConnectionRefusedError):
        return UNKNOWN_SERVICE
    except (OSError, OverflowError, TypeError):
        return UNKNOWN_SERVICE


def guess_service(port: int) -> str:
    """Guess the service name from a well-known port number.

    This is unreliable (any service can listen on any port) and is
    only used when the service sent no banner.

    Input: port (int), the TCP port number.
    Output: the common service name (str), e.g. "HTTP" for 80,
            or "Unknown" if the port is not in COMMON_PORTS.
    """
    return COMMON_PORTS.get(port, UNKNOWN_SERVICE)


def get_service_info(ip: str, port: int) -> str:
    """Identify the service on an open port, by banner or by guess.

    Input: ip (str) is the target IP address or hostname,
           port (int) is the open TCP port.
    Output: the banner (str) if the service sent one; otherwise the
            guessed name followed by " (Guessed)", e.g. "HTTP (Guessed)";
            "Unknown" if neither works.
    """
    banner = get_banner(ip, port)
    if banner and banner != UNKNOWN_SERVICE:
        return banner
    guessed_name = guess_service(port)
    if guessed_name == UNKNOWN_SERVICE:
        return UNKNOWN_SERVICE
    return f"{guessed_name} (Guessed)"


def normalize_banner_text(text: str) -> str:
    """Normalize a banner or signature so they can be compared.

    Lowercases the text and turns "/" and "_" into spaces, so that
    "Apache/2.2.8" and "OpenSSH_7.2p1" match "Apache 2.2.8" and
    "OpenSSH 7.2p1".

    Input: text (str), a banner or a signature.
    Output: the normalized text (str).
    """
    return text.lower().replace("/", " ").replace("_", " ")


def check_vulnerability(banner: str) -> str:
    """Flag a banner that matches a known vulnerable version.

    Input: banner (str), the service banner grabbed from a port.
    Output: "[VULNERABLE]" if the banner contains one of the
            VULNERABLE_SIGNATURES (case-insensitive), "" otherwise.
    """
    if not isinstance(banner, str):
        return ""
    normalized_banner = normalize_banner_text(banner)
    for signature in VULNERABLE_SIGNATURES:
        if normalize_banner_text(signature) in normalized_banner:
            return VULNERABLE_TAG
    return ""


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


def is_valid_port_range(start_port: int, end_port: int) -> bool:
    """Check that a port range is made of valid, ordered port numbers.

    Input: start_port (int) and end_port (int), the range bounds.
    Output: True if MIN_PORT <= start_port <= end_port <= MAX_PORT.
    """
    if not isinstance(start_port, int) or not isinstance(end_port, int):
        return False
    return MIN_PORT <= start_port <= end_port <= MAX_PORT


def scan_single_port(ip: str, port: int) -> Optional[dict]:
    """Scan one TCP port and grab its banner if it is open.

    This is the unit of work submitted to the thread pool.

    Input: ip (str) is the target IP address or hostname,
           port (int) is the TCP port to scan.
    Output: {"port": int, "service": str} if the port is open,
            None if it is closed or filtered.
    """
    if not check_port(ip, port):
        return None
    return {"port": port, "service": get_service_info(ip, port)}


def scan_ports(ip: str, start_port: int, end_port: int) -> list:
    """Scan a range of TCP ports in parallel and grab their banners.

    Ports are scanned by a pool of at most MAX_THREADS threads. Each
    open port is printed as soon as its result comes back.

    Input: ip (str) is the target IP address or hostname,
           start_port (int) and end_port (int) are the inclusive
           bounds of the range to scan.
    Output: list of dicts {"port": int, "service": str}, one per
            open port, sorted by port number. An empty list is
            returned if the port range is invalid.
    """
    if not is_valid_port_range(start_port, end_port):
        print(f"[ERROR] Invalid port range: {start_port}-{end_port}",
              file=sys.stderr)
        return []
    print(f"Scanning {ip} from {start_port} to {end_port}...")
    open_ports = []
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        pending_scans = [
            executor.submit(scan_single_port, ip, port)
            for port in range(start_port, end_port + 1)
        ]
        for finished_scan in as_completed(pending_scans):
            try:
                result = finished_scan.result()
            except Exception:
                continue
            if result is not None:
                print(format_port_result(result["port"], result["service"]))
                open_ports.append(result)
    return sorted(open_ports, key=lambda entry: entry["port"])


def get_subnet_prefix(subnet: str) -> str:
    """Normalize a /24 subnet into its first three octets.

    Input: subnet (str) such as "192.168.1", "192.168.1.0"
           or "192.168.1.0/24".
    Output: the prefix "192.168.1".
    Raises: ValueError if the subnet is not a valid IPv4 /24 prefix.
    """
    network_part = subnet.strip().split("/")[0]
    octets = network_part.split(".")
    if len(octets) == 4:
        octets = octets[:3]
    if len(octets) != 3:
        raise ValueError(f"invalid subnet '{subnet}'")
    for octet in octets:
        if not octet.isdigit() or int(octet) > 255:
            raise ValueError(f"invalid subnet '{subnet}'")
    return ".".join(octets)


def ping_sweep(subnet: str) -> list:
    """Find live hosts in a /24 subnet by probing TCP port 80.

    Every address from .1 to .254 is tested with check_port().

    Input: subnet (str), the first three octets, e.g. "192.168.1".
    Output: list of live IP addresses (str), in ascending order.
            An empty list is returned if the subnet is invalid.
    """
    try:
        prefix = get_subnet_prefix(subnet)
    except (ValueError, AttributeError):
        print(f"[ERROR] Invalid subnet: {subnet}", file=sys.stderr)
        return []
    live_hosts = []
    for host_number in range(FIRST_HOST, LAST_HOST + 1):
        ip_address = f"{prefix}.{host_number}"
        if check_port(ip_address, SWEEP_PORT):
            live_hosts.append(ip_address)
    return live_hosts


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
