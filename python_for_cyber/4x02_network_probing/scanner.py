#!/usr/bin/env python3
"""NetProbe scanner: the socket logic.

TCP connect checks, banner grabbing (with HTTP inspection on port 80),
service guessing, the threaded port scan, the ping sweep, the UDP scan
and the reverse DNS lookup. Only the standard socket library is used.
"""
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

from reporter import format_port_result
from utils import (
    UNKNOWN_SERVICE,
    bind_to_source_ip,
    build_port_list,
    get_subnet_prefix,
    is_valid_port_range,
    wait_before_packet,
)

CONNECT_TIMEOUT_SECONDS = 1.0
SWEEP_PORT = 80
FIRST_HOST = 1
LAST_HOST = 254
BANNER_TIMEOUT_SECONDS = 2.0
BANNER_BUFFER_SIZE = 1024
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
HTTP_PORT = 80
HTTP_MAX_RESPONSE_BYTES = 8192
HTTP_HEADERS_END = b"\r\n\r\n"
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
UDP_TIMEOUT_SECONDS = 2.0
UDP_EMPTY_PROBE = b""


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
            bind_to_source_ip(tcp_socket)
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
        server_header = extract_server_header(raw_data)
        if server_header:
            return server_header
    return lines[0]


def extract_server_header(raw_response: bytes) -> str:
    """Read the value of the "Server" header in an HTTP response.

    Only the header block (before the first blank line) is searched,
    and the header name is matched case-insensitively.

    Input: raw_response (bytes), the raw HTTP response.
    Output: the header value (str), e.g. "nginx/1.18.0",
            or "" if there is no Server header.
    """
    text = raw_response.decode("utf-8", errors="ignore")
    header_block = text.split("\r\n\r\n", 1)[0]
    for line in header_block.splitlines()[1:]:
        header_name, separator, header_value = line.partition(":")
        if separator and header_name.strip().lower() == "server":
            return header_value.strip()
    return ""


def parse_http_banner(raw_response: bytes) -> str:
    """Get the service version from the answer to an HTTP GET request.

    Input: raw_response (bytes), what the port 80 service sent back.
    Output: for an HTTP response, the Server header value (str), e.g.
            "nginx/1.18.0", or "Unknown" if there is no Server header;
            for a non-HTTP answer (another service on port 80), the
            banner as parse_banner() reads it.
    """
    text = raw_response.decode("utf-8", errors="ignore").lstrip()
    if not text.startswith("HTTP/"):
        return parse_banner(raw_response)
    return extract_server_header(raw_response) or UNKNOWN_SERVICE


def build_http_request(ip: str) -> bytes:
    """Build the HTTP/1.1 GET request sent to a web server.

    HTTP/1.1 requires a Host header, so the target IP is used.

    Input: ip (str), the target IP address or hostname.
    Output: the request (bytes), "GET / HTTP/1.1" followed by
            "Host: <ip>" and a blank line, with CRLF line endings.
    """
    request = f"GET / HTTP/1.1\r\nHost: {ip}\r\n\r\n"
    return request.encode("ascii", errors="ignore")


def receive_http_headers(tcp_socket: socket.socket) -> bytes:
    """Read an HTTP response until the end of its headers.

    Reading stops at the blank line that ends the headers, when the
    server closes the connection, on timeout, or after
    HTTP_MAX_RESPONSE_BYTES bytes.

    Input: tcp_socket, a connected socket that already sent a request.
    Output: the bytes received (may be b"").
    """
    response = b""
    while len(response) < HTTP_MAX_RESPONSE_BYTES:
        chunk = receive_data(tcp_socket)
        if not chunk:
            break
        response += chunk
        if HTTP_HEADERS_END in response:
            break
    return response


def get_banner(ip: str, port: int) -> str:
    """Grab the banner of the service listening on a TCP port.

    The function sends a probe, then reads the answer:
    - on port 80, a full "GET / HTTP/1.1" request with a Host header,
      to read the web server's "Server" header (deep inspection);
    - on other ports, a generic HTTP HEAD probe. Services that talk
      first (SSH, FTP, SMTP) have already sent their banner, so
      recv() returns it.

    Input: ip (str) is the target IP address or hostname,
           port (int) is the open TCP port to probe.
    Output: the service banner (str) stripped of newlines (on port 80,
            the Server header value, e.g. "nginx/1.18.0", or "Unknown"
            if the HTTP response has no Server header),
            or "Unknown" if no banner could be read.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_socket:
            tcp_socket.settimeout(BANNER_TIMEOUT_SECONDS)
            bind_to_source_ip(tcp_socket)
            tcp_socket.connect((ip, port))
            if port == HTTP_PORT:
                tcp_socket.sendall(build_http_request(ip))
                raw_data = receive_http_headers(tcp_socket)
                return parse_http_banner(raw_data)
            else:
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


def format_http_service(server_header: str) -> str:
    """Format the service name of a web server for the report.

    Input: server_header (str), the Server header value.
    Output: "HTTP (<server_header>)", e.g. "HTTP (nginx/1.18.0)".
    """
    return f"HTTP ({server_header})"


def get_service_info(ip: str, port: int) -> str:
    """Identify the service on an open port, by banner or by guess.

    Input: ip (str) is the target IP address or hostname,
           port (int) is the open TCP port.
    Output: on port 80, "HTTP (<Server header>)" when the web server
            sends one, e.g. "HTTP (nginx/1.18.0)"; otherwise the banner
            (str) if the service sent one; otherwise the guessed name
            followed by " (Guessed)", e.g. "HTTP (Guessed)";
            "Unknown" if nothing works.
    """
    banner = get_banner(ip, port)
    if banner and banner != UNKNOWN_SERVICE:
        if port == HTTP_PORT:
            return format_http_service(banner)
        return banner
    guessed_name = guess_service(port)
    if guessed_name == UNKNOWN_SERVICE:
        return UNKNOWN_SERVICE
    return f"{guessed_name} (Guessed)"


def scan_single_port(ip: str, port: int,
                     delay: Optional[float] = None) -> Optional[dict]:
    """Scan one TCP port and grab its banner if it is open.

    This is the unit of work submitted to the thread pool. When a
    delay is set, the thread sleeps before sending its packet, to
    slow the scan down and stay under IDS detection thresholds.

    Input: ip (str) is the target IP address or hostname,
           port (int) is the TCP port to scan,
           delay (float) is the pause in seconds before the attempt;
           when None, utils.scan_delay_seconds (-d) is used.
    Output: {"port": int, "service": str} if the port is open,
            None if it is closed or filtered.
    """
    wait_before_packet(delay)
    if not check_port(ip, port):
        return None
    return {"port": port, "service": get_service_info(ip, port)}


def scan_ports(ip: str, start_port: int, end_port: int,
               delay: Optional[float] = None,
               randomize: bool = False) -> list:
    """Scan a range of TCP ports in parallel and grab their banners.

    Ports are scanned by a pool of at most MAX_THREADS threads. Each
    open port is printed as soon as its result comes back.

    Input: ip (str) is the target IP address or hostname,
           start_port (int) and end_port (int) are the inclusive
           bounds of the range to scan,
           delay (float) is the pause in seconds before each attempt;
           when None, utils.scan_delay_seconds (-d) is used,
           randomize (bool) is True to scan the ports in random order.
    Output: list of dicts {"port": int, "service": str}, one per
            open port, sorted by port number. An empty list is
            returned if the port range is invalid.
    """
    if not is_valid_port_range(start_port, end_port):
        print(f"[ERROR] Invalid port range: {start_port}-{end_port}",
              file=sys.stderr)
        return []
    print(f"Scanning {ip} from {start_port} to {end_port}...")
    if randomize:
        print("Scanning ports randomly...")
    ports_to_scan = build_port_list(start_port, end_port, randomize)
    open_ports = []
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        pending_scans = [
            executor.submit(scan_single_port, ip, port, delay)
            for port in ports_to_scan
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


def scan_udp(ip: str, port: int) -> bool:
    """Check whether a UDP port is open or filtered.

    UDP has no handshake: we send an empty datagram and wait.
    - A reply means the port is open.
    - No reply before the timeout means "open or filtered" (the
      service may ignore empty packets, or a firewall drops them).
    - An ICMP "Port Unreachable" means the port is closed; Python
      reports it as a ConnectionRefusedError when the OS passes it on.

    Input: ip (str) is the target IP address or hostname,
           port (int) is the UDP port to test (1-65535).
    Output: True if the port is Open/Filtered, False if it is closed
            or if the target cannot be reached.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_socket:
            udp_socket.settimeout(UDP_TIMEOUT_SECONDS)
            bind_to_source_ip(udp_socket)
            udp_socket.sendto(UDP_EMPTY_PROBE, (ip, port))
            udp_socket.recvfrom(BANNER_BUFFER_SIZE)
            return True
    except socket.timeout:
        return True
    except ConnectionRefusedError:
        return False
    except (OSError, OverflowError, TypeError):
        return False


def resolve_hostname(ip: str) -> str:
    """Find the hostname of an IP address with a reverse DNS lookup.

    The PTR record is read with socket.gethostbyaddr().

    Input: ip (str), the target IP address, e.g. "8.8.8.8".
    Output: the hostname (str), e.g. "dns.google", or "Unknown" if
            the IP has no PTR record or the lookup fails.
    """
    try:
        hostname, _aliases, _addresses = socket.gethostbyaddr(ip)
    except (socket.herror, socket.gaierror, socket.timeout):
        return UNKNOWN_SERVICE
    except (OSError, UnicodeError, TypeError, ValueError):
        return UNKNOWN_SERVICE
    return hostname or UNKNOWN_SERVICE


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
