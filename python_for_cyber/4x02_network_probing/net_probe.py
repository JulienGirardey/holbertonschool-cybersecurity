#!/usr/bin/env python3
"""NetProbe: a lightweight TCP port scanner with banner grabbing.

This module is the entry point of the NetProbe tool. It scans a target
IP address for open ports using only the standard ``socket`` library.
"""
import argparse
import ipaddress
import json
import math
import random
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional, Tuple

VERSION = "1.0"
CONNECT_TIMEOUT_SECONDS = 1.0
SWEEP_PORT = 80
FIRST_HOST = 1
LAST_HOST = 254
BANNER_TIMEOUT_SECONDS = 2.0
BANNER_BUFFER_SIZE = 1024
HTTP_PROBE = b"HEAD / HTTP/1.0\r\n\r\n"
UNKNOWN_SERVICE = "Unknown"
HTTP_PORT = 80
HTTP_MAX_RESPONSE_BYTES = 8192
HTTP_HEADERS_END = b"\r\n\r\n"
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
DEFAULT_PORT_RANGE = "1-1024"
UDP_TIMEOUT_SECONDS = 2.0
UDP_EMPTY_PROBE = b""
NO_DELAY = 0.0
scan_delay_seconds = NO_DELAY
EPHEMERAL_PORT = 0
source_ip_address = None


def wait_before_packet(delay: Optional[float] = None) -> None:
    """Sleep before sending a packet, to slow the scan down (stealth).

    Input: delay (float), the pause in seconds; when None, the module
           setting scan_delay_seconds (set by -d/--delay) is used.
    Output: none. Prints a [DEBUG] line and sleeps if delay > 0.
    """
    if delay is None:
        delay = scan_delay_seconds
    if delay > 0:
        print(f"[DEBUG] Sleeping {delay}s before next packet...")
        time.sleep(delay)


def bind_to_source_ip(network_socket: socket.socket) -> None:
    """Force the source IP of a socket to the chosen local interface.

    The socket is bound to (source_ip_address, 0): port 0 lets the OS
    pick a free source port. Nothing is done when no interface was
    chosen with -i/--interface.

    Input: network_socket, a new socket that is not connected yet.
    Output: none. Raises OSError if the IP is not a local address.
    """
    if source_ip_address:
        network_socket.bind((source_ip_address, EPHEMERAL_PORT))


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


def scan_single_port(ip: str, port: int,
                     delay: Optional[float] = None) -> Optional[dict]:
    """Scan one TCP port and grab its banner if it is open.

    This is the unit of work submitted to the thread pool. When a
    delay is set, the thread sleeps before sending its packet, to
    slow the scan down and stay under IDS detection thresholds.

    Input: ip (str) is the target IP address or hostname,
           port (int) is the TCP port to scan,
           delay (float) is the pause in seconds before the attempt;
           when None, the module setting scan_delay_seconds is used.
    Output: {"port": int, "service": str} if the port is open,
            None if it is closed or filtered.
    """
    wait_before_packet(delay)
    if not check_port(ip, port):
        return None
    return {"port": port, "service": get_service_info(ip, port)}


def build_port_list(start_port: int, end_port: int,
                    randomize: bool = False) -> list:
    """Build the list of ports to scan, optionally in random order.

    Scanning 21, 22, 23... in sequence is easy for a firewall to spot;
    a shuffled order looks less like a scan.

    Input: start_port (int) and end_port (int), the inclusive bounds;
           randomize (bool), True to shuffle the ports.
    Output: list of ints, every port of the range exactly once.
    """
    ports_to_scan = list(range(start_port, end_port + 1))
    if randomize:
        random.shuffle(ports_to_scan)
    return ports_to_scan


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
           when None, the module setting scan_delay_seconds is used,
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


def format_target_header(ip: str) -> str:
    """Build the report header line for a target.

    Input: ip (str), the target IP address.
    Output: "Target: <ip> (<hostname>)", e.g.
            "Target: 8.8.8.8 (dns.google)".
    """
    return f"Target: {ip} ({resolve_hostname(ip)})"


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


def parse_port_range(port_range: str) -> Tuple[int, int]:
    """Convert a port range string into two integer bounds.

    Input: port_range (str), such as "1-1000" or a single port "80".
    Output: a tuple (start_port, end_port) of ints.
    Raises: ValueError if the text is not a valid, ordered range.
    """
    parts = port_range.strip().split("-")
    if len(parts) == 1:
        parts = [parts[0], parts[0]]
    if len(parts) != 2:
        raise ValueError(f"invalid port range '{port_range}'")
    try:
        start_port, end_port = int(parts[0]), int(parts[1])
    except ValueError:
        raise ValueError(f"invalid port range '{port_range}'") from None
    if not is_valid_port_range(start_port, end_port):
        raise ValueError(f"invalid port range '{port_range}'")
    return start_port, end_port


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


def validate_source_ip(local_ip: str) -> str:
    """Check that the -i/--interface value is a valid IPv4 address.

    Input: local_ip (str), the IP address of a local interface.
    Output: the same IP (str), without surrounding spaces.
    Raises: ValueError if it is not a valid IPv4 address.
    """
    try:
        return str(ipaddress.IPv4Address(local_ip.strip()))
    except (ValueError, AttributeError):
        raise ValueError(f"invalid interface IP '{local_ip}'") from None


def is_local_ip(local_ip: str) -> bool:
    """Tell whether an IP address is assigned to a local interface.

    Input: local_ip (str), a valid IPv4 address.
    Output: True if a socket can be bound to it, False otherwise.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as test_socket:
            test_socket.bind((local_ip, EPHEMERAL_PORT))
    except OSError:
        return False
    return True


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
    global scan_delay_seconds, source_ip_address
    arguments = parse_arguments()
    try:
        print(f"NetProbe v{VERSION} initialized...")
        if not arguments.target:
            return 0
        if not math.isfinite(arguments.delay) or arguments.delay < 0:
            raise ValueError(f"invalid delay '{arguments.delay}'")
        scan_delay_seconds = arguments.delay
        start_port, end_port = parse_port_range(arguments.ports)
        print(format_target_header(arguments.target))
        if arguments.interface:
            source_ip_address = validate_source_ip(arguments.interface)
            print(f"[INFO] Scanning from source IP: {source_ip_address}")
            if not is_local_ip(source_ip_address):
                print(f"[WARNING] {source_ip_address} is not a local "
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
