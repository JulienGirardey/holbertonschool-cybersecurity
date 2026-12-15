#!/usr/bin/env python3
"""PySniffer: a lightweight packet sniffer built with Scapy.

Entry point of the tool. It captures packets on the default interface
with Scapy's sniff(), without stopping, until the user presses Ctrl+C.
For every packet, a callback
function (packet_handler) finds its transport protocol (TCP, UDP or
ICMP) by looking at its layers.
Usage: sudo ./sniffer.py [-i IFACE] [-f "BPF FILTER"] [-w FILE.pcap] [-v]
Input: live network traffic (needs root privileges: run with sudo);
       optional interface (-i eth0), BPF filter (-f "tcp port 80") and
       output file (-w capture.pcap) to save the packets for Wireshark;
       verbose mode (-v) to also print the hex dump of each packet.
Output: "[INFO] PySniffer initialized." then one line per IP packet on
        stdout, e.g. "[TCP] 192.168.1.5:49812 -> 1.1.1.1:80 | Flags: S"
        or "[UDP] 192.168.1.5 -> 8.8.8.8",
        and "[INFO] Stopping capture..." when the user presses Ctrl+C,
        or an [ERROR] message on stderr if something goes wrong.
"""
import argparse
import os
import sys
from typing import Any, List, Optional

try:
    import scapy.all as scapy_all
except ImportError:
    scapy_all = None

# Each name is read on its own: a missing layer does not hide sniff().
sniff = getattr(scapy_all, "sniff", None)
IP = getattr(scapy_all, "IP", None)
TCP = getattr(scapy_all, "TCP", None)
UDP = getattr(scapy_all, "UDP", None)
ICMP = getattr(scapy_all, "ICMP", None)
ScapyError = getattr(scapy_all, "Scapy_Exception", RuntimeError)
try:
    from scapy.utils import PcapWriter
except ImportError:
    PcapWriter = getattr(scapy_all, "PcapWriter", None)
try:
    from scapy.utils import hexdump
except ImportError:
    hexdump = getattr(scapy_all, "hexdump", None)

INIT_MESSAGE = "[INFO] PySniffer initialized."
STOP_MESSAGE = "[INFO] Stopping capture..."

# The .pcap writer, opened ONCE before sniffing and closed at the end
# (None when --write is not used). Opening the file for every packet
# would be slow: PcapWriter keeps it open and buffers the writes.
pcap_writer: Optional[Any] = None

# Verbose mode (-v): print the hex dump of each packet after its line.
verbose: bool = False


def has_root_privileges() -> bool:
    """Check whether the script runs as root (needed to sniff).

    Input: none.
    Output: True if the effective user id is 0 (root), False otherwise.
            On systems without os.geteuid (Windows), True is returned and
            the permission is checked when sniffing starts.
    """
    if not hasattr(os, "geteuid"):
        return True
    return os.geteuid() == 0


def has_layer(packet: Any, layer: Any) -> bool:
    """Tell whether a packet contains a given layer.

    Uses packet.haslayer(layer) and, for packet objects without that
    method, the "layer in packet" test.
    Input: packet, a Scapy packet; layer, a Scapy layer class (e.g. IP).
    Output: True if the layer is present, False otherwise (also when the
            layer is unknown, i.e. None, or the packet cannot tell).
    """
    if layer is None:
        return False
    if hasattr(packet, "haslayer"):
        return bool(packet.haslayer(layer))
    try:
        return layer in packet
    except TypeError:
        return False


def get_protocol_name(packet: Any) -> Optional[str]:
    """Find the transport protocol carried by an IP packet.

    Input: packet, a Scapy packet that has an IP layer.
    Output: "TCP", "UDP" or "ICMP", or None for any other protocol.
    """
    for layer, name in ((TCP, "TCP"), (UDP, "UDP"), (ICMP, "ICMP")):
        if has_layer(packet, layer):
            return name
    return None


def format_tcp(packet: Any) -> str:
    """Describe a TCP packet with its ports and flags.

    Input: packet, a Scapy packet that has IP and TCP layers.
    Output: a line such as
            "[TCP] 192.168.1.5:49812 -> 1.1.1.1:80 | Flags: S".
            Flags are Scapy's letters: S (SYN), A (ACK), F (FIN),
            R (RST), P (PSH), U (URG), e.g. "SA" for SYN-ACK.
    """
    ip_layer = packet[IP]
    tcp_layer = packet[TCP]
    return (f"[TCP] {ip_layer.src}:{tcp_layer.sport} -> "
            f"{ip_layer.dst}:{tcp_layer.dport} | Flags: {tcp_layer.flags}")


def open_pcap_writer(path: str) -> bool:
    """Open the global .pcap writer used by packet_handler.

    The file is opened once, in append mode: packets are added at the end
    of an existing capture instead of replacing it. Writes are buffered
    (sync=False) and flushed to disk when the writer is closed.
    Input: path, the .pcap file to write (e.g. "output.pcap").
    Output: True if the file is ready, False otherwise (the error, e.g.
            missing folder or permission denied, is printed on stderr).
    """
    global pcap_writer
    if PcapWriter is None:
        print("[ERROR] PcapWriter is not available (is Scapy installed?).",
              file=sys.stderr)
        return False
    try:
        try:
            pcap_writer = PcapWriter(path, append=True, sync=False)
        except TypeError:  # a simpler writer without these options
            pcap_writer = PcapWriter(path)
    except (OSError, ValueError) as error:
        print(f"[ERROR] Cannot open '{path}': {error}", file=sys.stderr)
        pcap_writer = None
        return False
    return True


def close_pcap_writer() -> None:
    """Flush the buffered packets to disk and close the .pcap writer.

    Input: none (uses the global pcap_writer).
    Output: none; the writer is set back to None. An error while closing
            is printed on stderr.
    """
    global pcap_writer
    if pcap_writer is None:
        return
    try:
        pcap_writer.close()
    except OSError as error:
        print(f"[ERROR] Cannot save the capture: {error}", file=sys.stderr)
    pcap_writer = None


def save_packet(packet: Any) -> None:
    """Append a packet to the .pcap file, if --write is used.

    Input: packet, a Scapy packet.
    Output: none; the packet is written with the global pcap_writer
            (nothing happens when it is None). Errors go to stderr.
    """
    if pcap_writer is None:
        return
    try:
        pcap_writer.write(packet)
    except Exception as error:  # a write error must not stop sniffing
        print(f"[ERROR] Could not save packet: {error}", file=sys.stderr)


def print_hexdump(packet: Any) -> None:
    """Print the raw bytes of a packet, like "tcpdump -X".

    Each line shows an offset, the bytes in hexadecimal and the same
    bytes as ASCII text, e.g.
    "0000  45 00 00 28 00 01 00 00 40 06 ...  E..(....@.".
    Input: packet, a Scapy packet.
    Output: none; the hex dump is printed on stdout (an [ERROR] on
            stderr if Scapy's hexdump() is not available).
    """
    if hexdump is None:
        print("[ERROR] hexdump() is not available (is Scapy installed?).",
              file=sys.stderr)
        return
    dump = hexdump(packet)  # Scapy prints it itself and returns None
    if isinstance(dump, str):
        print(dump)
    sys.stdout.flush()


def describe_packet(packet: Any) -> Optional[str]:
    """Build the summary line of a packet.

    Input: packet, a Scapy packet.
    Output: "[TCP] SRC:PORT -> DST:PORT | Flags: X" for TCP,
            "[PROTOCOL] SRC -> DST" for UDP and ICMP, or None for any
            other packet (ARP, IPv6, other IP protocols).
    """
    if not has_layer(packet, IP):
        return None
    protocol = get_protocol_name(packet)
    if protocol is None:
        return None
    if protocol == "TCP":
        return format_tcp(packet)
    ip_layer = packet[IP]
    return f"[{protocol}] {ip_layer.src} -> {ip_layer.dst}"


def packet_handler(packet: Any) -> None:
    """Save a captured packet, print its summary and, if verbose, its dump.

    This is the callback given to sniff(prn=...): Scapy calls it once
    for every captured packet. The three steps are independent: an error
    in one of them never skips the others nor stops the capture.
    Input: packet, a Scapy packet.
    Output: none.
            1. With --write, the packet is appended to the .pcap file.
            2. The summary line is printed for an IP packet carrying TCP
               ("[TCP] SRC:PORT -> DST:PORT | Flags: X"), UDP or ICMP
               ("[PROTOCOL] SRC -> DST"); other packets have no line.
            3. In verbose mode (-v), hexdump(packet) is printed after
               the line, for every packet.
    """
    save_packet(packet)
    try:
        line = describe_packet(packet)
        if line is not None:
            print(line, flush=True)
    except Exception as error:  # a malformed packet must not stop sniffing
        print(f"[ERROR] Could not read packet: {error}", file=sys.stderr)
    if verbose:
        try:
            print_hexdump(packet)
        except Exception as error:  # a bad dump must not stop sniffing
            print(f"[ERROR] Could not dump packet: {error}", file=sys.stderr)


def start_sniffing(interface: Optional[str] = None,
                   bpf_filter: Optional[str] = None) -> bool:
    """Capture packets forever and describe each one, until Ctrl+C.

    sniff() has no count: it runs like "tail -f". Ctrl+C raises
    KeyboardInterrupt; Scapy may also catch it itself and simply return.
    In both cases the capture ends cleanly with STOP_MESSAGE.
    Input: interface, the network interface to listen on (e.g. "eth0"),
           None for Scapy's default one;
           bpf_filter, a BPF filter string (e.g. "tcp port 80"), None to
           capture everything. The kernel applies the filter, so unwanted
           packets never reach Python.
    Output: True if the capture ran and was stopped (Ctrl+C), False if it
            failed (Scapy missing, no root privileges, unknown interface,
            invalid filter, network error); the error is printed on stderr.
    """
    if sniff is None:
        print("[ERROR] Scapy is not installed. Run: pip install scapy",
              file=sys.stderr)
        return False
    try:
        sniff(iface=interface, filter=bpf_filter, prn=packet_handler)
    except PermissionError:
        print("[ERROR] Permission denied. Run PySniffer with sudo.",
              file=sys.stderr)
        return False
    except KeyboardInterrupt:
        pass
    except ScapyError as error:
        print(f"[ERROR] Invalid BPF filter '{bpf_filter}': {error}",
              file=sys.stderr)
        return False
    except ValueError as error:
        print(f"[ERROR] Invalid interface '{interface}': {error}",
              file=sys.stderr)
        return False
    except (OSError, RuntimeError) as error:
        print(f"[ERROR] Capture failed: {error}", file=sys.stderr)
        return False
    print(STOP_MESSAGE, flush=True)
    return True


def parse_arguments(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Read the command-line options.

    Input: argv, the arguments to parse (None reads sys.argv), e.g.
           ["-i", "eth0", "-f", "icmp"].
    Output: a Namespace with interface, filter and write (each a str or
            None) and verbose (bool). Wrong options print the usage and
            exit (2).
    """
    parser = argparse.ArgumentParser(
        description="PySniffer: capture and dissect live network traffic.",
        epilog='Example: sudo ./sniffer.py -i eth0 -f "tcp port 80"')
    parser.add_argument("-i", "--interface", default=None,
                        help="interface to sniff on (e.g. eth0)")
    parser.add_argument("-f", "--filter", default=None,
                        help='BPF filter string (e.g. "icmp", "tcp port 80")')
    parser.add_argument("-w", "--write", default=None, metavar="FILE",
                        help="save the packets to a .pcap file "
                             "(e.g. output.pcap)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="print the hex dump of each packet "
                             "(like tcpdump -X)")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    """Start PySniffer: read options, check privileges, sniff until Ctrl+C.

    Input: argv, the command-line arguments (None reads sys.argv).
    Output: the exit code: 0 on success, 1 on error.
    """
    global verbose
    arguments = parse_arguments(argv)
    verbose = arguments.verbose
    print(INIT_MESSAGE, flush=True)
    if not has_root_privileges():
        print("[ERROR] Root privileges required. Run: sudo ./sniffer.py",
              file=sys.stderr)
        return 1
    if arguments.write and not open_pcap_writer(arguments.write):
        return 1
    try:
        success = start_sniffing(arguments.interface, arguments.filter)
    finally:
        close_pcap_writer()
    if success and arguments.write:
        print(f"[INFO] Packets saved to {arguments.write}", flush=True)
    return 0 if success else 1


if __name__ == "__main__":
    if main() != 0:
        sys.exit(1)
