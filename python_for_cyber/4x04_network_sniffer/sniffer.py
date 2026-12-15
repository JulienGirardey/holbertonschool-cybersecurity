#!/usr/bin/env python3
"""PySniffer: a lightweight packet sniffer built with Scapy.

Entry point of the tool. The Sniffer class captures packets with
Scapy's sniff(), without stopping, until the user presses Ctrl+C. For
every packet, its callback (Sniffer._process_packet) only puts the
packet in a Queue; a second thread takes it out and saves the packet
(optional .pcap file), hands it to the matching protocol processor
(TCPProcessor, UDPProcessor, ICMPProcessor: subclasses of
PacketProcessor) which prints its summary line, and, in verbose mode,
prints its hex dump.
Usage: sudo ./sniffer.py [-i IFACE] [-f "BPF"] [-w FILE.pcap] [-v] [-s TEXT]
Input: live network traffic (needs root privileges: run with sudo);
       optional interface (-i eth0), BPF filter (-f "tcp port 80") and
       output file (-w capture.pcap) to save the packets for Wireshark;
       verbose mode (-v) to also print the hex dump of each packet;
       payload search (-s "password") to raise an alert when a packet
       carries this text (Deep Packet Inspection).
Output: "[INFO] PySniffer initialized." then one line per IP packet on
        stdout, e.g. "[TCP] 192.168.1.5:49812 -> 1.1.1.1:80 | Flags: S"
        or "[UDP] 192.168.1.5 -> 8.8.8.8",
        and, when the user presses Ctrl+C, "[INFO] Stopping capture..."
        followed by a table of packets per protocol (TCP, UDP, ICMP,
        Other),
        or an [ERROR] message on stderr if something goes wrong.
"""
import argparse
import os
import queue
import struct
import sys
import threading
from typing import Any, Dict, List, Optional, Tuple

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
Raw = getattr(scapy_all, "Raw", None)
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
# Put in the queue to tell the processor thread that the capture is over.
STOP_SIGNAL = None
# Errors a malformed or unexpected packet can raise while it is parsed,
# printed or saved: they are reported, and the capture goes on.
PACKET_ERRORS = (AttributeError, IndexError, KeyError, TypeError,
                 ValueError, RuntimeError, OSError, struct.error, ScapyError)
ALERT_MESSAGE = "[ALERT] Payload Match found!"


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


def read_field(sources: List[Any], field: str) -> Any:
    """Read a header field from the first object that has it.

    Input: sources, objects to look in, in order (e.g. the TCP layer,
           then the whole packet); field, the field name (e.g. "sport").
    Output: the field value, or None if no object has it.
    """
    for source in sources:
        value = getattr(source, field, None)
        if value is not None:
            return value
    return None


def get_layer(packet: Any, layer: Any) -> Any:
    """Return one layer of a packet, or the packet itself if impossible.

    Input: packet, a Scapy packet; layer, a Scapy layer class (e.g. TCP).
    Output: packet[layer], or the packet when that layer cannot be read.
    """
    try:
        return packet[layer]
    except (AttributeError, IndexError, KeyError, TypeError):
        return packet  # no such layer, or packet[...] not supported


def get_payload_text(packet: Any) -> Optional[str]:
    """Read the application data (Raw layer) of a packet as text.

    Input: packet, a Scapy packet.
    Output: the Raw payload decoded as UTF-8 text, or None when the
            packet has no Raw layer. Bytes that are not valid UTF-8
            (binary data, encrypted traffic) are skipped instead of
            raising UnicodeDecodeError.
    """
    if not has_layer(packet, Raw):
        return None
    load = read_field([get_layer(packet, Raw), packet], "load")
    if load is None:
        return None
    if isinstance(load, (bytes, bytearray)):
        return bytes(load).decode("utf-8", errors="ignore")
    return str(load)


def payload_contains(packet: Any, search: Optional[str]) -> bool:
    """Tell whether the payload of a packet contains a text (DPI).

    Input: packet, a Scapy packet; search, the text to look for (e.g.
           "password"); None or "" means no search.
    Output: True if the Raw payload contains the text (case-sensitive),
            False otherwise (no search, no payload, unreadable payload).
    """
    if not search:
        return False
    try:
        payload = get_payload_text(packet)
    except PACKET_ERRORS:  # an unreadable payload is simply not a match
        return False
    return payload is not None and search in payload


def print_alert_if_match(packet: Any, search: Optional[str]) -> bool:
    """Print "[ALERT] Payload Match found!" if the payload has the text.

    Input: packet, a Scapy packet; search, the text to look for or None.
    Output: True if the alert was printed, False otherwise.
    """
    if payload_contains(packet, search):
        print(ALERT_MESSAGE, flush=True)
        return True
    return False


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


class PacketProcessor:
    """Base class of the protocol processors (Strategy pattern).

    Each subclass handles ONE protocol: it says which Scapy layer it
    recognizes (layer_name) and how to describe a packet of that
    protocol (process). The Sniffer only calls can_process() and
    process(): it never needs to know which protocol it holds, so adding
    a protocol means adding a subclass, not editing an if/else block.
    """

    name = "PROTO"
    layer_name = ""

    def __init__(self, search: Optional[str] = None) -> None:
        """Create a processor.

        Input: search, a text to look for in the payloads (e.g.
               "password"), None for no search.
        Output: a new processor.
        """
        self.search = search

    @property
    def layer(self) -> Any:
        """The Scapy layer class of this protocol (e.g. scapy's TCP).

        Input: none.
        Output: the layer class read from the module (None if unknown).
        """
        return globals().get(self.layer_name)

    def can_process(self, packet: Any) -> bool:
        """Tell whether this processor handles a packet.

        Input: packet, a Scapy packet.
        Output: True if the packet has an IP layer and this protocol's
                layer, False otherwise.
        """
        return has_layer(packet, IP) and has_layer(packet, self.layer)

    def addresses(self, packet: Any) -> Tuple[str, str]:
        """Read the source and destination IP addresses of a packet.

        Input: packet, a Scapy packet with an IP layer.
        Output: (source IP, destination IP), e.g. ("192.168.1.5",
                "8.8.8.8").
        """
        sources = [get_layer(packet, IP), packet]
        return (str(read_field(sources, "src")),
                str(read_field(sources, "dst")))

    def describe(self, packet: Any) -> str:
        """Build the summary line of a packet (done by each subclass).

        Input: packet, a packet accepted by can_process().
        Output: the line to print.
        Raises NotImplementedError in the base class.
        """
        raise NotImplementedError("subclasses must implement describe()")

    def process(self, packet: Any) -> str:
        """Print the summary line of a packet, then search its payload.

        Input: packet, a packet accepted by can_process().
        Output: the line built by describe(), also printed on stdout.
                With a search text, "[ALERT] Payload Match found!" is
                printed after the line when the Raw payload contains it.
        """
        line = self.describe(packet)
        print(line, flush=True)
        print_alert_if_match(packet, self.search)
        return line


class TCPProcessor(PacketProcessor):
    """Processor for TCP packets: addresses, ports and flags."""

    name = "TCP"
    layer_name = "TCP"

    def describe(self, packet: Any) -> str:
        """Describe a TCP packet with its ports and flags.

        Input: packet, a Scapy packet with IP and TCP layers.
        Output: e.g. "[TCP] 192.168.1.5:49812 -> 1.1.1.1:80 | Flags: S".
                Flags are Scapy's letters: S (SYN), A (ACK), F (FIN),
                R (RST), P (PSH), U (URG), e.g. "SA" for SYN-ACK.
                A field that cannot be read is left out, e.g.
                "[TCP] 192.168.1.5 -> 1.1.1.1" without ports and flags.
        """
        source, destination = self.addresses(packet)
        sources = [get_layer(packet, self.layer), packet]
        source_port = read_field(sources, "sport")
        destination_port = read_field(sources, "dport")
        flags = read_field(sources, "flags")
        if source_port is not None and destination_port is not None:
            line = (f"[{self.name}] {source}:{source_port} -> "
                    f"{destination}:{destination_port}")
        else:
            line = f"[{self.name}] {source} -> {destination}"
        if flags is not None:
            line += f" | Flags: {flags}"
        return line


class UDPProcessor(PacketProcessor):
    """Processor for UDP packets (DNS, NTP, DHCP...)."""

    name = "UDP"
    layer_name = "UDP"

    def describe(self, packet: Any) -> str:
        """Describe a UDP packet with its addresses.

        Input: packet, a Scapy packet with IP and UDP layers.
        Output: e.g. "[UDP] 192.168.1.5 -> 8.8.8.8".
        """
        source, destination = self.addresses(packet)
        return f"[{self.name}] {source} -> {destination}"


class ICMPProcessor(PacketProcessor):
    """Processor for ICMP packets (ping, errors)."""

    name = "ICMP"
    layer_name = "ICMP"

    def describe(self, packet: Any) -> str:
        """Describe an ICMP packet with its addresses.

        Input: packet, a Scapy packet with IP and ICMP layers.
        Output: e.g. "[ICMP] 192.168.1.5 -> 1.1.1.1".
        """
        source, destination = self.addresses(packet)
        return f"[{self.name}] {source} -> {destination}"


class Sniffer:  # pylint: disable=too-many-instance-attributes
    """A packet sniffer: captures, describes and saves live traffic.

    All the settings and the state of one capture live in the object
    (no global variables): the interface, the BPF filter, the .pcap file,
    the verbose mode, the search text, the open .pcap writer, the
    statistics, the processors, the queue and the processor thread.
    These 10 attributes are the real state of one capture, so pylint's
    limit of 7 is disabled for this class only.
    Typical use:
        sniffer = Sniffer("eth0", "tcp port 80", "output.pcap")
        sniffer.start()      # runs until Ctrl+C
    """

    def __init__(self, interface: Optional[str] = None,
                 filter_str: Optional[str] = None,
                 output_file: Optional[str] = None,
                 verbose: bool = False,
                 search: Optional[str] = None) -> None:
        """Store the capture settings; nothing is opened yet.

        Input: interface, the network interface (e.g. "eth0"), None for
               Scapy's default one;
               filter_str, a BPF filter (e.g. "icmp"), None for all
               packets;
               output_file, a .pcap file to append the packets to, None
               to save nothing;
               verbose, True to print the hex dump of each packet;
               search, a text to look for in the payloads (e.g.
               "password"), None for no search.
        Output: a new Sniffer, ready for start().
        """
        self.interface = interface
        self.filter_str = filter_str
        self.output_file = output_file
        self.verbose = verbose
        self.search = search
        self.pcap_writer: Optional[Any] = None
        # Packets seen per protocol; "Other" = ARP, IPv6, other IP
        # protocols and packets that cannot be read.
        self.stats: Dict[str, int] = {"TCP": 0, "UDP": 0, "ICMP": 0,
                                      "Other": 0}
        # Producer / consumer: the sniffer thread puts packets in the
        # queue, the processor thread gets them, parses and prints them.
        self.queue: "queue.Queue[Any]" = queue.Queue()
        self.worker: Optional[threading.Thread] = None
        self.processors: List[PacketProcessor] = [
            TCPProcessor(search), UDPProcessor(search),
            ICMPProcessor(search)]

    @property
    def packet_count(self) -> int:
        """Total number of packets handled so far.

        Input: none.
        Output: the sum of the per-protocol counters in self.stats.
        """
        return sum(self.stats.values())

    def get_processor(self, packet: Any) -> Optional[PacketProcessor]:
        """Choose the processor that handles a packet.

        Input: packet, a Scapy packet.
        Output: the first processor whose can_process() accepts the
                packet, or None (ARP, IPv6, other IP protocols).
        """
        for processor in self.processors:
            if processor.can_process(packet):
                return processor
        return None

    def start(self) -> bool:
        """Capture packets forever, until Ctrl+C, with two threads.

        Thread 1 (this one, the sniffer) runs
        sniff(iface=..., filter=..., prn=self._process_packet): the
        callback only puts each packet in self.queue, which is fast, so
        no packet is dropped while the console is busy.
        Thread 2 (the processor, see _process_queue) gets the packets from
        the queue and does the slow work: save, parse, print.
        At the end the processor thread empties the queue before
        "[INFO] Stopping capture..." and the statistics are printed, and
        the .pcap file is always closed (finally), even after Ctrl+C or
        an error. Ctrl+C raises KeyboardInterrupt; Scapy may also catch it
        itself and simply return: both end the capture cleanly.
        Input: none (uses the settings given to __init__).
        Output: True if the capture ran and was stopped (Ctrl+C), False if
                it failed (Scapy missing, no permission, unknown
                interface, invalid filter, .pcap file error, network
                error); the error is printed on stderr.
        """
        if sniff is None:
            print("[ERROR] Scapy is not installed. Run: pip install scapy",
                  file=sys.stderr)
            return False
        if self.output_file and not self._open_writer():
            return False
        success = False
        self._start_worker()
        try:
            success = self._run_capture()
        finally:
            self._stop_worker()
            if success:
                print(STOP_MESSAGE, flush=True)
                self.print_stats()
            self._close_writer()
        return success

    def _start_worker(self) -> None:
        """Start the processor thread (thread 2).

        Input: none.
        Output: none; self.worker runs _process_queue() in the background.
                It is a daemon thread: it can never keep the program
                alive by itself.
        """
        self.queue = queue.Queue()
        self.worker = threading.Thread(target=self._process_queue,
                                       name="PacketProcessor", daemon=True)
        self.worker.start()

    def _stop_worker(self) -> None:
        """Stop the processor thread once every queued packet is handled.

        Puts STOP_SIGNAL at the end of the queue, then waits for the
        thread: the packets already captured are still printed, in order.
        Input: none.
        Output: none; self.worker is set back to None. A second Ctrl+C
                while waiting stops the wait.
        """
        if self.worker is None:
            return
        self.queue.put(STOP_SIGNAL)
        try:
            self.worker.join()
        except KeyboardInterrupt:
            pass
        self.worker = None

    def _process_queue(self) -> None:
        """Processor thread loop: handle the packets of the queue.

        Input: none (reads self.queue).
        Output: none; each packet goes to handle_packet(), in capture
                order. The loop ends on STOP_SIGNAL. An error on one
                packet never stops the thread.
        """
        while True:
            packet = self.queue.get()
            try:
                if packet is STOP_SIGNAL:
                    return
                self.handle_packet(packet)
            # Last safety net, on purpose: if this thread died, the queue
            # would never be emptied and the program would hang on join().
            except Exception as error:  # pylint: disable=broad-except
                print(f"[ERROR] Could not process packet: {error}",
                      file=sys.stderr)
            finally:
                self.queue.task_done()

    def _run_capture(self) -> bool:
        """Run sniff() and turn its errors into readable messages.

        Input: none.
        Output: True after a clean stop (Ctrl+C), False on error.
        """
        try:
            sniff(iface=self.interface, filter=self.filter_str,
                  prn=self._process_packet)
        except KeyboardInterrupt:
            pass
        except PermissionError:
            print("[ERROR] Permission denied. Run PySniffer with sudo.",
                  file=sys.stderr)
            return False
        except ScapyError as error:
            print(f"[ERROR] Invalid BPF filter '{self.filter_str}': {error}",
                  file=sys.stderr)
            return False
        except ValueError as error:
            print(f"[ERROR] Invalid interface '{self.interface}': {error}",
                  file=sys.stderr)
            return False
        except (OSError, RuntimeError) as error:
            print(f"[ERROR] Capture failed: {error}", file=sys.stderr)
            return False
        return True

    def _count_packet(self, protocol: Optional[str]) -> None:
        """Add one packet to the statistics.

        Input: protocol, the processor name ("TCP", "UDP", "ICMP"), or
               None for a packet that no processor handles.
        Output: none; self.stats[protocol] (or self.stats["Other"]) is
                increased by 1.
        """
        key = protocol if protocol in self.stats else "Other"
        self.stats[key] += 1

    def format_stats(self) -> str:
        """Build the statistics table shown when the capture stops.

        Input: none (uses self.stats).
        Output: a table such as
                "[INFO] Capture statistics:
                 Protocol | Packets
                 ---------+--------
                 TCP      |     100
                 ...
                 Total    |     150"
        """
        rows = ["[INFO] Capture statistics:",
                f"{'Protocol':<8} | {'Packets':>7}",
                f"{'-' * 8}-+-{'-' * 7}"]
        for protocol, count in self.stats.items():
            rows.append(f"{protocol:<8} | {count:>7}")
        rows.append(f"{'-' * 8}-+-{'-' * 7}")
        rows.append(f"{'Total':<8} | {sum(self.stats.values()):>7}")
        return "\n".join(rows)

    def print_stats(self) -> None:
        """Print the statistics table on stdout.

        Input: none.
        Output: none; prints format_stats().
        """
        print(self.format_stats(), flush=True)

    def _process_packet(self, packet: Any) -> None:
        """Sniffer callback: hand a captured packet to the processor.

        This is the callback given to sniff(prn=...): Scapy calls it once
        for every packet. While the processor thread runs (during
        start()), the packet is only put in self.queue: a fast call, so
        the capture never waits for the console. Called outside start()
        (no processor thread), the packet is handled at once.
        Input: packet, a Scapy packet.
        Output: none; see handle_packet() for what is printed.
        """
        if self.worker is not None:
            self.queue.put(packet)
        else:
            self.handle_packet(packet)

    def handle_packet(self, packet: Any) -> None:
        """Handle one captured packet: save it, describe it, dump it.

        Runs in the processor thread (or directly, see _process_packet).
        The steps are independent: an error in one of them never skips
        the others nor stops the capture.
        Input: packet, a Scapy packet.
        Output: none.
                0. The packet is counted in self.stats by protocol.
                1. With an output file, the packet is appended to it.
                2. The packet is delegated to the right processor
                   (TCPProcessor, UDPProcessor or ICMPProcessor), which
                   prints its summary line; other packets have no line.
                   With a search text, "[ALERT] Payload Match found!"
                   follows when the payload contains it.
                3. In verbose mode, hexdump(packet) is printed after the
                   line, for every packet.
        """
        self._save_packet(packet)
        try:
            processor = self.get_processor(packet)
        except PACKET_ERRORS:  # unreadable packet: counted as "Other"
            processor = None
        self._count_packet(processor.name if processor else None)
        try:
            if processor is not None:
                processor.process(packet)
            else:  # no summary line, but the payload is still searched
                print_alert_if_match(packet, self.search)
        except PACKET_ERRORS as error:  # a bad packet must not stop sniffing
            print(f"[ERROR] Could not read packet: {error}", file=sys.stderr)
        if self.verbose:
            try:
                print_hexdump(packet)
            except PACKET_ERRORS as error:  # a bad dump must not stop sniffing
                print(f"[ERROR] Could not dump packet: {error}",
                      file=sys.stderr)

    def _open_writer(self) -> bool:
        """Open the .pcap writer once, before sniffing.

        The file is opened in append mode (packets are added at the end
        of an existing capture) with buffered writes (sync=False):
        opening the file for every packet would be slow.
        Input: none (uses self.output_file).
        Output: True if the file is ready, False otherwise (the error,
                e.g. missing folder or permission denied, is printed on
                stderr).
        """
        if PcapWriter is None:
            print("[ERROR] PcapWriter is not available "
                  "(is Scapy installed?).", file=sys.stderr)
            return False
        try:
            try:
                self.pcap_writer = PcapWriter(self.output_file, append=True,
                                              sync=False)
            except TypeError:  # a simpler writer without these options
                self.pcap_writer = PcapWriter(self.output_file)
        except (OSError, ValueError) as error:
            print(f"[ERROR] Cannot open '{self.output_file}': {error}",
                  file=sys.stderr)
            self.pcap_writer = None
            return False
        return True

    def _save_packet(self, packet: Any) -> None:
        """Append a packet to the .pcap file, if one is open.

        Input: packet, a Scapy packet.
        Output: none; nothing happens without an open writer. Errors are
                printed on stderr and the capture goes on.
        """
        if self.pcap_writer is None:
            return
        try:
            self.pcap_writer.write(packet)
        except PACKET_ERRORS as error:  # a write error must not stop it
            print(f"[ERROR] Could not save packet: {error}", file=sys.stderr)

    def _close_writer(self) -> None:
        """Flush the buffered packets to disk and close the .pcap writer.

        Input: none.
        Output: none; the writer is set back to None, and on success
                "[INFO] Packets saved to FILE" is printed. An error while
                closing is printed on stderr.
        """
        if self.pcap_writer is None:
            return
        try:
            self.pcap_writer.close()
            print(f"[INFO] Packets saved to {self.output_file}", flush=True)
        except OSError as error:
            print(f"[ERROR] Cannot save the capture: {error}",
                  file=sys.stderr)
        self.pcap_writer = None


def packet_handler(packet: Any) -> None:
    """Describe one packet with default settings (kept for old callers).

    Input: packet, a Scapy packet.
    Output: none; same as Sniffer().handle_packet(packet): prints the
            summary line of the packet (no file, no hex dump).
    """
    Sniffer().handle_packet(packet)


def parse_arguments(argv: Optional[List[str]] = None) -> argparse.Namespace:
    """Read the command-line options.

    Input: argv, the arguments to parse (None reads sys.argv), e.g.
           ["-i", "eth0", "-f", "icmp"].
    Output: a Namespace with interface, filter, write and search (each a
            str or None) and verbose (bool). Wrong options print the usage and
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
    parser.add_argument("-s", "--search", default=None, metavar="TEXT",
                        help='alert when a payload contains TEXT '
                             '(e.g. "password")')
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    """Start PySniffer: read options, check privileges, sniff until Ctrl+C.

    Input: argv, the command-line arguments (None reads sys.argv).
    Output: the exit code: 0 on success, 1 on error.
    """
    arguments = parse_arguments(argv)
    print(INIT_MESSAGE, flush=True)
    if not has_root_privileges():
        print("[ERROR] Root privileges required. Run: sudo ./sniffer.py",
              file=sys.stderr)
        return 1
    sniffer = Sniffer(arguments.interface, arguments.filter,
                      arguments.write, verbose=arguments.verbose,
                      search=arguments.search)
    return 0 if sniffer.start() else 1


if __name__ == "__main__":
    if main() != 0:
        sys.exit(1)
