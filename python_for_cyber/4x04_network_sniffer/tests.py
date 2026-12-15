#!/usr/bin/env python3
"""Unit tests for PySniffer (sniffer.py), without any network.

The packets are built by hand with Scapy (e.g. IP(src="1.1.1.1") /
TCP(dport=80)) and given straight to the processors and to the Sniffer:
no live traffic, no network card and no root privileges are needed.
sniff(), hexdump() and PcapWriter are replaced by mocks when needed.
Usage: python3 tests.py        (or: python3 -m unittest -v tests)
Input: none.
Output: the unittest report on stderr; exit code 0 if every test passes.
"""
import io
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from typing import Any, Callable, List, Tuple
from unittest import mock

import sniffer

try:
    from scapy.all import ICMP, IP, TCP, UDP, ARP, Ether, Raw, rdpcap
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

NEEDS_SCAPY = unittest.skipUnless(SCAPY_AVAILABLE, "Scapy is not installed")


def run_silently(function: Callable[..., Any],
                 *arguments: Any) -> Tuple[Any, str]:
    """Call a function and capture what it prints on stdout.

    Input: function, the function to call; arguments, its arguments.
    Output: (the value returned by the function, the text printed on
            stdout during the call).
    """
    captured = io.StringIO()
    with redirect_stdout(captured):
        result = function(*arguments)
    return result, captured.getvalue()


def fake_sniff_with(packets: List[Any]) -> Callable[..., None]:
    """Build a fake sniff() that "captures" the given packets.

    Input: packets, the packets to hand to the callback.
    Output: a function usable as sniff(): it calls prn(packet) for every
            packet, then raises KeyboardInterrupt, like a user Ctrl+C.
    """
    def fake_sniff(**options: Any) -> None:
        """Feed the packets to the callback, then simulate Ctrl+C."""
        for packet in packets:
            options["prn"](packet)
        raise KeyboardInterrupt
    return fake_sniff


@NEEDS_SCAPY
class TestTCPProcessor(unittest.TestCase):
    """TCPProcessor must extract the IP addresses, ports and flags."""

    def setUp(self) -> None:
        """Build the fake packet from the task: 1.1.1.1 -> port 80."""
        self.packet = IP(src="1.1.1.1", dst="2.2.2.2") / TCP(
            sport=4444, dport=80, flags="S")
        self.processor = sniffer.TCPProcessor()

    def test_can_process_tcp(self) -> None:
        """A TCP packet is accepted, UDP and ICMP packets are not."""
        self.assertTrue(self.processor.can_process(self.packet))
        self.assertFalse(self.processor.can_process(IP() / UDP()))
        self.assertFalse(self.processor.can_process(IP() / ICMP()))

    def test_extracts_source_ip(self) -> None:
        """The source and destination IPs come from the IP layer."""
        source, destination = self.processor.addresses(self.packet)
        self.assertEqual(source, "1.1.1.1")
        self.assertEqual(destination, "2.2.2.2")

    def test_extracts_ports_and_flags(self) -> None:
        """The line holds both ports, as numbers, and the SYN flag."""
        line = self.processor.describe(self.packet)
        self.assertEqual(
            line, "[TCP] 1.1.1.1:4444 -> 2.2.2.2:80 | Flags: S")

    def test_task_packet(self) -> None:
        """IP(src="1.1.1.1")/TCP(dport=80): right IP and port."""
        packet = IP(src="1.1.1.1") / TCP(dport=80)
        line = self.processor.describe(packet)
        self.assertTrue(line.startswith("[TCP] 1.1.1.1:"))
        self.assertIn(":80 |", line)

    def test_process_prints_and_returns_line(self) -> None:
        """process() prints the line and returns the same text."""
        captured = io.StringIO()
        with redirect_stdout(captured):
            line = self.processor.process(self.packet)
        self.assertEqual(captured.getvalue(), line + "\n")


@NEEDS_SCAPY
class TestOtherProcessors(unittest.TestCase):
    """UDPProcessor and ICMPProcessor describe their own protocol."""

    def test_udp_line(self) -> None:
        """A UDP packet gives "[UDP] SRC -> DST"."""
        packet = IP(src="192.168.1.5", dst="8.8.8.8") / UDP(dport=53)
        processor = sniffer.UDPProcessor()
        self.assertTrue(processor.can_process(packet))
        self.assertEqual(processor.describe(packet),
                         "[UDP] 192.168.1.5 -> 8.8.8.8")

    def test_icmp_line(self) -> None:
        """An ICMP packet gives "[ICMP] SRC -> DST"."""
        packet = IP(src="192.168.1.5", dst="1.1.1.1") / ICMP()
        processor = sniffer.ICMPProcessor()
        self.assertTrue(processor.can_process(packet))
        self.assertEqual(processor.describe(packet),
                         "[ICMP] 192.168.1.5 -> 1.1.1.1")

    def test_base_class_is_abstract(self) -> None:
        """The base PacketProcessor cannot describe a packet."""
        with self.assertRaises(NotImplementedError):
            sniffer.PacketProcessor().describe(IP() / UDP())

    def test_non_ip_packet_is_rejected(self) -> None:
        """An ARP packet has no IP layer: no processor accepts it."""
        packet = Ether() / ARP()
        for processor in sniffer.Sniffer().processors:
            self.assertFalse(processor.can_process(packet))


@NEEDS_SCAPY
class TestPayloadSearch(unittest.TestCase):
    """The --search option finds a text in the Raw payload."""

    def test_match_prints_alert(self) -> None:
        """A cleartext password in the payload raises the alert."""
        packet = IP() / TCP(dport=21) / Raw(b"PASS password123\r\n")
        _, output = run_silently(sniffer.TCPProcessor("password").process,
                                 packet)
        self.assertIn(sniffer.ALERT_MESSAGE, output)

    def test_no_match_no_alert(self) -> None:
        """Without the text, or without a payload, there is no alert."""
        processor = sniffer.TCPProcessor("password")
        for packet in (IP() / TCP() / Raw(b"hello"), IP() / TCP()):
            _, output = run_silently(processor.process, packet)
            self.assertNotIn(sniffer.ALERT_MESSAGE, output)

    def test_binary_payload_does_not_crash(self) -> None:
        """Bytes that are not UTF-8 are skipped, not an exception."""
        packet = IP() / UDP() / Raw(b"\xff\xfe secret \x80")
        self.assertTrue(sniffer.payload_contains(packet, "secret"))
        self.assertFalse(sniffer.payload_contains(packet, None))


@NEEDS_SCAPY
class TestSniffer(unittest.TestCase):
    """The Sniffer delegates, counts and saves without real network."""

    def setUp(self) -> None:
        """Prepare a small mixed capture."""
        self.packets = [Ether() / IP() / TCP(), Ether() / IP() / TCP(),
                        Ether() / IP() / UDP(), Ether() / IP() / ICMP(),
                        Ether() / ARP()]

    def test_settings_are_stored(self) -> None:
        """__init__ keeps the interface, the filter and the file."""
        capture = sniffer.Sniffer("eth0", "tcp port 80", "out.pcap")
        self.assertEqual(capture.interface, "eth0")
        self.assertEqual(capture.filter_str, "tcp port 80")
        self.assertEqual(capture.output_file, "out.pcap")

    def test_delegates_to_right_processor(self) -> None:
        """Each packet goes to the processor of its protocol."""
        capture = sniffer.Sniffer()
        self.assertIsInstance(capture._get_processor(IP() / TCP()),
                              sniffer.TCPProcessor)
        self.assertIsInstance(capture._get_processor(IP() / UDP()),
                              sniffer.UDPProcessor)
        self.assertIsInstance(capture._get_processor(IP() / ICMP()),
                              sniffer.ICMPProcessor)
        self.assertIsNone(capture._get_processor(Ether() / ARP()))

    def test_start_counts_packets_and_stops_cleanly(self) -> None:
        """start() passes the options to sniff() and fills the stats."""
        capture = sniffer.Sniffer("eth0", "ip")
        fake_sniff = mock.Mock(side_effect=fake_sniff_with(self.packets))
        with mock.patch.object(sniffer, "sniff", fake_sniff):
            result, output = run_silently(capture.start)
        self.assertTrue(result)
        options = fake_sniff.call_args.kwargs
        self.assertEqual(options["iface"], "eth0")
        self.assertEqual(options["filter"], "ip")
        self.assertEqual(capture.stats,
                         {"TCP": 2, "UDP": 1, "ICMP": 1, "Other": 1})
        self.assertIn(sniffer.STOP_MESSAGE, output)
        self.assertLess(output.index("[UDP]"),
                        output.index(sniffer.STOP_MESSAGE))

    def test_queue_keeps_capture_order(self) -> None:
        """With the processor thread, lines keep the capture order."""
        packets = [IP(src=f"10.0.0.{number}") / UDP()
                   for number in range(1, 51)]
        with mock.patch.object(sniffer, "sniff",
                               side_effect=fake_sniff_with(packets)):
            _, output = run_silently(sniffer.Sniffer().start)
        sources = [line.split()[1] for line in output.splitlines()
                   if line.startswith("[UDP]")]
        self.assertEqual(sources, [f"10.0.0.{number}"
                                   for number in range(1, 51)])

    def test_verbose_calls_hexdump(self) -> None:
        """In verbose mode, hexdump() runs once per packet."""
        with mock.patch.object(sniffer, "hexdump") as fake_hexdump:
            run_silently(sniffer.Sniffer(verbose=True)._process_packet,
                         IP() / TCP())
        fake_hexdump.assert_called_once()

    def test_write_saves_every_packet(self) -> None:
        """--write saves every captured packet in the .pcap file."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "capture.pcap")
            with mock.patch.object(sniffer, "sniff",
                                   side_effect=fake_sniff_with(self.packets)):
                run_silently(sniffer.Sniffer(output_file=path).start)
            self.assertTrue(os.path.getsize(path) > 0)
            self.assertEqual(len(rdpcap(path)), len(self.packets))

    def test_bad_output_folder_returns_false(self) -> None:
        """A .pcap path in a missing folder is an error, not a crash."""
        capture = sniffer.Sniffer(output_file="/no/such/folder/x.pcap")
        with mock.patch("sys.stderr", new_callable=io.StringIO) as errors:
            result, _ = run_silently(capture.start)
        self.assertFalse(result)
        self.assertIn("[ERROR] Cannot open", errors.getvalue())

    def test_permission_error_is_reported(self) -> None:
        """Without root, sniff() fails with a readable message."""
        with mock.patch.object(sniffer, "sniff",
                               side_effect=PermissionError), \
                mock.patch("sys.stderr", new_callable=io.StringIO) as errors:
            result, _ = run_silently(sniffer.Sniffer().start)
        self.assertFalse(result)
        self.assertIn("Permission denied", errors.getvalue())


class TestArguments(unittest.TestCase):
    """The command-line options are read correctly (no Scapy needed)."""

    def test_defaults(self) -> None:
        """Without options: no interface, filter, file, search."""
        arguments = sniffer.parse_arguments([])
        self.assertIsNone(arguments.interface)
        self.assertIsNone(arguments.filter)
        self.assertIsNone(arguments.write)
        self.assertIsNone(arguments.search)
        self.assertFalse(arguments.verbose)

    def test_all_options(self) -> None:
        """Short options fill every field."""
        arguments = sniffer.parse_arguments(
            ["-i", "eth0", "-f", "icmp", "-w", "a.pcap", "-v",
             "-s", "password"])
        self.assertEqual(arguments.interface, "eth0")
        self.assertEqual(arguments.filter, "icmp")
        self.assertEqual(arguments.write, "a.pcap")
        self.assertTrue(arguments.verbose)
        self.assertEqual(arguments.search, "password")


if __name__ == "__main__":
    unittest.main()
