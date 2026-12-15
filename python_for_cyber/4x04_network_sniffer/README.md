# 🐍 PySniffer: Network Sniffer with Scapy

> "Traffic never lies. People do." — Network Analyst

## 🎯 Mission
Nexus Financial suspects a data leak. **PySniffer** is a lightweight
packet sniffer written in Python with [Scapy](https://scapy.net). It will:

1. Sniff traffic on a specific interface.
2. Filter packets with BPF filters (e.g. `tcp port 80`).
3. Display a live summary: `[TCP] 192.168.1.5:54321 -> 10.0.0.1:80 | Flags: S | Seq: 12345`
4. Save interesting packets to a `.pcap` file.

## ⚙️ Setup
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## 🚀 Usage
Sniffing live traffic needs root privileges:
```bash
$ sudo venv/bin/python sniffer.py
[INFO] PySniffer initialized.
[TCP] 192.168.1.5:49812 -> 1.1.1.1:80 | Flags: S
[UDP] 192.168.1.5 -> 8.8.8.8
[ICMP] 192.168.1.5 -> 1.1.1.1
...
^C[INFO] Stopping capture...
[INFO] Capture statistics:
...
```
`sniff(prn=packet_handler)` has no `count`: it captures packets forever,
like `tail -f`, until you press **Ctrl+C**. Scapy calls the callback
`packet_handler(packet)` once for every packet.

## 🎛️ Options
| Option | Role | Example |
|--------|------|---------|
| `-i`, `--interface` | Interface to sniff on (default: Scapy's default one) | `-i eth0` |
| `-f`, `--filter` | BPF filter: only matching packets are captured | `-f "tcp port 80"` |
| `-w`, `--write` | Save the packets to a `.pcap` file (for Wireshark) | `-w output.pcap` |
| `-v`, `--verbose` | Print the hex dump of each packet (like `tcpdump -X`) | `-v` |
| `-s`, `--search` | Alert when a payload contains a text (DPI) | `-s "password"` |

```bash
$ sudo ./sniffer.py --filter "icmp"          # only ping packets
$ sudo ./sniffer.py -i eth0 -f "tcp port 80"  # only HTTP on eth0
```
Both values are passed to `sniff(iface=..., filter=..., prn=packet_handler)`.

## 💾 Saving to a .pcap file
```bash
$ sudo ./sniffer.py -f "tcp port 80" --write output.pcap
...
[INFO] Stopping capture...
[INFO] Packets saved to output.pcap
$ wireshark output.pcap
```
`sniff()` cannot append to a file by itself, so the callback does it:
`packet_handler` calls `save_packet()`, which uses a global
`scapy.utils.PcapWriter`.

**Why not `wrpcap(file, packet, append=True)` in the callback?**
It opens and closes the file for **every** packet: slow on a busy
network. The better way:

| ❌ Slow | ✅ PySniffer |
|---------|-------------|
| Open + write + close the file for each packet | Open the file **once** before `sniff()` |
| One disk write per packet | Buffered writes (`sync=False`), flushed at the end |
| | Closed in a `finally` block: saved even after Ctrl+C or an error |

The file is opened in **append** mode: a new capture is added to the end
of an existing `.pcap` file. Every captured packet is saved, even the
ones that are not printed (ARP, IPv6...).

## 🔬 Verbose mode (hex dump)
With `-v`, each line is followed by `hexdump(packet)`: the raw bytes, like
`tcpdump -X`.
```
[TCP] 192.168.1.5:49812 -> 1.1.1.1:80 | Flags: PA
0000  45 00 00 38 00 01 00 00 40 06 B7 10 C0 A8 01 05  E..8....@.......
0010  01 01 01 01 C2 94 00 50 00 00 00 00 00 00 00 00  .......P........
0020  50 18 20 00 37 92 00 00 47 45 54 20 2F 20 48 54  P. .7...GET / HT
0030  54 50 2F 31 2E 31 0D 0A                          TP/1.1..
```
| Column | Meaning |
|--------|---------|
| `0000` | Offset: position of the first byte of the line |
| `45 00 00 38 ...` | 16 bytes in hexadecimal (`45` = IPv4, header of 20 bytes) |
| `E..8....@...` | The same bytes as text (`.` = not printable) |

Clear-text protocols (HTTP, FTP, Telnet) can be read in the last column.

In verbose mode the dump is printed for **every** captured packet, even
when it has no summary line (ARP, IPv6...) or cannot be parsed.

## 🚨 Payload search (Deep Packet Inspection)
```bash
$ sudo ./sniffer.py -f "tcp port 80" --search "password"
[TCP] 192.168.1.5:54430 -> 10.0.0.1:80 | Flags: PA
[ALERT] Payload Match found!
```
1. The processor checks `packet.haslayer(Raw)`: the `Raw` layer holds the
   application data (HTTP request, FTP command...).
2. `packet[Raw].load` is **bytes**: it is decoded with
   `.decode("utf-8", errors="ignore")`, so binary or encrypted data never
   raises `UnicodeDecodeError`.
3. If the text is in the payload (case-sensitive), the alert follows
   the summary line.

⚠️ Only clear-text protocols can be searched (HTTP, FTP, Telnet, SMTP):
HTTPS / SSH payloads are encrypted, so passwords are not visible there.

## 📊 Statistics
The `Sniffer` keeps a dictionary `stats = {"TCP": 0, "UDP": 0, "ICMP": 0,
"Other": 0}`. The callback adds 1 for every packet (`Other` = ARP, IPv6,
other IP protocols, unreadable packets). When you press Ctrl+C:
```
[INFO] Stopping capture...
[INFO] Capture statistics:
Protocol | Packets
---------+--------
TCP      |     100
UDP      |      50
ICMP     |       3
Other    |       7
---------+--------
Total    |     160
```

## 🧪 BPF filters (Berkeley Packet Filter)
The filter runs **in the kernel**, before Python: unwanted packets never
reach the script, so it stays fast on a busy network.

| Filter | Captures |
|--------|----------|
| `icmp` | Ping packets |
| `tcp port 80` | HTTP traffic |
| `udp port 53` | DNS queries |
| `host 10.0.0.1` | Traffic to or from 10.0.0.1 |
| `src host 192.168.1.5` | Traffic sent by 192.168.1.5 |
| `tcp and not port 22` | TCP except SSH |
| `tcp[tcpflags] & tcp-syn != 0` | Packets with the SYN flag |

## 🧅 Protocol dispatcher
A Scapy packet is a stack of layers: `Ether / IP / TCP / Raw`.
`packet_handler` reads them like this:

1. `packet.haslayer(IP)`: no IP layer (ARP, IPv6...) means the packet is ignored.
2. `packet.haslayer(TCP)`, then `UDP`, then `ICMP`: this gives the protocol.
3. `packet[IP].src` and `packet[IP].dst`: the addresses, printed as `[PROTOCOL] SRC -> DST`.

Any other IP protocol (GRE, ESP...) is ignored.

## 🚩 TCP details
For TCP, the line also shows the ports (`sport`, `dport`) and the flags:
`[TCP] 192.168.1.5:49812 -> 1.1.1.1:80 | Flags: S`

| Flag | Name | Meaning |
|------|------|---------|
| `S` | SYN | Opens a connection |
| `A` | ACK | Acknowledges data |
| `SA` | SYN-ACK | The server accepts the connection |
| `P` | PSH | Sends the data now |
| `F` | FIN | Closes the connection |
| `R` | RST | Resets (kills) the connection |

## 🛡️ Error handling
| Situation | Message |
|-----------|---------|
| Not root | `[ERROR] Root privileges required. Run: sudo ./sniffer.py` |
| Permission refused by the OS | `[ERROR] Permission denied. Run PySniffer with sudo.` |
| Scapy not installed | `[ERROR] Scapy is not installed. Run: pip install scapy` |
| Ctrl+C | `[INFO] Stopping capture...` (clean exit, code 0) |
| Invalid BPF filter | `[ERROR] Invalid BPF filter '...': ...` |
| Unknown interface | `[ERROR] Invalid interface '...': ...` |
| Payload not valid UTF-8 | Bytes skipped, no crash |
| `.pcap` file cannot be opened | `[ERROR] Cannot open '...': ...` |
| Unreadable packet | `[ERROR] Could not read packet: ...` (the capture goes on) |

## 🧱 Architecture: the `Sniffer` class
```
Sniffer(interface, filter_str, output_file, verbose=False)
│  state: interface, filter_str, output_file, verbose,
│         search, pcap_writer, stats, processors, queue, worker
│         packet_count = sum(stats) (property)   (no global variables)
│
├── start()                 open .pcap → start thread 2 → sniff(...) → stop thread 2 → close .pcap
│   └── _run_capture()      sniff(iface, filter, prn=self._process_packet)
│                           + readable errors, "[INFO] Stopping capture..."
├── _process_packet(pkt)    callback (thread 1): queue.put(pkt)
├── _process_queue()       thread 2: queue.get() → handle_packet(pkt)
├── handle_packet(pkt)     save → count → processor.process() → hex dump
├── get_processor(pkt)    first processor whose can_process() is True
├── _open_writer()          PcapWriter(output_file, append=True, sync=False)
├── _save_packet(pkt)       writer.write(pkt)
└── _close_writer()         writer.close() → "[INFO] Packets saved to ..."

Sniffer.processors = [TCPProcessor(), UDPProcessor(), ICMPProcessor()]
Pure helpers (no state): has_layer(), print_hexdump()
main(): parse_arguments() → root check → Sniffer(...).start()
```
```python
from sniffer import Sniffer

sniffer = Sniffer("eth0", "tcp port 80", "output.pcap", verbose=True)
sniffer.start()   # runs until Ctrl+C
```
**Why a class?** The settings and the open file belong to one object, so
two captures can run with different settings, and each part (capture,
display, saving) can be tested alone. Methods starting with `_` are
internal: only `start()` is meant to be called from outside.

## ⚡ Performance: producer / consumer with a Queue
`print()` is slow (blocking I/O). If the callback prints, Scapy waits for
the console and packets can be **dropped** on a busy network. So capture
and processing are split into two threads:

```
 Thread 1: sniffer (main)            Thread 2: "PacketProcessor"
 sniff(prn=_process_packet)          _process_queue()
   │ queue.put(packet)  ⚡ fast         │ packet = queue.get()
   └──────────▶ [ Queue (FIFO) ] ───────┘ handle_packet(packet)
                                          save → count → print → hexdump
 Ctrl+C → queue.put(STOP_SIGNAL) → join(): every queued packet is printed,
          then "[INFO] Stopping capture..." + statistics, then .pcap closed
```

| Measure (500 packets, 1 ms of printing each) | Before | With the Queue |
|---|---|---|
| Time spent inside the sniff callback | 578 ms | **0.3 ms** |
| Thread that parses and prints | MainThread | PacketProcessor |

The behaviour is unchanged: same lines, same order, same statistics,
same `.pcap` file. The processor thread is the only one that updates
`stats` and writes the file, so no lock is needed. `queue.Queue` is
thread-safe, and `threading` is enough here: the work waits on I/O.

## 🎭 Protocol processors (polymorphism)
Instead of an `if protocol == "TCP" ... elif ...` block, each protocol
has its own class. They all share the same interface:

```
                 PacketProcessor  (base class)
                 ├── can_process(packet) → bool
                 ├── process(packet)     → prints + returns the line
                 └── describe(packet)    → NotImplementedError
                 /        |          \
      TCPProcessor   UDPProcessor   ICMPProcessor
      ports + flags  addresses      addresses
```
```python
processor = sniffer.get_processor(packet)   # TCP, UDP or ICMP processor
processor.process(packet)                    # same call for every protocol
```
The `Sniffer` does not know which protocol it handles: it delegates.
To support a new protocol (e.g. DNS), write a new subclass and add it
to `Sniffer.processors`: no other code changes (**Open/Closed principle**).

## 🧪 Unit tests
`tests.py` checks the parsing logic **without network** (no live traffic,
no root): packets are built by hand with Scapy and mocks replace
`sniff()`, `hexdump()` and the console.
```bash
$ venv/bin/python tests.py          # or: python3 -m unittest -v tests
......................
Ran 22 tests in 0.026s

OK
```
```python
packet = IP(src="1.1.1.1") / TCP(dport=80)        # fake packet
line = TCPProcessor().describe(packet)
assert line.startswith("[TCP] 1.1.1.1:") and ":80 |" in line
```
| Test class | What it checks |
|------------|----------------|
| `TestTCPProcessor` | Source / destination IP, ports, flags, `process()` output |
| `TestOtherProcessors` | UDP and ICMP lines, abstract base class, non-IP packets |
| `TestPayloadSearch` | `[ALERT]` on a match, no alert otherwise, binary payloads |
| `TestSniffer` | Delegation, `sniff()` options, stats, queue order, hexdump, `.pcap`, errors |
| `TestArguments` | `-i`, `-f`, `-w`, `-v`, `-s` |

Without Scapy, the tests that need it are skipped instead of failing.

## ✨ Code quality
```bash
$ venv/bin/pip install pylint flake8
$ venv/bin/python -m flake8 sniffer.py tests.py        # no output = no error
$ venv/bin/python -m pylint sniffer.py tests.py
Your code has been rated at 10.00/10
```
| Warning (before: 9.68/10) | Fix |
|---------------------------|-----|
| `broad-exception-caught` (×7) | Catch precise errors: `PACKET_ERRORS = (AttributeError, IndexError, KeyError, TypeError, ValueError, RuntimeError, OSError, struct.error, Scapy_Exception)` |
| `protected-access` (×6) | Methods used from outside are public: `get_processor()`, `handle_packet()` |
| `too-many-instance-attributes` (11/7) | `packet_count` became a property (`sum(stats)`); the 10 others are the real state of a capture, so the rule is disabled for `Sniffer` only, with a comment |

One `broad-except` is kept on purpose, with a comment: the last safety net
of the processor thread. If that thread died, the queue would never be
emptied and `join()` would wait forever.

## ⚖️ Legal
Only sniff networks you own or are authorized to monitor.

## 📁 Files
| File | Role |
|------|------|
| `sniffer.py` | Entry point: the `Sniffer` class (capture, display, `.pcap`) and the CLI |
| `tests.py` | Unit tests (`unittest` + mocks, no network) |
| `requirements.txt` | Dependencies (`scapy`) |
| `.gitignore` | Ignores `venv/`, Python caches and `.pcap` captures |
| `README.md` | This documentation |
