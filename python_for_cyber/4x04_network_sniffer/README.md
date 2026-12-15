# 🐍 PySniffer

![Python](https://img.shields.io/badge/python-3.8%2B-blue?logo=python&logoColor=white)
![Scapy](https://img.shields.io/badge/scapy-2.5%2B-orange)
![Tests](https://img.shields.io/badge/tests-22%20passing-brightgreen)
![Pylint](https://img.shields.io/badge/pylint-10.00%2F10-brightgreen)
![Code style](https://img.shields.io/badge/code%20style-PEP8-black)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey?logo=linux&logoColor=white)

> "Traffic never lies. People do." — Network Analyst

A lightweight, terminal-only packet sniffer written in Python with
[Scapy](https://scapy.net). It is Tshark-like: it captures, filters and
dissects live traffic, and it saves what matters to a `.pcap` file.

---

## 📖 Description

Nexus Financial suspects a data leak: a server talks to a suspicious IP.
**PySniffer** is a small tool you can drop on a server that has **no GUI**
(no Wireshark) to watch that traffic in real time.

| Feature | Option | Details |
|---------|--------|---------|
| 👂 Live capture | `-i eth0` | Listens on one interface, without stopping, until **Ctrl+C** |
| 🧪 BPF filters | `-f "tcp port 80"` | The kernel filters the packets before Python sees them |
| 🧅 Protocol dissection | — | TCP (ports + flags), UDP, ICMP |
| 💾 `.pcap` export | `-w out.pcap` | Opens in Wireshark; appends, buffered writes |
| 🔬 Hex dump | `-v` | Raw bytes after each line, like `tcpdump -X` |
| 🚨 Payload search (DPI) | `-s "password"` | `[ALERT] Payload Match found!` when the text is in the payload |
| 📊 Statistics | — | Packets per protocol, printed when the capture stops |
| ⚡ No dropped packets | — | Capture and printing run in two threads (see Architecture) |

Sample output:
```
[TCP] 192.168.1.5:54321 -> 10.0.0.1:80 | Flags: S
[UDP] 192.168.1.5 -> 8.8.8.8
[ICMP] 192.168.1.5 -> 1.1.1.1
```

---

## ⚙️ Installation

Requirements: Linux (Kali, ParrotOS, Ubuntu), Python 3.8+, root access to
sniff.

```bash
git clone https://github.com/<your-user>/holbertonschool-cybersecurity.git
cd holbertonschool-cybersecurity/python_for_cyber/4x04_network_sniffer
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Check the installation (no root needed):
```bash
python3 tests.py
```

---

## 🚀 Usage

Sniffing needs root privileges. Run the script with the Python of the
venv, through `sudo`:

```bash
sudo venv/bin/python sniffer.py [-i IFACE] [-f "BPF"] [-w FILE.pcap] [-v] [-s TEXT]
```

| Option | Role | Example |
|--------|------|---------|
| `-i`, `--interface` | Interface to sniff on (default: Scapy's default one) | `-i eth0` |
| `-f`, `--filter` | BPF filter: only matching packets are captured | `-f "tcp port 80"` |
| `-w`, `--write` | Append the packets to a `.pcap` file | `-w output.pcap` |
| `-v`, `--verbose` | Print the hex dump of each packet | `-v` |
| `-s`, `--search` | Alert when a payload contains a text | `-s "password"` |
| `-h`, `--help` | Show the help | `-h` |

### Examples
```bash
# Everything on the default interface
sudo venv/bin/python sniffer.py

# Only pings
sudo venv/bin/python sniffer.py --filter "icmp"

# HTTP on eth0, saved for Wireshark
sudo venv/bin/python sniffer.py -i eth0 -f "tcp port 80" -w http.pcap

# Hunt for cleartext passwords, with hex dumps
sudo venv/bin/python sniffer.py -f "tcp port 21 or tcp port 80" -s "PASS" -v
```

### A full session
```
$ sudo venv/bin/python sniffer.py -f "tcp port 80" -s "password" -w http.pcap
[INFO] PySniffer initialized.
[TCP] 192.168.1.5:54430 -> 10.0.0.1:80 | Flags: S
[TCP] 10.0.0.1:80 -> 192.168.1.5:54430 | Flags: SA
[TCP] 192.168.1.5:54430 -> 10.0.0.1:80 | Flags: A
[TCP] 192.168.1.5:54430 -> 10.0.0.1:80 | Flags: PA
[ALERT] Payload Match found!
^C[INFO] Stopping capture...
[INFO] Capture statistics:
Protocol | Packets
---------+--------
TCP      |       4
UDP      |       0
ICMP     |       0
Other    |       0
---------+--------
Total    |       4
[INFO] Packets saved to http.pcap
```

### Useful BPF filters
| Filter | Captures |
|--------|----------|
| `icmp` | Ping packets |
| `tcp port 80` | HTTP traffic |
| `udp port 53` | DNS queries |
| `host 10.0.0.1` | Traffic to or from 10.0.0.1 |
| `src host 192.168.1.5` | Traffic sent by 192.168.1.5 |
| `tcp and not port 22` | TCP except SSH |
| `tcp[tcpflags] & tcp-syn != 0` | Packets with the SYN flag |

### TCP flags
| Flag | Name | Meaning |
|------|------|---------|
| `S` | SYN | Opens a connection |
| `SA` | SYN-ACK | The server accepts the connection |
| `A` | ACK | Acknowledges data |
| `P` | PSH | Sends the data now |
| `F` | FIN | Closes the connection |
| `R` | RST | Resets (kills) the connection |

### Reading the hex dump (`-v`)
```
0000  45 00 00 38 00 01 00 00 40 06 B7 10 C0 A8 01 05  E..8....@.......
0020  50 18 20 00 37 92 00 00 47 45 54 20 2F 20 48 54  P. .7...GET / HT
 ▲     ▲                                                ▲
 │     └ 16 bytes in hexadecimal                         └ same bytes as text
 └ offset
```

---

## 🧱 Architecture

### Thread / Queue design (producer / consumer)

`print()` is **blocking I/O**: it is slow. If Scapy's callback printed each
packet itself, Scapy would wait for the console, and on a busy network
the kernel buffer would fill up and **drop packets**. So capturing and
processing are split between two threads that talk through a `Queue`:

```
 Thread 1 — sniffer (main thread)         Thread 2 — "PacketProcessor"
 sniff(prn=_process_packet)               _process_queue()
   │                                          │
   │  queue.put(packet)   ⚡ ~1 µs             │  packet = queue.get()
   └────────▶ [  queue.Queue (FIFO)  ] ───────┘  handle_packet(packet):
                                                  save → count → print → hexdump

 Ctrl+C ─▶ queue.put(STOP_SIGNAL) ─▶ worker.join()
          (every queued packet is printed first, in order)
       ─▶ "[INFO] Stopping capture..." + statistics ─▶ .pcap closed
```

- **Thread 1** only puts packets in the queue: it is never slowed down.
- **Thread 2** does the slow work (parsing, printing, writing the file).
- `queue.Queue` is **thread-safe**, and only thread 2 touches the
  statistics and the `.pcap` writer, so no lock is needed.
- `threading` (not `multiprocessing`) is enough: the work waits on I/O.
- Thread 2 is a **daemon**: it can never keep the program alive by itself.

| 500 packets, 1 ms of printing each | Callback in the main thread | With the Queue |
|---|---|---|
| Time spent inside the sniff callback | 578 ms | **0.3 ms** |

### Classes

```
Sniffer(interface, filter_str, output_file, verbose=False, search=None)
├── start()               open .pcap → start thread 2 → sniff() → stop thread 2 → close .pcap
├── _process_packet(pkt)  sniff callback (thread 1): queue.put(pkt)
├── _process_queue()      thread 2 loop: queue.get() → handle_packet(pkt)
├── handle_packet(pkt)    save → count in stats → processor.process() → hex dump
├── get_processor(pkt)    first processor whose can_process() is True
└── stats                 {"TCP": n, "UDP": n, "ICMP": n, "Other": n}

PacketProcessor (base class, Strategy pattern)
├── can_process(pkt) → bool
├── process(pkt)     → prints the line (+ [ALERT] on a payload match)
└── describe(pkt)    → NotImplementedError
    ├── TCPProcessor    "[TCP] SRC:PORT -> DST:PORT | Flags: X"
    ├── UDPProcessor    "[UDP] SRC -> DST"
    └── ICMPProcessor   "[ICMP] SRC -> DST"
```

**Polymorphism:** the `Sniffer` calls `processor.process(packet)` without
knowing the protocol. To add DNS, write a `DNSProcessor` subclass and add
it to `Sniffer.processors`: nothing else changes (Open/Closed principle).

Use it from Python:
```python
from sniffer import Sniffer

Sniffer("eth0", "tcp port 80", "output.pcap", verbose=True).start()
```

---

## 🛡️ Error handling

PySniffer never crashes with a raw Python traceback:

| Situation | Message |
|-----------|---------|
| Not root | `[ERROR] Root privileges required. Run: sudo ./sniffer.py` |
| Permission refused by the OS | `[ERROR] Permission denied. Run PySniffer with sudo.` |
| Scapy not installed | `[ERROR] Scapy is not installed. Run: pip install scapy` |
| Invalid BPF filter | `[ERROR] Invalid BPF filter '...': ...` |
| Unknown interface | `[ERROR] Invalid interface '...': ...` |
| `.pcap` file cannot be opened | `[ERROR] Cannot open '...': ...` |
| Payload not valid UTF-8 | Bytes skipped, no crash |
| Unreadable packet | `[ERROR] Could not read packet: ...` (the capture goes on) |
| Ctrl+C | `[INFO] Stopping capture...` + statistics (exit code 0) |

---

## 🧪 Tests & code quality

```bash
python3 tests.py                                  # 22 unit tests, no network, no root
pip install pylint flake8
python3 -m flake8 sniffer.py tests.py             # no output = no error
python3 -m pylint sniffer.py tests.py             # 10.00/10
```
The tests build packets by hand (`IP(src="1.1.1.1") / TCP(dport=80)`) and
replace `sniff()`, `hexdump()` and the console with mocks.

---

## ⚖️ Legal

Only sniff networks you own or are **explicitly authorized** to monitor.
Capturing other people's traffic without permission is illegal in most
countries. Cleartext protocols (HTTP, FTP, Telnet) expose passwords:
prefer HTTPS, SFTP and SSH.

## 📁 Files

| File | Role |
|------|------|
| `sniffer.py` | The tool: `Sniffer` class, protocol processors, CLI |
| `tests.py` | Unit tests (`unittest` + mocks, no network) |
| `requirements.txt` | Dependencies (`scapy`) |
| `.gitignore` | Ignores `venv/`, Python caches and `.pcap` captures |
| `README.md` | This documentation |

## 👤 Author

Holberton School student — `python_for_cyber/4x04_network_sniffer`.
