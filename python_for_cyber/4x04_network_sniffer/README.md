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
Ether / IP / TCP 192.168.1.5:54321 > 1.1.1.1:http S
Ether / IP / UDP 192.168.1.5:ntp > 8.8.8.8:ntp
...
```
`sniff(count=5, prn=packet_handler)` captures 5 packets. Scapy calls the
callback `packet_handler(packet)` once for every packet, and it prints
`packet.summary()`.

## 🛡️ Error handling
| Situation | Message |
|-----------|---------|
| Not root | `[ERROR] Root privileges required. Run: sudo ./sniffer.py` |
| Permission refused by the OS | `[ERROR] Permission denied. Run PySniffer with sudo.` |
| Scapy not installed | `[ERROR] Scapy is not installed. Run: pip install scapy` |
| Ctrl+C | `[INFO] Capture stopped by user.` |
| Unreadable packet | `[ERROR] Could not read packet: ...` (the capture goes on) |

## ⚖️ Legal
Only sniff networks you own or are authorized to monitor.

## 📁 Files
| File | Role |
|------|------|
| `sniffer.py` | Entry point: `packet_handler()` callback + `sniff()` |
| `requirements.txt` | Dependencies (`scapy`) |
| `.gitignore` | Ignores `venv/`, Python caches and `.pcap` captures |
| `README.md` | This documentation |
