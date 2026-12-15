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
```bash
$ ./sniffer.py
[INFO] PySniffer initialized.
```
Sniffing live traffic needs root privileges (`sudo`).

## ⚖️ Legal
Only sniff networks you own or are authorized to monitor.

## 📁 Files
| File | Role |
|------|------|
| `sniffer.py` | Entry point of PySniffer |
| `requirements.txt` | Dependencies (`scapy`) |
| `.gitignore` | Ignores `venv/`, Python caches and `.pcap` captures |
| `README.md` | This documentation |
