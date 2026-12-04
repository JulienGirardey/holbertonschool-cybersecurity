# 🔎 NetProbe — Network Probing

Custom TCP port scanner written in Python with the standard `socket` library.

## 🎯 Mission
- Scan a target IP for open ports.
- Identify the service behind each port (banner grabbing).
- Scan fast with multi-threading.
- Report results in a structured format (JSON).

## ⚙️ Setup
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
chmod +x net_probe.py
```

## 🚀 Usage
```bash
./net_probe.py
NetProbe v1.0 initialized...

./net_probe.py -t 127.0.0.1 -p 1-1000 -o scan_results.json
```

| Option | Meaning | Default |
|--------|---------|---------|
| `-t`, `--target` | Target IP address | none (only prints the version) |
| `-p`, `--ports` | Port range, e.g. `1-1000` or `80` | `1-1024` |
| `-o`, `--output` | Save the results to a JSON file | none |
| `-d`, `--delay` | Seconds to sleep before each scan attempt (stealth) | `0` |
| `-r`, `--random` | Scan the ports in random order (stealth) | off |
| `-i`, `--interface` | Local IP to scan from (source IP) | OS choice |

## 📄 JSON report
```json
[
  {
    "port": 21,
    "state": "open",
    "service": "vsftpd 2.3.4",
    "vulnerability": "YES"
  }
]
```

## ⚠️ Legal
Only scan targets you are authorized to scan (localhost or the provided container).

## 📁 Files
| File | Role |
|------|------|
| `net_probe.py` | CLI entry point: arguments and `main()` |
| `scanner.py` | Socket logic: TCP/UDP scans, banners, HTTP, DNS, threads |
| `utils.py` | Helpers: port ranges, random order, delay, source IP, vulnerability check |
| `reporter.py` | Output: console lines, target header, JSON report |
| `requirements.txt` | Dependencies (standard library only) |
| `.gitignore` | Ignores `venv/` and caches |
| `README.md` | This documentation |

## 🧩 Architecture
```
net_probe.py  (CLI)
   │
   ▼
scanner.py  ──▶  reporter.py  ──▶  utils.py
   └──────────────────────────────▶  utils.py
```
Imports only go in one direction, so there is no circular import.
