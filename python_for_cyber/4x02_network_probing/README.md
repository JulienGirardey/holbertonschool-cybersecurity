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
```

## ⚠️ Legal
Only scan targets you are authorized to scan (localhost or the provided container).

## 📁 Files
| File | Role |
|------|------|
| `net_probe.py` | Main script |
| `requirements.txt` | Dependencies (standard library only) |
| `.gitignore` | Ignores `venv/` and caches |
| `README.md` | This documentation |
