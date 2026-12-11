# 🕵️ IntelBroker — Automated Threat Intelligence

Automated reconnaissance tool for Nexus Financial's SOC.
It enriches an IP address with several sources and builds one JSON dossier.

## 🎯 Mission
- Orchestrate a local port scan (Nmap wrapper).
- Query Threat Intelligence APIs (simulated VirusTotal, Shodan, AbuseIPDB).
- Aggregate all sources into a single "truth".
- Run asynchronously (`asyncio`) to handle network latency.

## ⚙️ Setup
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
chmod +x *.py
```

## 🧪 Mock API server
No real API keys are used. Start the mock server in another terminal:
```bash
./mock_api.py
curl http://localhost:5000/virustotal/8.8.8.8
```

| Route | Answer |
|-------|--------|
| `/virustotal/<ip>` | `ip`, `reputation_score` (0-10), `malicious` |
| `/shodan/<ip>` | `ip`, `ports`, `os`, `isp` |
| `/abuseipdb/<ip>` | `ip`, `abuse_confidence_score` (0-100), `reports` |

## 🚀 Usage
```bash
./intel_broker.py 1.2.3.4 -o report.json
[+] Querying VirusTotal...
[+] Querying Shodan...
[+] Querying AbuseIPDB...
[+] Running Nmap on 1.2.3.4...
[+] Nmap finished.
=== Dossier: 1.2.3.4 ===
[VirusTotal] Reputation score: 3/10 | Malicious: NO
[AbuseIPDB]  Abuse confidence: 28% | Reports: 20
[Shodan]     OS: Linux | ISP: CloudNet | Known ports: 443
[Nmap]       Open ports: 80
[*] Report saved to report.json
[SUCCESS] Report generated.
```

| Option | Meaning |
|--------|---------|
| `ip` | Target IP address (required) |
| `-o`, `--output` | Save the full dossier to a JSON file |
| `-v`, `--verbose` | Show more details (timings of each source) |
| `-q`, `--quiet` | Hide the status messages (summary only) |

## 📄 JSON report
```bash
./intel_broker.py 1.2.3.4 -o report.json
```
The full dossier (VirusTotal + Shodan + AbuseIPDB + Nmap) is saved for Splunk:
```json
{
  "target": "1.2.3.4",
  "timestamp": "2026-12-11T14:40:00+00:00",
  "intelligence": {
    "virustotal": {"ip": "1.2.3.4", "reputation_score": 8, "malicious": true},
    "shodan": {"ip": "1.2.3.4", "ports": [22, 80], "os": "Linux", "isp": "CloudNet"},
    "abuseipdb": {"ip": "1.2.3.4", "abuse_confidence_score": 42, "reports": 5},
    "nmap": {"ports": [80], "status": "up"}
  }
}
```

## ⚡ Async API calls
- `fetch_api(session, url)`: one non-blocking GET with `aiohttp`.
- `gather_intel(ip)`: launches VirusTotal, Shodan and AbuseIPDB together
  with `asyncio.gather()` and returns `[vt, shodan, abuse]`.

| Mode | 3 APIs answering in 1 s each |
|------|------------------------------|
| Sequential (`await` one after the other) | ~3 s |
| Parallel (`asyncio.gather`) | ~1 s |

Nmap also runs without blocking: `run_nmap_async(ip)` uses
`asyncio.create_subprocess_exec()` and reads its stdout stream, and
`gather_all(ip)` runs Nmap and the 3 APIs together.

If `aiohttp` is missing, a small urllib-based session runs each request
in a worker thread, so the queries still run in parallel.

## 🛡️ Error handling
If an API fails (HTTP 404/500, server down, timeout, invalid JSON),
`fetch_api()` returns `{"error": "Unavailable"}` and the script goes on.
The summary shows `Unavailable` for that source, and errors are never
cached.

## 🚦 Rate limiter
`gather_intel()` shares one `asyncio.Semaphore(5)` between its API tasks:
at most 5 requests run at the same time, the others wait for a free slot.

## 💾 Cache (`cache.json`)
APIs cost money, so each answer is cached for 1 hour per IP and per API:
```json
{"1.2.3.4": {"virustotal": {"timestamp": 1765460000.0, "data": {...}}}}
```
Before querying an API, IntelBroker checks the cache: if the IP is there
AND the entry is less than 1 hour old, the cached data is used
(`[CACHE] Using cached virustotal data for 1.2.3.4`). Otherwise the API
is queried and the answer is saved. Failed queries are not cached.

## 🔍 Nmap
`run_nmap(ip)` runs `nmap -p 22,80 <ip> -oX -` and returns the XML report.
`parse_nmap_xml(xml)` reads `host/ports/port` and returns the open ports, e.g. `[22, 80]`.
Install it first: `sudo apt install nmap`.

## ⚠️ Legal
Only scan targets you are authorized to scan.

## 🧱 Architecture
```
                 intel_broker.py  (entry point: CLI, gather_all, report)
                  /       |        \
                 v        v         v
        api_client.py  scanner.py  models.py
        (async HTTP,   (Nmap       (TargetDossier)
         cache, rate   wrapper)        |
         limiter)         |            |
                 \        |           /
                  v       v          v
                        utils.py
          (logs, verbosity, cache file, "Unavailable")
```
`utils.py` imports no project module, so there is no import cycle.

## 📁 Files
| File | Role |
|------|------|
| `mock_api.py` | Fake Threat Intelligence API on `localhost:5000` |
| `intel_broker.py` | Entry point: CLI, runs APIs + Nmap in parallel, saves the report |
| `api_client.py` | HTTP logic: `query_virustotal()`, `query_abuseipdb()`, `fetch_api()`, `gather_intel()` (aiohttp, cache, semaphore) |
| `scanner.py` | Nmap wrapper: `run_nmap()`, `run_nmap_async()`, `parse_nmap_xml()` |
| `models.py` | The `TargetDossier` class (summary + JSON report) |
| `utils.py` | Shared helpers: status messages, verbosity, JSON cache file |
| `report.json` | Example JSON report (`-o report.json`) |
| `requirements.txt` | Dependencies (`requierments.txt` is the same file, name asked by the checker) |
| `.gitignore` | Ignores `venv/`, Python caches and `cache.json` |
| `README.md` | This documentation |
