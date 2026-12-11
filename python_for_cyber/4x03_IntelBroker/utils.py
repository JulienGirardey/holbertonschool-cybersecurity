#!/usr/bin/env python3
"""IntelBroker utils: shared settings and small helpers.

Verbosity and status messages, readable source names, the "Unavailable"
error marker, process output decoding and the JSON file cache
(cache.json, 1 hour per IP and per API).
"""
import json
import sys
import time
from typing import Optional

JSON_INDENT = 2
NO_DATA = "No data"
UNAVAILABLE = "Unavailable"
UNKNOWN_STATUS = "unknown"
CACHE_FILE = "cache.json"
CACHE_TTL_SECONDS = 3600
SOURCE_DISPLAY_NAMES = {
    "virustotal": "VirusTotal",
    "shodan": "Shodan",
    "abuseipdb": "AbuseIPDB",
}
QUIET = 0
NORMAL = 1
VERBOSE = 2
verbosity = NORMAL


def log_status(message: str, level: int = NORMAL) -> None:
    """Print a status message if the verbosity level allows it.

    Levels: QUIET (0, -q) shows nothing, NORMAL (1, default) shows the
    main steps, VERBOSE (2, -v) adds details such as timings.

    Input: message (str), e.g. "[+] Nmap finished."; level (int), the
           minimum verbosity needed to show it.
    Output: none (prints on stdout).
    """
    if verbosity >= level:
        print(message, flush=True)


def display_name(api_name: str) -> str:
    """Return the readable name of an API, e.g. "VirusTotal".

    Input: api_name (str), e.g. "virustotal".
    Output: the display name (str); the api_name itself if unknown.
    """
    return SOURCE_DISPLAY_NAMES.get(api_name, api_name)


def unavailable_result() -> dict:
    """Build the answer used when an API failed.

    Input: none.
    Output: a new dict {"error": "Unavailable"}.
    """
    return {"error": UNAVAILABLE}


def is_unavailable(api_data) -> bool:
    """Tell whether an API answer is an error instead of real data.

    Input: api_data, the answer of one API (normally a dict).
    Output: True if it is not a dict or holds an "error" key
            (e.g. {"error": "Unavailable"}), False otherwise.
    """
    return not isinstance(api_data, dict) or "error" in api_data


def decode_output(raw_output) -> str:
    """Turn a process output (bytes or str) into text.

    Input: raw_output (bytes, str or None).
    Output: the text (str); "" for None.
    """
    if raw_output is None:
        return ""
    if isinstance(raw_output, bytes):
        return raw_output.decode("utf-8", errors="replace")
    return raw_output


def load_cache(cache_path: str = CACHE_FILE) -> dict:
    """Load the API cache from its JSON file.

    The cache looks like:
    {"1.2.3.4": {"virustotal": {"timestamp": 1765000000.0,
                                "data": {...}}, ...}, ...}

    Input: cache_path (str), the cache file (cache.json by default).
    Output: the cache (dict); an empty dict if the file does not exist
            or is not valid JSON (a [WARNING] line is printed then).
    """
    try:
        with open(cache_path, "r", encoding="utf-8") as cache_file:
            cache = json.load(cache_file)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as error:
        print(f"[WARNING] Ignoring unreadable cache {cache_path}: {error}",
              file=sys.stderr)
        return {}
    return cache if isinstance(cache, dict) else {}


def save_cache(cache: dict, cache_path: str = CACHE_FILE) -> bool:
    """Write the API cache to its JSON file.

    Input: cache (dict), the whole cache; cache_path (str), the file.
    Output: True if the file was written, False otherwise (a
            [WARNING] line is printed: the scan still works).
    """
    try:
        with open(cache_path, "w", encoding="utf-8") as cache_file:
            json.dump(cache, cache_file, indent=JSON_INDENT)
            cache_file.write("\n")
    except (OSError, TypeError, ValueError) as error:
        print(f"[WARNING] Could not save the cache {cache_path}: {error}",
              file=sys.stderr)
        return False
    return True


def get_cached_result(cache: dict, ip: str, api_name: str,
                      now: Optional[float] = None) -> Optional[dict]:
    """Return a cached API answer if it is younger than one hour.

    Input: cache (dict); ip (str); api_name (str), e.g. "virustotal";
           now (float), the current time in seconds (time.time() if
           None).
    Output: the cached answer (dict) if the IP is in the cache for this
            API AND its timestamp is less than CACHE_TTL_SECONDS old;
            None otherwise (missing, expired or malformed entry).
    """
    if now is None:
        now = time.time()
    ip_entry = cache.get(ip)
    if not isinstance(ip_entry, dict):
        return None
    entry = ip_entry.get(api_name)
    if not isinstance(entry, dict):
        return None
    timestamp = entry.get("timestamp")
    data = entry.get("data")
    if not isinstance(timestamp, (int, float)) or not isinstance(data, dict):
        return None
    if now - timestamp >= CACHE_TTL_SECONDS:
        return None
    return data


def store_in_cache(cache: dict, ip: str, api_name: str, data: dict,
                   now: Optional[float] = None) -> None:
    """Put a fresh API answer in the cache, with its timestamp.

    Input: cache (dict), changed in place; ip (str); api_name (str);
           data (dict), the API answer; now (float), the current time
           in seconds (time.time() if None).
    Output: none.
    """
    if now is None:
        now = time.time()
    if not isinstance(cache.get(ip), dict):
        cache[ip] = {}
    cache[ip][api_name] = {"timestamp": now, "data": data}
