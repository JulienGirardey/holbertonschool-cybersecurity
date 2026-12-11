#!/usr/bin/env python3
"""IntelBroker models: the TargetDossier class.

The dossier gathers everything known about one target (VirusTotal,
AbuseIPDB, Shodan, Nmap), builds the console summary and the JSON
intelligence report.
"""
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

from utils import NO_DATA, UNAVAILABLE, UNKNOWN_STATUS, is_unavailable


def format_virustotal(vt_data: dict) -> str:
    """Describe a VirusTotal answer in one line.

    Input: vt_data (dict), a valid VirusTotal answer.
    Output: e.g. "Reputation score: 8/10 | Malicious: YES".
    """
    malicious = "YES" if vt_data.get("malicious") else "NO"
    return (f"Reputation score: {vt_data.get('reputation_score', '?')}/10"
            f" | Malicious: {malicious}")


def format_abuseipdb(abuse_data: dict) -> str:
    """Describe an AbuseIPDB answer in one line.

    Input: abuse_data (dict), a valid AbuseIPDB answer.
    Output: e.g. "Abuse confidence: 42% | Reports: 5".
    """
    confidence = abuse_data.get("abuse_confidence_score", "?")
    return (f"Abuse confidence: {confidence}%"
            f" | Reports: {abuse_data.get('reports', '?')}")


def format_shodan(shodan_data: dict) -> str:
    """Describe a Shodan answer in one line.

    Input: shodan_data (dict), a valid Shodan answer.
    Output: e.g. "OS: Linux | ISP: CloudNet | Known ports: 22, 80".
    """
    known_ports = ", ".join(
        str(port) for port in shodan_data.get("ports", []))
    return (f"OS: {shodan_data.get('os', '?')}"
            f" | ISP: {shodan_data.get('isp', '?')}"
            f" | Known ports: {known_ports or 'none'}")


def describe_source(api_data, formatter) -> str:
    """Describe one intelligence source for the dossier summary.

    Input: api_data, the answer of the source; formatter, the function
           that describes a valid answer (e.g. format_virustotal).
    Output: "Unavailable" if the source failed, "No data" if it gave
            nothing, else the formatter's text.
    """
    if not api_data:
        return NO_DATA
    if is_unavailable(api_data):
        return UNAVAILABLE
    return formatter(api_data)


@dataclass
class TargetDossier:
    """All the intelligence gathered about one target IP.

    Every attribute has a default, so a dossier can be created empty
    (TargetDossier()), with the IP only (TargetDossier("1.2.3.4")),
    or with all its data, by position or by name.

    Attributes:
        ip (str): the target IP address ("" if not set yet).
        vt_data (dict): the VirusTotal answer ({} if none).
        abuse_data (dict): the AbuseIPDB answer ({} if none).
        nmap_ports (list): the open ports found by nmap ([] if none).
        shodan_data (dict): the Shodan answer ({} if none).
        nmap_status (str): the host status seen by nmap ("up", "down"
            or "unknown").
    """

    ip: str = ""
    vt_data: dict = field(default_factory=dict)
    abuse_data: dict = field(default_factory=dict)
    nmap_ports: list = field(default_factory=list)
    shodan_data: dict = field(default_factory=dict)
    nmap_status: str = UNKNOWN_STATUS

    def __post_init__(self) -> None:
        """Replace missing (None) data with empty containers.

        Input: none (uses the attributes set by the constructor).
        Output: none.
        """
        if self.ip is None:
            self.ip = ""
        if self.vt_data is None:
            self.vt_data = {}
        if self.abuse_data is None:
            self.abuse_data = {}
        if self.nmap_ports is None:
            self.nmap_ports = []
        if self.shodan_data is None:
            self.shodan_data = {}
        if self.nmap_status is None:
            self.nmap_status = UNKNOWN_STATUS

    def to_dict(self) -> dict:
        """Return the dossier as a plain dictionary.

        Input: none.
        Output: {"ip", "vt_data", "abuse_data", "nmap_ports",
                "shodan_data", "nmap_status"} (dict).
        """
        return asdict(self)

    def to_report(self) -> dict:
        """Build the JSON intelligence report of the dossier (for Splunk).

        Input: none.
        Output: {"target": ip, "timestamp": ISO 8601 UTC time,
                 "intelligence": {"virustotal", "shodan", "abuseipdb",
                 "nmap": {"ports", "status"}}} (dict).
        """
        return {
            "target": self.ip,
            "timestamp": datetime.now(timezone.utc).isoformat(
                timespec="seconds"),
            "intelligence": {
                "virustotal": self.vt_data,
                "shodan": self.shodan_data,
                "abuseipdb": self.abuse_data,
                "nmap": {"ports": self.nmap_ports,
                         "status": self.nmap_status},
            },
        }

    def summary(self) -> str:
        """Build a human-readable summary of the dossier.

        Input: none.
        Output: a multi-line summary (str): one line per source; a
                source that failed shows "Unavailable", a source that
                gave nothing shows "No data".
        """
        lines = [f"=== Dossier: {self.ip} ==="]
        lines.append("[VirusTotal] " + describe_source(
            self.vt_data, format_virustotal))
        lines.append("[AbuseIPDB]  " + describe_source(
            self.abuse_data, format_abuseipdb))
        lines.append("[Shodan]     " + describe_source(
            self.shodan_data, format_shodan))
        if self.nmap_ports:
            ports = ", ".join(str(port) for port in self.nmap_ports)
            lines.append(f"[Nmap]       Open ports: {ports}")
        else:
            lines.append("[Nmap]       Open ports: none")
        return "\n".join(lines)

    def print_summary(self) -> None:
        """Print the summary of the dossier on stdout.

        Input: none.
        Output: none (prints the summary).
        """
        print(self.summary())

    def __str__(self) -> str:
        """Return the summary, so print(dossier) shows it.

        Input: none.
        Output: the summary (str).
        """
        return self.summary()
