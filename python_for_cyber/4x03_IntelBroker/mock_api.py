#!/usr/bin/env python3
"""Mock Threat Intelligence API server for IntelBroker.

Simulates the VirusTotal, Shodan and AbuseIPDB APIs on localhost:5000,
so the tool can be tested without real accounts or API keys.

Routes (GET):
    /virustotal/<ip>  -> {"ip", "reputation_score", "malicious"}
    /shodan/<ip>      -> {"ip", "ports", "os", "isp"}
    /abuseipdb/<ip>   -> {"ip", "abuse_confidence_score", "reports"}
Any other path returns {"error": "Unknown API"}.
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import random


class MockHandler(BaseHTTPRequestHandler):
    """Answer every GET request with fake threat intelligence JSON."""

    def do_GET(self):
        """Build a random JSON answer for the requested API and IP.

        Input: the request path, e.g. "/virustotal/8.8.8.8".
        Output: an HTTP 200 response with a JSON body.
        """
        self.send_response(200)
        self.send_header('Content-type', 'application/json')
        self.end_headers()
        ip = self.path.split('/')[-1]

        if "virustotal" in self.path:
            score = random.randint(0, 10)
            data = {"ip": ip, "reputation_score": score,
                    "malicious": score > 5}
        elif "shodan" in self.path:
            ports = [80, 443, 22, 8080]
            data = {"ip": ip,
                    "ports": random.sample(ports, k=random.randint(1, 3)),
                    "os": "Linux", "isp": "CloudNet"}
        elif "abuseipdb" in self.path:
            data = {"ip": ip,
                    "abuse_confidence_score": random.randint(0, 100),
                    "reports": random.randint(0, 50)}
        else:
            data = {"error": "Unknown API"}

        self.wfile.write(json.dumps(data).encode())


if __name__ == "__main__":
    server = HTTPServer(('localhost', 5000), MockHandler)
    print("Mock API Server running on port 5000...")
    server.serve_forever()
