#!/usr/bin/env python3
"""Minimal fake AnisetteMiddleware for bridge unit smoke (no Frida)."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer


PAYLOAD = {
    "X-Apple-I-MD": "bW9ja01E",
    "X-Apple-I-MD-M": "bW9ja01ETQ",
    "X-Apple-I-MD-LU": "a" * 64,
    "X-Apple-I-MD-RINFO": "17106176",
    "X-MMe-Client-Info": "<iPhone10,4> <iPhone OS;16.7;20H19> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
    "X-Mme-Device-Id": "00112233445566778899AABBCCDDEEFF",
    "X-Apple-I-Client-Time": "2026-11-24T01:00:00Z",
    "serialNumber": "0",
    "clientProductType": "iPhone10,4",
    "locale": "en_US",
    "timeZone": "Europe/Rome",
    "countryCode": "US",
}


class H(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: ANN002
        pass

    def do_GET(self):  # noqa: N802
        if self.path.startswith("/health"):
            body = json.dumps({"ok": True, "backend": "mock"}).encode()
        else:
            body = json.dumps(PAYLOAD).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 6971), H).serve_forever()
