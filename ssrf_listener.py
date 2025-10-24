#!/usr/bin/env python3
"""
ssrf_listener.py
Minimal SSRF callback listener. Prints received requests to stdout.

Usage:
    python3 ssrf_listener.py --host 0.0.0.0 --port 8000
"""
from http.server import BaseHTTPRequestHandler, HTTPServer
import argparse
import json

class SSRFHandler(BaseHTTPRequestHandler):
    def _log_and_respond(self):
        print(f"\n--- Incoming SSRF request ---")
        print(f"Path: {self.path}")
        print("Headers:")
        for k, v in self.headers.items():
            print(f"  {k}: {v}")
        length = int(self.headers.get("Content-Length", 0))
        if length:
            body = self.rfile.read(length).decode(errors="replace")
            print("Body:")
            print(body)
        # respond minimally
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"OK")

    def do_GET(self):
        self._log_and_respond()

    def do_POST(self):
        self._log_and_respond()

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=8000)
    args = p.parse_args()

    server = HTTPServer((args.host, args.port), SSRFHandler)
    print(f"[+] SSRF listener running on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Stopping listener")
        server.server_close()

if __name__ == "__main__":
    main()
