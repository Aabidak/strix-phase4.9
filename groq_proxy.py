#!/usr/bin/env python3
"""Transparent forwarder from port 9090 (legacy Groq proxy port) -> Strix Unified Auto-Router (9092).
Ensures already-running Strix sessions on :9090 immediately get zero-413 payload caps & 12-model failover.
"""

import json
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROUTER_BASE = "http://127.0.0.1:9092"
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
MODULE_LIFECYCLE_STATUS = "redundant"  # Phase 4.8.1: Superseded directly by strix_router.py (:9092); retained for rollback safety.


class ForwardHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def _forward(self, method: str):
        length = int(self.headers.get("Content-Length", 0))
        if length < 0 or length > 16 * 1024 * 1024:
            self.send_response(413)
            self.end_headers()
            return
        body = self.rfile.read(length) if length > 0 else None
        headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in ("host", "connection", "transfer-encoding")
        }
        req = urllib.request.Request(ROUTER_BASE + self.path, data=body, headers=headers, method=method)
        try:
            with _LOCAL_OPENER.open(req, timeout=180) as resp:
                self.send_response(resp.status)
                for k, v in resp.getheaders():
                    if k.lower() not in ("content-length", "transfer-encoding", "connection"):
                        self.send_header(k, v)
                self.send_header("Connection", "close")
                self.end_headers()
                while True:
                    chunk = resp.read(2048)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
        except urllib.error.HTTPError as e:
            try:
                err = e.read()
                ecode = e.code
            finally:
                e.close()
            self.send_response(ecode)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(err)
        except Exception as e:
            err = json.dumps({"error": {"message": f"Router forward error: {e}"}}).encode("utf-8")
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(err)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(err)

    def do_GET(self):
        self._forward("GET")

    def do_POST(self):
        self._forward("POST")


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 9090
    ThreadingHTTPServer.allow_reuse_address = True
    ThreadingHTTPServer(("127.0.0.1", port), ForwardHandler).serve_forever()
