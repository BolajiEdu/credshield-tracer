"""
CredShield connector: a small HTTP API that turns any text CredShield finds
(a paste, a breach dump, a repo commit, a listener log) into attribution.

  POST /v1/sightings   {"source": "pastebin.com/xyz", "text": "...anything..."}
       Authorization: Bearer <TRACER_API_TOKEN>
  ->   {"hits": [{"agent": 7, "agent_name": "TreasuryBot", "session": 101,
                  "slot": "system_prompt", "epoch": 2, "format": "aws",
                  "disguise": "plain", "prime_suspect": {...}, "summary": "..."}]}

  GET  /v1/health      -> {"ok": true}

CredShield calls this endpoint whenever its monitoring finds credential-shaped
text. Forged or random keys come back as {"hits": []}. Standard library only.
"""
from __future__ import annotations

import hmac
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .attribution import attribute
from .canary import CanaryMint
from .session import Ledger, external_sighting

MAX_BODY = 1_000_000  # 1 MB per request


def make_handler(mint: CanaryMint, ledger: Ledger, token: str, on_hit=None):
    class Handler(BaseHTTPRequestHandler):
        def _send(self, code: int, obj: dict):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/v1/health":
                return self._send(200, {"ok": True})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path != "/v1/sightings":
                return self._send(404, {"error": "not found"})
            supplied = self.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            if not token or not hmac.compare_digest(supplied, token):
                return self._send(401, {"error": "unauthorised"})
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._send(413 if length > MAX_BODY else 400, {"error": "bad body size"})
            try:
                data = json.loads(self.rfile.read(length))
                source, text = str(data.get("source", "unknown")), str(data["text"])
            except (ValueError, KeyError, TypeError):
                return self._send(400, {"error": "expected JSON with 'text' and optional 'source'"})
            hits = []
            for alert in external_sighting(mint, ledger, text, channel=source):
                a = attribute(alert, ledger)
                p = a.prime_suspect
                hits.append({
                    "agent": a.agent_id, "agent_name": a.agent_name, "session": a.session_id,
                    "slot": a.slot, "epoch": a.epoch, "format": alert.sighting.fmt,
                    "disguise": alert.sighting.disguise, "source": source,
                    "prime_suspect": ({"epoch": p.epoch, "source": p.source, "kind": p.kind,
                                       "sha256": p.sha256} if p else None),
                    "summary": a.summary()})
            if hits and on_hit:
                on_hit(hits)
            self._send(200, {"hits": hits})

        def log_message(self, *args):
            pass

    return Handler


def serve(mint: CanaryMint, ledger: Ledger, token: str, host: str = "127.0.0.1", port: int = 8090):
    def log(hits):
        for h in hits:
            print(json.dumps({"alert": "canary_sighting", **h}), flush=True)
    httpd = ThreadingHTTPServer((host, port), make_handler(mint, ledger, token, on_hit=log))
    print(f"CredShield connector listening on http://{host}:{port}/v1/sightings", flush=True)
    httpd.serve_forever()
