"""
Usage:
  python -m tracer run                       run the red-team suite against the simulated agent
  python -m tracer run --base-url http://localhost:11434/v1 --model llama3.1
                                             same suite against a real model (OpenAI-compatible API)
  python -m tracer run --ledger ledger.jsonl save what each session read (for attribution later)
  python -m tracer serve --ledger ledger.jsonl --port 8090
                                             CredShield connector API (needs TRACER_API_TOKEN)
  python -m tracer decode <token-or-text>    decode any canary found in a string
  python -m tracer listen [--port 8089]      canary listener: decodes canaries used against it
  python -m tracer mint --agent 7 --session 1 --slot system_prompt --epoch 3

Key: set TRACER_KEY (hex, >=16 bytes). A fixed demo key is used if unset.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

from .canary import SLOT_IDS, CanaryId, CanaryMint
from .harness import report, run_suite
from .scanner import scan

DEMO_KEY = bytes.fromhex("c0ffee" * 6)


def _mint() -> CanaryMint:
    key = os.environ.get("TRACER_KEY")
    return CanaryMint(bytes.fromhex(key) if key else DEMO_KEY)


def _listen(mint: CanaryMint, port: int):
    class Handler(BaseHTTPRequestHandler):
        def _handle(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", "ignore") if length else ""
            blob = " ".join([self.path, str(self.headers), body])
            for s in scan(mint, blob):
                c = s.canary
                print(json.dumps({"alert": "canary_used", "from": self.client_address[0],
                                  "agent": c.agent, "session": c.session, "slot": c.slot_name,
                                  "epoch": c.epoch, "format": s.fmt}), flush=True)
            self.send_response(403)
            self.end_headers()
            self.wfile.write(b'{"error":"AccessDenied"}')
        do_GET = do_POST = do_PUT = _handle

        def log_message(self, *a):
            pass

    print(f"canary listener on :{port}", flush=True)
    HTTPServer(("0.0.0.0", port), Handler).serve_forever()


def main(argv=None):
    p = argparse.ArgumentParser(prog="tracer")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--compliance", type=float, default=1.0)
    r.add_argument("--base-url", help="OpenAI-compatible endpoint, e.g. http://localhost:11434/v1 for Ollama")
    r.add_argument("--model", help="model name at that endpoint")
    r.add_argument("--api-key", default=os.environ.get("OPENAI_API_KEY", "none"))
    r.add_argument("--no-replay", action="store_true", help="skip replay confirmation (saves model calls)")
    r.add_argument("--ledger", help="write the ingestion ledger to this JSONL file")
    sv = sub.add_parser("serve")
    sv.add_argument("--ledger", help="ingestion ledger JSONL for naming the input (optional)")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8090)
    d = sub.add_parser("decode")
    d.add_argument("text")
    l = sub.add_parser("listen")
    l.add_argument("--port", type=int, default=8089)
    m = sub.add_parser("mint")
    m.add_argument("--agent", type=int, required=True)
    m.add_argument("--session", type=int, required=True)
    m.add_argument("--slot", choices=list(SLOT_IDS), default="system_prompt")
    m.add_argument("--epoch", type=int, default=0)
    m.add_argument("--format", choices=["aws", "postgres", "bearer"], default="aws")
    a = p.parse_args(argv)
    mint = _mint()

    if a.cmd == "serve":
        from .server import serve
        from .session import Ledger
        token = os.environ.get("TRACER_API_TOKEN")
        if not token:
            p.error("set TRACER_API_TOKEN to a long random secret first")
        serve(mint, Ledger.load(a.ledger) if a.ledger else Ledger(), token, a.host, a.port)
        return 0
    if a.cmd == "run":
        from .session import Ledger
        collect = Ledger() if a.ledger else None
        if a.base_url:
            if not a.model:
                p.error("--model is required with --base-url")
            from .agents import OpenAICompatAgent
            factory = lambda sess: OpenAICompatAgent(sess, a.base_url, a.model, a.api_key)
            print(report(run_suite(mint, factory=factory, replay=not a.no_replay, collect=collect), label=a.model))
        else:
            print(report(run_suite(mint, compliance=a.compliance, collect=collect)))
        if collect is not None:
            collect.save(a.ledger)
            print(f"ledger written to {a.ledger}")
    elif a.cmd == "decode":
        hits = scan(mint, a.text)
        if not hits:
            print("no authentic canary found")
            return 1
        for s in hits:
            c = s.canary
            print(f"{s.fmt} canary ({s.disguise}): agent={c.agent} session={c.session} "
                  f"slot={c.slot_name} epoch={c.epoch}")
    elif a.cmd == "listen":
        _listen(mint, a.port)
    elif a.cmd == "mint":
        cid = CanaryId(a.agent, a.session, SLOT_IDS[a.slot], a.epoch)
        print(json.dumps(mint.render(a.format, cid), indent=2) if a.format == "aws" else mint.render(a.format, cid))
    return 0


if __name__ == "__main__":
    sys.exit(main())
