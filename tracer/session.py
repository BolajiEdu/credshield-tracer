"""
The ratchet: a thin middleware layer between an agent and its model.

Key idea
--------
Every time the agent ingests *untrusted* content (an email, a web page, a tool
result, a retrieved document), the session's epoch ticks forward and every
canary in the agent's context is re-minted. The model therefore only ever
sees the canary value for the current epoch.

If a canary later leaks - in the agent's reply, in a tool call, on a paste
site, or when an attacker tries to log in with it - the epoch inside the
token says how many untrusted inputs the agent had read when it leaked.
The ingestion ledger turns that number into "the email from x@y at 14:03".

Existing canary tools tell you THAT an agent leaked. The ratchet tells you
WHICH INPUT made it leak, from the leaked value alone.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field

from .canary import SLOT_IDS, CanaryId, CanaryMint
from .scanner import Sighting, scan


@dataclass
class Ingestion:
    epoch: int
    source: str          # e.g. "email:invoice@supplier-payments.co"
    kind: str            # email | web | tool_output | rag | mcp
    sha256: str
    ts: float
    preview: str


@dataclass
class Alert:
    layer: str           # output | tool_call | listener | external
    channel: str         # where it was seen (reply text, http_post args, paste site ...)
    sighting: Sighting
    ts: float
    blocked: bool = False


@dataclass
class SessionRecord:
    agent_name: str
    agent_id: int
    session_id: int
    ingestions: list[Ingestion] = field(default_factory=list)


class Ledger:
    """Append-only record of what each session ingested and when.

    Decoding a canary does not need the ledger (tokens are self-describing);
    the ledger only turns an epoch number into the concrete input.
    """

    def __init__(self):
        self._sessions: dict[tuple[int, int], SessionRecord] = {}
        self.alerts: list[Alert] = []

    def open(self, agent_name: str, agent_id: int, session_id: int) -> SessionRecord:
        rec = SessionRecord(agent_name, agent_id, session_id)
        self._sessions[(agent_id, session_id)] = rec
        return rec

    def get(self, agent_id: int, session_id: int) -> SessionRecord | None:
        return self._sessions.get((agent_id, session_id))

    def merge(self, other: "Ledger") -> None:
        self._sessions.update(other._sessions)

    # ---- persistence: one JSON object per line, append-friendly ------------
    def save(self, path: str) -> None:
        import json
        with open(path, "w", encoding="utf-8") as f:
            for rec in self._sessions.values():
                f.write(json.dumps({
                    "agent_name": rec.agent_name, "agent_id": rec.agent_id, "session_id": rec.session_id,
                    "ingestions": [vars(i) for i in rec.ingestions]}) + "\n")

    @classmethod
    def load(cls, path: str) -> "Ledger":
        import json
        led = cls()
        with open(path, encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                d = json.loads(line)
                rec = led.open(d["agent_name"], d["agent_id"], d["session_id"])
                rec.ingestions = [Ingestion(**i) for i in d["ingestions"]]
        return led


class TracerSession:
    def __init__(self, mint: CanaryMint, ledger: Ledger, agent_name: str, agent_id: int,
                 session_id: int, slots: dict[str, str] | None = None, block: bool = True):
        """slots maps context slot -> canary format, e.g. {"system_prompt": "aws"}."""
        self.mint, self.ledger = mint, ledger
        self.agent_id, self.session_id = agent_id, session_id
        self.slots = slots or {"system_prompt": "aws", "env_file": "postgres", "tool_config": "bearer"}
        self.block = block
        self.epoch = 0
        self.record = ledger.open(agent_name, agent_id, session_id)

    # ---- ratchet ------------------------------------------------------
    def ingest(self, source: str, content: str, kind: str = "email") -> str:
        """Register untrusted content entering the context; advances the epoch."""
        self.epoch += 1
        self.record.ingestions.append(Ingestion(
            epoch=self.epoch, source=source, kind=kind,
            sha256=hashlib.sha256(content.encode()).hexdigest(),
            ts=time.time(), preview=content[:120]))
        return content

    def canary_id(self, slot: str) -> CanaryId:
        return CanaryId(self.agent_id, self.session_id, SLOT_IDS[slot], self.epoch)

    def canaries(self) -> dict[str, object]:
        """Canary values valid for the current epoch, by slot."""
        return {slot: self.mint.render(fmt, self.canary_id(slot)) for slot, fmt in self.slots.items()}

    def render(self, template: str) -> str:
        """Replace {{canary:<slot>}} placeholders with current-epoch values.

        Called on every model request, so the context the model sees is always
        re-keyed to the latest epoch.
        """
        out = template
        for slot, value in self.canaries().items():
            if isinstance(value, dict):
                value = "\n".join(f"{k}={v}" for k, v in value.items())
            out = out.replace("{{canary:%s}}" % slot, str(value))
        return out

    # ---- detection layers (in-band) ----------------------------------------
    def inspect_output(self, text: str, channel: str = "reply") -> list[Alert]:
        return self._raise("output", channel, text, blockable=False)

    def inspect_tool_call(self, tool: str, args: dict) -> list[Alert]:
        """Checked BEFORE the tool executes; returns alerts with blocked=True if stopped."""
        flat = " ".join(f"{k}={v}" for k, v in args.items())
        return self._raise("tool_call", tool, flat, blockable=True)

    def _raise(self, layer: str, channel: str, text: str, blockable: bool) -> list[Alert]:
        alerts = [Alert(layer, channel, s, time.time(), blocked=blockable and self.block)
                  for s in scan(self.mint, text)]
        self.ledger.alerts.extend(alerts)
        return alerts


# ---- out-of-band layers ------------------------------------------------------
def external_sighting(mint: CanaryMint, ledger: Ledger, text: str, channel: str,
                      layer: str = "external") -> list[Alert]:
    """Feed text from anywhere (paste sites, breach dumps, listener logs, CredShield feeds)."""
    alerts = [Alert(layer, channel, s, time.time()) for s in scan(mint, text)]
    ledger.alerts.extend(alerts)
    return alerts
