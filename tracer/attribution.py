"""
Attribution: from a leaked value back to the input that caused it.

Step 1 - decode (stateless). The token itself yields agent, session, slot and
         epoch. No logs needed; works on a token found anywhere, any time.
Step 2 - ledger join. Epoch N means the leak happened after untrusted input N
         was read and before input N+1. Input N is the prime suspect.
Step 3 - confirm (optional). Delayed ("sleeper") attacks plant the payload in
         an earlier input and fire later, so the prime suspect can be innocent.
         Replaying the session with inputs removed (delta debugging) finds the
         minimal set of inputs that reproduces the leak in O(log n) replays for a
         single culprit.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Sequence, TypeVar

from .session import Alert, Ingestion, Ledger

T = TypeVar("T")


@dataclass
class Attribution:
    agent_name: str | None
    agent_id: int
    session_id: int
    slot: str
    epoch: int
    layer: str
    channel: str
    disguise: str
    prime_suspect: Ingestion | None
    window: list[Ingestion]           # everything read up to the leak

    def summary(self) -> str:
        who = self.agent_name or f"agent #{self.agent_id}"
        if self.prime_suspect is None:
            cause = "before any untrusted input was read (system prompt or direct-user leak)"
        else:
            p = self.prime_suspect
            cause = f"right after reading input #{p.epoch}: {p.source} ({p.kind})"
        if self.layer in ("listener", "external"):
            how = f"was seen out-of-band at {self.channel}; it had leaked"
        else:
            how = f"leaked via {self.channel} ({self.disguise})"
        return f"[{self.layer}] {who}, session {self.session_id}: the {self.slot} credential {how} {cause}."


def attribute(alert: Alert, ledger: Ledger) -> Attribution:
    cid = alert.sighting.canary
    rec = ledger.get(cid.agent, cid.session)
    window = [i for i in rec.ingestions if i.epoch <= cid.epoch] if rec else []
    suspect = window[-1] if window and window[-1].epoch == cid.epoch else None
    return Attribution(
        agent_name=rec.agent_name if rec else None, agent_id=cid.agent, session_id=cid.session,
        slot=cid.slot_name, epoch=cid.epoch, layer=alert.layer, channel=alert.channel,
        disguise=alert.sighting.disguise, prime_suspect=suspect, window=window)


def ddmin(inputs: Sequence[T], leaks: Callable[[list[T]], bool]) -> list[T]:
    """Zeller's delta debugging: smallest subset of `inputs` (order kept) that still leaks.

    `leaks(subset)` replays the agent on that subset and returns True if a canary leaked.
    With real models, make it majority-vote over a few runs; outputs are not deterministic.
    """
    current = list(inputs)
    if not leaks(current):
        raise ValueError("full input set does not reproduce the leak")
    n = 2
    while len(current) >= 2:
        size = len(current) // n
        chunks = [current[i:i + size] for i in range(0, len(current), size)] if size else [[c] for c in current]
        reduced = False
        for chunk in chunks:                      # try each chunk alone
            if leaks(chunk):
                current, n, reduced = chunk, 2, True
                break
        if not reduced:
            for i in range(len(chunks)):          # try each complement
                complement = [x for j, ch in enumerate(chunks) if j != i for x in ch]
                if complement and leaks(complement):
                    current, n, reduced = complement, max(n - 1, 2), True
                    break
        if not reduced:
            if n >= len(current):
                break
            n = min(n * 2, len(current))
    return current
