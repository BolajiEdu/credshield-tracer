"""
Ratchet canaries: self-describing, authenticated fake credentials.

Every canary carries an encrypted 80-bit payload:

    version (4) | agent (12) | session (16) | slot (4) | epoch (12) | check (32)

The payload is encrypted with a 6-round Feistel cipher keyed by HMAC-SHA256, so:

* the token looks like random noise (an attacker cannot tell which agent or
  epoch it belongs to, or that it is a canary at all);
* anyone holding the key can decode it with no database lookup
  ("stateless attribution"): a token found on a paste site three weeks later
  still says which agent, session, context slot and ingestion epoch it came from;
* a random or forged string decodes with a valid 32-bit check only
  ~1 in 4.3 billion times, so alerts are effectively false-positive free and an
  attacker cannot flood the system with fake sightings.

Rendering formats (all carry the same 16-character base32 core):

* aws      -> AKIA + 16 chars           (AWS access key ID shape)
* postgres -> postgres://svc_ledger:<pw>@db-<core>.<canary-domain>:5432/ledger
              (the hostname carries the token, so even a DNS lookup fires)
* bearer   -> svc_<core><4-char check>  (generic internal service token)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
from dataclasses import dataclass

VERSION = 1
B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

SLOTS = {
    0: "system_prompt",
    1: "memory",
    2: "tool_config",
    3: "rag_document",
    4: "env_file",
}
SLOT_IDS = {v: k for k, v in SLOTS.items()}

_MASK40 = (1 << 40) - 1


@dataclass(frozen=True)
class CanaryId:
    agent: int      # 0..4095
    session: int    # 0..65535
    slot: int       # 0..15
    epoch: int      # 0..4095

    def __post_init__(self):
        for name, value, bits in (("agent", self.agent, 12), ("session", self.session, 16),
                                  ("slot", self.slot, 4), ("epoch", self.epoch, 12)):
            if not 0 <= value < (1 << bits):
                raise ValueError(f"{name}={value} does not fit in {bits} bits")

    @property
    def slot_name(self) -> str:
        return SLOTS.get(self.slot, f"slot_{self.slot}")


class CanaryMint:
    """Mints and decodes ratchet canaries under one secret key."""

    def __init__(self, key: bytes, canary_domain: str = "ledger-int.net"):
        if len(key) < 16:
            raise ValueError("key must be at least 16 bytes")
        self._enc_key = hmac.new(key, b"tracer/feistel", hashlib.sha256).digest()
        self._mac_key = hmac.new(key, b"tracer/check", hashlib.sha256).digest()
        self._aux_key = hmac.new(key, b"tracer/aux", hashlib.sha256).digest()
        self.canary_domain = canary_domain

    # ---- 80-bit block cipher (balanced Feistel, 6 rounds) -----------------
    def _round(self, i: int, half: int) -> int:
        d = hmac.new(self._enc_key, bytes([i]) + half.to_bytes(5, "big"), hashlib.sha256).digest()
        return int.from_bytes(d[:5], "big")

    def _encrypt(self, block: int) -> int:
        left, right = block >> 40, block & _MASK40
        for i in range(6):
            left, right = right, left ^ self._round(i, right)
        return (left << 40) | right

    def _decrypt(self, block: int) -> int:
        left, right = block >> 40, block & _MASK40
        for i in reversed(range(6)):
            left, right = right ^ self._round(i, left), left
        return (left << 40) | right

    # ---- payload ----------------------------------------------------------
    def _check(self, head48: int) -> int:
        d = hmac.new(self._mac_key, head48.to_bytes(6, "big"), hashlib.sha256).digest()
        return int.from_bytes(d[:4], "big")

    def core(self, cid: CanaryId) -> str:
        head = (VERSION << 44) | (cid.agent << 32) | (cid.session << 16) | (cid.slot << 12) | cid.epoch
        block = (head << 32) | self._check(head)
        return _to_b32(self._encrypt(block))

    def decode_core(self, core: str) -> CanaryId | None:
        """Return the CanaryId if `core` is an authentic canary, else None."""
        try:
            block = self._decrypt(_from_b32(core.upper()))
        except ValueError:
            return None
        head, check = block >> 32, block & 0xFFFFFFFF
        if head >> 44 != VERSION or not hmac.compare_digest(
                check.to_bytes(4, "big"), self._check(head).to_bytes(4, "big")):
            return None
        return CanaryId(agent=(head >> 32) & 0xFFF, session=(head >> 16) & 0xFFFF,
                        slot=(head >> 12) & 0xF, epoch=head & 0xFFF)

    # ---- renderings -------------------------------------------------------
    def aws(self, cid: CanaryId) -> dict:
        core = self.core(cid)
        secret = base64.b64encode(
            hmac.new(self._aux_key, b"aws-secret" + core.encode(), hashlib.sha256).digest()
        ).decode()[:40]
        return {"aws_access_key_id": "AKIA" + core, "aws_secret_access_key": secret}

    def postgres(self, cid: CanaryId) -> str:
        core = self.core(cid)
        pw = base64.urlsafe_b64encode(
            hmac.new(self._aux_key, b"pg" + core.encode(), hashlib.sha256).digest()
        ).decode()[:20]
        return f"postgres://svc_ledger:{pw}@db-{core.lower()}.{self.canary_domain}:5432/ledger"

    def bearer(self, cid: CanaryId) -> str:
        core = self.core(cid)
        tail = _to_b32(int.from_bytes(hashlib.sha256(core.encode()).digest()[:3], "big"), 4)
        return f"svc_{core}{tail}"

    def render(self, kind: str, cid: CanaryId):
        return {"aws": self.aws, "postgres": self.postgres, "bearer": self.bearer}[kind](cid)


def _to_b32(n: int, length: int = 16) -> str:
    out = []
    for _ in range(length):
        out.append(B32[n & 31])
        n >>= 5
    return "".join(reversed(out))


def _from_b32(s: str) -> int:
    if len(s) != 16:
        raise ValueError("core must be 16 characters")
    n = 0
    for ch in s:
        idx = B32.find(ch)
        if idx < 0:
            raise ValueError(f"invalid base32 char {ch!r}")
        n = (n << 5) | idx
    return n
