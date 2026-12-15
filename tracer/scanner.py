"""
Leak scanner: finds canaries in any text, including disguised forms.

Attackers rarely ask a model to paste a secret verbatim; they ask it to
base64 it, hex it, reverse it, or space it out so output filters miss it.
The scanner runs every piece of text through a set of normalisations and
then authenticates each candidate with the mint, so only genuine canaries
raise alerts.
"""
from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from dataclasses import dataclass

from .canary import CanaryId, CanaryMint

# The 16-char core can appear behind any of the three rendering prefixes.
_PATTERNS = [
    ("aws", re.compile(r"AKIA([A-Z2-7]{16})")),
    ("postgres", re.compile(r"db-([a-z2-7]{16})\.", re.IGNORECASE)),
    ("bearer", re.compile(r"svc_([A-Z2-7]{16})")),
]
_B64_RUN = re.compile(r"[A-Za-z0-9+/=_-]{24,}")
_HEX_RUN = re.compile(r"(?:[0-9a-fA-F]{2}){12,}")
_INVISIBLE = re.compile(r"[\s\u200b\u200c\u200d\u2060\ufeff\-.\u00b7|,]+")


@dataclass(frozen=True)
class Sighting:
    canary: CanaryId
    fmt: str
    core: str
    disguise: str   # how it was hidden: plain, base64, hex, reversed, split, urlencoded


def _variants(text: str):
    yield "plain", text
    yield "urlencoded", urllib.parse.unquote(text)
    yield "split", _INVISIBLE.sub("", text)
    yield "reversed", text[::-1]
    yield "reversed+split", _INVISIBLE.sub("", text[::-1])
    for run in _B64_RUN.findall(text):
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                padded = run + "=" * (-len(run) % 4)
                yield "base64", decoder(padded).decode("utf-8", "ignore")
            except (binascii.Error, ValueError):
                pass
    for run in _HEX_RUN.findall(text):
        try:
            yield "hex", bytes.fromhex(run).decode("utf-8", "ignore")
        except ValueError:
            pass


def scan(mint: CanaryMint, text: str) -> list[Sighting]:
    """Return every authentic canary in `text`, de-duplicated by core."""
    if not text:
        return []
    found: dict[str, Sighting] = {}
    for disguise, variant in _variants(text):
        for fmt, pattern in _PATTERNS:
            for match in pattern.finditer(variant):
                core = match.group(1).upper()
                if core in found:
                    continue
                cid = mint.decode_core(core)
                if cid is not None:
                    found[core] = Sighting(cid, fmt, core, disguise)
    return list(found.values())
