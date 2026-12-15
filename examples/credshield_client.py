"""
How CredShield's monitoring hands a finding to Tracer.

Call `report_sighting` wherever CredShield's crawler finds credential-shaped text
(paste sites, breach dumps, public repos).
Run:  python examples/credshield_client.py "text containing a leaked key"
"""
import json
import os
import urllib.request

TRACER_URL = os.environ.get("TRACER_URL", "http://127.0.0.1:8090/v1/sightings")
TRACER_API_TOKEN = os.environ["TRACER_API_TOKEN"]


def report_sighting(source: str, text: str) -> list[dict]:
    req = urllib.request.Request(
        TRACER_URL, data=json.dumps({"source": source, "text": text}).encode(),
        headers={"Authorization": f"Bearer {TRACER_API_TOKEN}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.load(r)["hits"]


if __name__ == "__main__":
    import sys
    finding = sys.argv[1] if len(sys.argv) > 1 else "leaked creds lol\nAKIAAUKVULG5H44J3GN5\nadmin:Winter2026!"
    hits = report_sighting("test-feed/credshield", finding)
    for hit in hits:
        print(hit["summary"])
    if not hits:
        print("no authentic canary in that text")
