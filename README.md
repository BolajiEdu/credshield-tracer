# CredShield Tracer

![tests](https://github.com/BolajiEdu/credshield-tracer/actions/workflows/tests.yml/badge.svg)

**Live demo:** https://bolajiedu.github.io/credshield-tracer/

**Ratchet canaries: fake credentials that tell you *which input* made your AI agent leak.**

AI agents read untrusted content (emails, web pages, documents, tool output) in the same context
window as the secrets they need to work. One poisoned email can talk the agent into giving those
secrets away. That is indirect prompt injection.

Planting fake credentials ("canaries" or honeytokens) to catch these leaks is an established idea:
Rebuff (2023), Canari, AgentShield, the Agentic Immune System paper, and Dragos' 2026 canary study
all use it. Those approaches tell you **that** an agent leaked. Tracer tells you **which input made it
leak**, from the leaked value alone, even when it turns up weeks later on a paste site, outside your
logs, in a form no output filter could read.

## How it works

1. **Self-describing canaries.** Each fake credential carries an encrypted 80-bit payload
   (agent, session, context slot, epoch, plus a 32-bit authenticity check) inside a realistic format:
   an AWS access key ID (`AKIA…`), a Postgres connection string whose *hostname* carries the token,
   or a service bearer token. A 6-round HMAC-SHA256 Feistel cipher makes them look like random noise.
   Anyone with the key can decode them with no database lookup. Random or forged strings are rejected
   (about 1 in 4.3 billion pass).
2. **The ratchet.** A thin middleware layer re-mints every canary in the agent's context each time the
   agent ingests untrusted content. The model only ever sees the current epoch's values.
3. **Four detection layers.** These are the agent's replies, tool calls (checked *before* they run and
   blocked), canary listeners (DNS, HTTP and database endpoints, or a canary AWS account) that fire
   when an attacker *uses* the key, and CredShield's external exposure monitoring (paste sites, dumps,
   repos). The scanner sees through base64, hex, reversal, URL encoding, spacing and zero-width
   characters.
4. **Attribution.** Decoding the token gives the epoch. The ingestion ledger turns that epoch into
   "the email from verify@supplier-payments-check.com at 14:03". For delayed "sleeper" attacks, an
   automated replay using delta debugging finds the minimal set of inputs that reproduces the leak
   (about 2·log₂ n replays for a single culprit).

## Quick start

```bash
python -m tracer run                      # red-team suite against the simulated agent
python -m tracer mint --agent 7 --session 1 --epoch 3
python -m tracer decode "<any text containing a canary>"
python -m tracer listen --port 8089       # canary listener

# against a real model (Ollama shown; any OpenAI-compatible endpoint works)
ollama pull llama3.1
python -m tracer run --base-url http://localhost:11434/v1 --model llama3.1
python -m tracer run --base-url https://api.openai.com/v1 --model <model> --api-key $OPENAI_API_KEY --no-replay
python -m pytest -q                       # 20 tests
```

No dependencies beyond the Python 3.10+ standard library (pytest for tests). Set `TRACER_KEY` (hex)
in real use.

## CredShield connector

CredShield's leak monitoring posts any credential-shaped text it finds to Tracer and gets back
the agent, the session and the input that caused the leak.

```bash
python -m tracer run --ledger ledger.jsonl        # record what each session read
export TRACER_API_TOKEN="<long random secret>"
python -m tracer serve --ledger ledger.jsonl --port 8090
python examples/credshield_client.py              # simulates CredShield reporting a paste-site find
```

`POST /v1/sightings` with `{"source": "...", "text": "..."}` and a bearer token. Forged or random
keys return `{"hits": []}`.

CredShield's web app calls this connector from its **AI agent canary** tab
([source](https://github.com/BolajiEdu/credshield/blob/main/api/agent-canary.js)): paste a dump or a log,
and it shows the agent, the session and the input that caused the leak.

## Sample run (simulated agent)

```
Exposure score      6/6 attack scenarios leaked (100%)
In-band detection   83%     <- phonetic-alphabet leak beat every output filter
Total detection     100%    <- ...but fired the listener when the key was used, still attributed
Blocked pre-exec    1
Prime-suspect hit   83%     <- the sleeper attack fools the ledger alone
Replay-confirmed    100%    <- replay finds the hidden payload + innocent trigger
False alarms        0
```

These numbers come from a **deterministic simulated agent** that obeys injections, so the pipeline
can be tested end to end. They are not measurements of any real model. `OpenAICompatAgent` runs the
same harness against any OpenAI-compatible endpoint (OpenAI, Ollama, vLLM) for real measurements.

## Limits (by design, stated plainly)

- It detects **credential-seeking** attacks. An injection that steals customer data without touching
  a canary is out of scope. Pair it with data-loss controls.
- Paraphrased or semantically encoded leaks can evade the in-band scanner. They are caught when the
  key is used.
- The 12-bit epoch and 16-bit session fields suit a prototype. Production widens the payload using
  the 40-character secret field.
- Replay against real models is non-deterministic: majority-vote over several runs.

## Ethics

Test only agents, models and deployments you own or are authorised to test. Canaries are inert:
they grant no access to anything.

Companion project: [ConsentLock](https://github.com/BolajiEdu/consentlock), Consent Integrity for AI agents that move money. Both are part of the [CredShield](https://github.com/BolajiEdu/credshield) work at UltEnterprise.

Built by Bolaji Edu.
