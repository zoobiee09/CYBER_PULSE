# 🛡️ CyberPulse — Autonomous Multi-Agent Threat Detection & Response

An open-source micro-SOC inspired by Darktrace's "digital antibody" idea: learn what *normal* looks like,
flag deviations, let AI agents investigate them like a human analyst, and apply surgical containment.

## The website (React dashboard with live replay)

```bash
pip install -r requirements.txt
python server.py            # opens http://localhost:8000
```

- **/** is the landing page; **/dashboard** is the live SOC dashboard.
- Pick a scenario (password attack, data theft, hacked camera, normal day) or **upload your own log file**,
  then **Start the replay**: events stream in as if live, alerts fire the moment a pattern is spotted, the agents
  investigate, and an approval dialog appears before any disruptive action.
- The built website ships in `web/dist`, so **you don't need Node.js** to run it.
- To change the website: install Node.js 20+, then `cd web && npm install`, run `python server.py --no-browser`
  in one terminal and `npm run dev` in another (http://localhost:5173), and `npm run build` when done.

Uploaded logs must use the CyberPulse event fields: `timestamp, source (auth|network|sysmon), host, event`
plus any of `user, src_ip, dst_ip, dst_port, status, bytes_out, process, pid, command_line`.
See `logs/scenario_clean.csv` for an example. Files up to 5 MB.

## Quick start (command line and Streamlit)

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                                    # add GROQ_API_KEY (free) — optional, see below
python scripts/generate_logs.py                         # regenerate mock telemetry (already included)

python main.py --scenario bruteforce                    # interactive approval prompt
python main.py --scenario exfil --auto-approve
python main.py --scenario iot --auto-approve            # hacked IP camera joins a botnet
python main.py --scenario clean                         # all-clear route, zero LLM calls
python main.py --log my_logs.jsonl --reject             # your own logs; only non-disruptive actions
streamlit run app.py                                    # SOC Control Room dashboard
pytest -q                                               # 16 tests
```

**LLM providers:** set `GROQ_API_KEY` (free tier, default model `openai/gpt-oss-120b`) or `ANTHROPIC_API_KEY`.
**No key?** Every LLM agent has a deterministic fallback, so the full pipeline runs offline.
The audit log shows `groq` / `anthropic` / `rules` per agent.

**Privacy by design:** before any LLM call, usernames, hostnames and internal IPs are replaced with
pseudonyms (`USER_1`, `HOST_2`, `INT_IP_3`); external attacker IPs are kept for threat intel. The LLM's
answer is mapped back locally. See the dashboard's **Privacy** tab for exactly what the LLM receives.

**Scenarios:** `bruteforce` (SSH brute force → login → payload), `exfil` (2 GB off-hours rclone upload),
`iot` (camera: default-password telnet brute force → C2 beaconing → internal scan), `clean` (normal day).

## Architecture

```
 logs (CSV/JSON/JSONL: auth · network flow · sysmon)
        │
 ┌──────▼──────────────────┐   deterministic, every batch, no LLM
 │ 1 Telemetry & Parser     │   parse → sanitize → compare to learned baseline (z-scores, new IPs/ports/procs)
 └──────┬──────────────────┘
        │ no anomalies ───────────────────────────────► ALL CLEAR (end, zero cost)
 ┌──────▼──────────────────┐   Claude + tools: get_entity_timeline, lookup_ip_reputation,
 │ 2 Threat Intel Analyst   │   query_mitre_context, list_anomalies  → ThreatReport (Pydantic)
 └──────┬──────────────────┘
        │ not a threat / severity low ────────────────► MONITOR (end)
 ┌──────▼──────────────────┐
 │ 3 IR Executive           │   Claude structured output → ResponsePlan (ordered MitigationSteps)
 └──────┬──────────────────┘
 ┌──────▼──────────────────┐   LangGraph interrupt() only if plan has disruptive actions
 │   Human approval gate    │   (isolate_host, disable_user, revoke_token)
 └──────┬──────────────────┘
 ┌──────▼──────────────────┐   step → tool dispatch, hard guardrails in code,
 │ 4 Antibody Executor      │   subprocess → scripts/sandbox_cli.py (simulated enforcement point)
 └─────────────────────────┘
```

## Folder structure

```
cyberpulse/
├── main.py                    CLI entry point (end-to-end run, approval prompt)
├── server.py                  starts the website (FastAPI + React) on :8000
├── app.py                     Streamlit SOC Control Room (backup UI)
├── web/                       React website source (src/) and the built site (dist/)
├── cyberpulse/
│   ├── config.py              settings, thresholds, protected assets, model names
│   ├── state.py               typed contracts: LogEvent, Anomaly, ThreatReport, ResponsePlan, SOCState
│   ├── graph.py               LangGraph wiring, routers, approval interrupt
│   ├── api.py                 website API: live replay (Server-Sent Events), approval, upload
│   ├── core/
│   │   ├── parser.py          CSV/JSON/JSONL ingestion + sanitization
│   │   ├── baseline.py        "pattern of life" learning + 7 anomaly detectors
│   │   └── llm.py             ChatAnthropic factory + bounded tool loop → structured output
│   ├── agents/
│   │   ├── telemetry.py       Agent 1
│   │   ├── threat_intel.py    Agent 2 (Claude + tools, rule fallback)
│   │   ├── ir_executive.py    Agent 3 (Claude, approval policy enforced in code)
│   │   └── antibody.py        Agent 4 (guarded dispatcher)
│   └── tools/
│       ├── log_tools.py       read_logs, get_entity_timeline, list_anomalies
│       ├── intel_tools.py     query_mitre_context, lookup_ip_reputation
│       ├── response_tools.py  simulate_firewall_block, isolate_host, terminate_process, ...
│       └── context.py         per-case event store the tools query
├── data/                      MITRE ATT&CK subset, simulated IP reputation feed
├── logs/                      baseline (7 days normal) + clean / bruteforce / exfil scenarios
├── scripts/                   generate_logs.py, sandbox_cli.py (enforcement simulator)
├── sandbox/                   enforcement_state.json + actions.log written at runtime
└── tests/test_pipeline.py
```

## Design decisions (and why)

| Decision | Why |
|---|---|
| Telemetry agent is **not** an LLM | Baselining is math. An LLM here adds cost, latency and a prompt-injection surface (raw logs are attacker-controlled). |
| Clean batches **skip all LLM agents** | 99% of real batches are normal; you only pay for reasoning when something deviates. |
| Antibody executor is a **dispatcher**, not a free LLM tool-caller | The plan is already structured. Re-asking a model to pick tools only adds a chance of executing something never approved. |
| Approval need is **computed in code** | The model can't talk its way out of the human gate. Rejected plans still run safe actions (block external IP, kill process). |
| Guardrails in `_enforce()` | Protected assets, no internal IP blocks, numeric pids, argv-only subprocess with timeout, dry-run mode. |
| Rule-based fallbacks | Demo survives API outages, rate limits and Wi-Fi at the venue. |

## Next steps for the hackathon
1. Replace `data/mitre_attack.json` with the full ATT&CK STIX bundle.
2. Feed real telemetry: Zeek `conn.log`, Linux `auth.log`, Sysmon EVTX → map into `LogEvent`.
3. Swap `scripts/sandbox_cli.py` internals for real enforcement inside a lab VM (iptables, `kill`, Wazuh active response).
4. Add an Isolation Forest next to the z-scores in `baseline.py` for multivariate anomalies.
