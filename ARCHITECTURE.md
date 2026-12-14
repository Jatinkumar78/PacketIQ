# PacketIQ Architecture

This document describes how PacketIQ is put together. It is kept in step with the
code; where the 3.0 upgrade is adding new subsystems, their status is tracked in
[IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md).

## Overview

PacketIQ is a PCAP forensics and live-monitoring tool with a detection /
correlation engine, an optional AI copilot, a FastAPI single-page web UI and a
`packetiq` CLI. Analysis is **stateless**: a capture is parsed, detectors emit
findings, findings are correlated into attack chains, and reports/exports are
produced — all in memory, per run.

```
                 ┌─────────────┐   ExtractionResult   ┌──────────────────┐
  PCAP / PCAPNG  │  parser +   │ ───────────────────► │ DetectionEngine  │
  Zeek conn.log  │  extractor  │                      │ (~30 detectors,  │
  NetFlow/IPFIX  └─────────────┘                      │  multi-pass)     │
                                                       └───────┬──────────┘
                                                               │ list[DetectionEvent] + RiskReport
                                                               ▼
   reports / exports        ◄───────────────   ┌──────────────────────────┐
   (HTML, PDF, STIX,        AttackChains        │   CorrelationEngine      │
    SIGMA, Navigator,  ◄──────────────────────  │  (MITRE ATT&CK + kill    │
    MISP, netflow/zeek)                          │   chain, 9 rules)        │
                                                 └───────────┬──────────────┘
                                                             │ (additive, best-effort)
                                                             ▼
                                                 ┌──────────────────────────┐
                                                 │  Evidence store (3.0)     │
                                                 │  SQLite + SQLAlchemy      │
                                                 └──────────────────────────┘
```

## Core data model (in-memory)

| Type | Where | Role |
|------|-------|------|
| `ExtractionResult` | `extractor/data_extractor.py` | Flow stats + per-protocol summary dicts (`kerberos`, `smb`, `ldap`, `http_forensics`, `file_transfers`, `host_names`, …). The per-run evidence container. |
| `DetectionEvent` | `detection/models.py` | One finding: `event_type` (34 `EventType`s), `severity`, src/dst, `confidence`, free-form `evidence` dict. |
| `AttackChain` | `correlation/models.py` | A correlated group of events with MITRE techniques and Lockheed kill-chain phases. |
| `RiskReport` | `detection/risk_scorer.py` | Aggregate score/tier and top sources/targets. |

## Detection pipeline

`DetectionEngine.run()` reads each capture a small, fixed number of times and
shares each pass across the detectors that need the same view of the data:

- **Pass 1 — flow-based** (`ExtractionResult`): brute force, port/host scan, ARP
  scan, DoS flood, DNS anomaly, protocol misuse, beaconing, HTTP inspection.
- **Pass 2 — `RawPacketRecord` stream** (`parser.PCAPParser.stream()`):
  credential exposure and JA3/JA3S, in one shared pass.
- **Pass 3 — scapy `PcapReader` stream**: TLS cert inspection, file carving,
  Kerberos, WinRM, LDAP, SMB, DCERPC, cleartext recovery, artifact hunting,
  HTTP forensics, NetSupport RAT, host identity and SAMR — each an accumulator
  fed by the one shared loop.

Then IOC enrichment, false-positive triage, passive OS fingerprinting and risk
scoring run over the collected events.

### Reconstruction (the base PRE builds on)

Stream reassembly already exists and is reused rather than reimplemented:
`inspect.py` provides Wireshark-style Follow Stream (`follow_stream`,
`build_stream`), and `detection/file_carver.py`, `http_forensics.py`,
`artifact_hunter.py` and `cleartext.py` reassemble streams for carving, HTTP
bodies, encoded-payload recovery and readable-session recovery. The file carver
identifies files by magic bytes and hashes each with MD5/SHA-1/SHA-256.

**Reconstruction engine v1 (3.0, Phase 2) — `packetiq/reconstruction/`.** A pure
layer over that reassembly assigns every reconstructed object a status —
`COMPLETE` / `PARTIAL` / `ENCRYPTED` / `UNSUPPORTED` / `FAILED` — from signals
already present, never guessed: a carved file is PARTIAL when its bytes fall short
of the HTTP `Content-Length` the server declared (or the per-flow cap was reached
with no declared length), and a followed stream is ENCRYPTED when its first bytes
are a TLS record, PARTIAL when truncated, FAILED when empty. The file verdict is
stored on `evidence_file.reconstruction_status`; `result.reconstruction` carries a
per-analysis rollup (per-status counts plus unidentified-stream and skipped-flow
aggregates), surfaced on the web result and as a CLI `RECONSTRUCTION` panel. No
new pass over the capture — it rides the one carve the file carver already runs.

## Interfaces

- **CLI** (`cli.py`, Click): `analyze`, `html`, `report`, `stix`, `navigator`,
  plus `zeek` / `netflow` input adapters (`inputs/`). No external tool is shelled
  out to.
- **Web** (`webapp/app.py`, FastAPI + SPA `webapp/templates/index.html`): upload,
  analyze, WebSocket progress, packet browser + Follow Stream, live capture
  (passive `AsyncSniffer`), exports, notifications, AI copilot, and the 3.0
  evidence-store read endpoints.
- **AI copilot** (`copilot/`): multi-provider (Anthropic / Google / Groq /
  local Ollama) with a shared `context_builder` that assembles the evidence
  context; keys live in env / `./.env`.

## Persistence

### Analysis history (2.x)
`storage.py` — a best-effort summary row per analysis in a local SQLite table
(`$PACKETIQ_DB`, else `~/.packetiq/history.db`). Powers `/api/history`.

### Evidence store (3.0, Phase 1) — `packetiq/persistence/`
A **local-first, additive** SQLite + SQLAlchemy layer. It records the full
results of an analysis so later 3.0 phases (reconstruction vault, investigation
graph, incident and response audit) have a durable, queryable schema. It does
**not** change how analysis runs: the pipeline is still stateless and produces
the same events, chains and reports; persistence is a best-effort write at the
end, wrapped so a storage problem can never fail an analysis.

- `database.py` — engine + path resolution (`$PACKETIQ_EVIDENCE_DB`, else
  `~/.packetiq/evidence.db`; `:memory:` supported for tests). SQLite only, no
  network.
- `models.py` — ORM schema: `evidence_analysis`, `evidence_event`,
  `evidence_chain` (+ `evidence_chain_event` association), `evidence_file`,
  `evidence_entity`, and `evidence_relationship` (defined now; the graph that
  populates it is Phase 5).
- `migrations.py` — a dependency-free runner keyed on SQLite's
  `PRAGMA user_version`; each entry upgrades the schema by one version. No
  Alembic (keeps the 100 %-statement-coverage gate clean).
- `serializers.py` — pure mappers from domain objects to row dicts. Nothing is
  inferred: every field is read from a value an extractor/engine produced, and a
  detector's free-form `evidence` is normalised to JSON-safe form.
- `repository.py` — `persist_analysis(...)` (one write path, called from both
  analyse paths — the CLI `analyze` command and the web analyze flow — beside the
  history summary) and the read helpers `list_analyses` / `get_analysis` behind
  `/api/evidence-store/...`. `get_analysis` adds a reconstruction count rollup
  over the stored files.

## Testing & quality gates

- `pytest` with a **Linux-only 100 % statement-coverage gate** (`--cov=packetiq
  --cov-fail-under=100`, `branch=false`). CI matrix: Linux 3.11/3.12 (gated) plus
  macOS/Windows 3.12 (pass-only).
- `tests/conftest.py` installs **eight autouse harness guards** (asserted in
  `tests/test_harness_guards.py`) so coverage is a property of the suite, not the
  host: per-test history **and evidence-store** databases, no sockets, no real
  capture device, fixed interface table, fixed link-layer resolution, fixed RAM,
  fixed terminal width. No test touches the network.
- `ruff` and `mypy` gates (configured in `pyproject.toml`).
