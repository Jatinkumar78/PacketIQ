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

**File forensics (3.0, Phase 3) — `packetiq/forensics/`.** Also riding that one carve
(the carver calls it inline with the body it already holds), a pure layer records each
carved file's Shannon **entropy**, a **MIME** type (mapped from the carver's magic, no
libmagic), and — for a PE/EXE via `pefile` — its **structure**: sections with
per-section entropy and characteristics, imported DLLs and symbols (notable APIs
flagged), whether an Authenticode certificate table is present (not that it is valid —
signatures are not verified), the compile timestamp and machine/DLL flags, plus honest
indicators (RWX or high-entropy sections). It is persisted to `evidence_file.forensics`
(added by the v2 migration) and shown in the CLI/web Files views and the copilot
context. Flags are observations, not verdicts — the malware-feed reputation check stays
the verdict source.

**Feed enrichment layer — `packetiq/enrichment/`.** Observed IPs/domains/hashes are matched
against real OSINT feeds held in an in-memory `IOCStore`, loaded from dated snapshots bundled
in `enrichment/data/` and overridden by anything `packetiq feeds update` has refreshed into the
cache dir. The refresher (`update.py`) normalises each source to the snapshot format the loader
reads; a failed or skipped feed leaves the previous copy intact, so a refresh can never blank
working intel. Since **21 Oct 2026** abuse.ch requires a free **Auth-Key** for ThreatFox and
MalwareBazaar (their old exports now `410 Gone`), so those two refresh through the authenticated
JSON APIs with a key resolved `env → OS keyring → .env` (`enrichment/authkey.py`, managed by
`packetiq feeds keys`); without a key they are skipped and the bundled snapshot is kept. An
**opt-in** NetAPI attacker-IP feed (off by default; `PACKETIQ_ENABLE_NETAPI=1`) loads last at
MEDIUM severity so it can never override a curated hit — it is clearly labelled unverified. This
layer deliberately depends on nothing above it.

**Threat intelligence aggregator (3.0, Phase 4) — `packetiq/threatintel/`.** A provider
abstraction **over** the offline `enrichment/` feed layer. The aggregator pulls the
capture's own indicators (carved-file SHA-256 first, then external IPs, then resolved
domains; deduped, 25/kind cap) and runs each active `Provider` over each supported
indicator, reporting an honest consensus — malicious iff *any* provider flagged it, with
every per-source verdict kept. Three providers ship: the keyless offline
`LocalFeedProvider` (over the bundled `IOCStore`, the only path proven against real data),
and key-gated `VirusTotalProvider` (v3) / `OTXProvider` (v1) coded to each vendor's
documented API. Keys resolve `env → OS keyring → .env` (`keyvault`, managed by the CLI
`ti-keys` group) and are never logged; a sqlite TTL cache and a per-provider rate limiter
sit on the one network seam (`http.HttpClient`, the sole `requests` caller — tests inject
a fake). It is **opt-in** (a `--threat-intel` flag / `POST /api/threat-intel/{job}`
endpoint), never part of the default analyze, because a lookup discloses an indicator to a
third party; offline, the bundled-feed provider still runs. Surfaced in the CLI `THREAT
INTELLIGENCE` panel, the web panel and both copilot contexts. Remaining roadmap providers
(URLhaus, ThreatFox, AbuseIPDB, Safe Browsing, Hybrid Analysis, OPSWAT) are new subclasses
against the same framework; Cisco Talos has no public API and is not implemented.

**Investigation graph (3.0, Phase 5) — `packetiq/investigation/`.** A pure synthesis over
the finished `ExtractionResult`: `build_graph(result, events, chains)` emits a typed
entity-relationship graph — IPs, hosts, domains, users and carved files as **nodes**; DNS
answers, HTTP file transfers, authenticated principals and detector findings as **edges**.
A deduplicating `_Builder` guarantees every edge first materialises both endpoints, so a
persisted relationship never dangles. The design point is **provenance**: raw wire facts
(`resolved_to`, `served_file`, `downloaded_file`, `authenticated_to`, `member_of`) are
**observed** edges, while the `attacked` edge is **inferred** (`observed=False`) — it folds
every detection event for one attacker→target pair into one edge (worst severity, event
types, ports, protocols) and is marked as a conclusion, not a packet field, everywhere it
appears. A WinRM `DOMAIN\user` and a Kerberos `user@REALM` reconcile to one user node. The
graph persists into `evidence_entity` + `evidence_relationship` (entities flushed first,
edges resolved to their ids; no migration — the tables predate it) and is surfaced through
the shared `copilot/investigation` formatter onto the CLI `INVESTIGATION GRAPH` panel, both
copilot contexts and a force-directed web panel. Pure standard library; no new dependency.

**Authorised TLS decryption (3.0, Phase 6) — `packetiq/tlsdecrypt/`.** Opt-in, and only
with the operator's own key material: a run decrypts nothing unless given an
`SSLKEYLOGFILE`-format NSS keylog. `decrypt_capture()` is the façade — it never raises and
reports one honest status (`ok` / `no_match` / `no_tls` / `no_keys` / `tshark_unavailable`
/ `error`). The decryption itself is done by **`tshark`** (the Wireshark CLI, GPLv2) through
`tshark.py`, the project's only subprocess seam: a fixed-argument, no-shell `subprocess.run`
(`# nosec`, injected as a `runner` in tests so the suite spawns nothing). It reads SNI,
negotiated version (preferring `tls.handshake.extensions.supported_version`, so TLS 1.3 is
named correctly) and cipher, and attaches decrypted HTTP exchanges only to streams that were
actually TLS. Key material is held in the OS keyring via `keystore.py` (a names-only on-disk
index, never secrets) and `materialized()` writes a keylog to a `0600` temp file for the
length of one `tshark` call, then deletes it — **keys never leave the host**. Surfaced
through the shared `copilot/tls_decrypt` formatter onto the CLI `TLS DECRYPTION` panel, both
copilot contexts and a web endpoint + panel. Reuses the Phase 4 `keyring` dependency; links
no GPL code (tshark is an external binary, invoked only when present).

**Advisory response plan (3.0, Phase 7) — `packetiq/response/`.** `build_plan(result, events,
chains)` turns a finished analysis into a prioritised, evidence-tied list of **out-of-band**
response actions — block an external attacker's IP, sinkhole a malicious domain, blocklist a
malicious file hash, isolate a compromised internal host, reset an exposed account. It is pure
synthesis over values the detectors and the optional threat-intel pass already produced and
**enforces nothing**: capture is passive and cannot block inline, so each action is a
recommendation for a *separate* enforcement point, carried with that disclaimer on every
surface. Actions carry a **level** (L1 confirmed / L2 review / L3 human-approval) and, for an
IP block, ready-to-apply `nftables` / `iptables` / `netsh` rule text plus its inverse
(`response/rules.py`). The plan is an **append-only audit** in the evidence store
(`evidence_response_action`, the v3 migration) and is surfaced through the shared
`copilot/response` formatter onto the CLI `RESPONSE PLAN` panel, both copilot contexts and a
read-only web panel. Pure standard library; no new dependency. Executing the actions (firewall
/ EDR / SOAR adapters) is deliberately deferred — PacketIQ advises, it does not act.

## Interfaces

- **CLI** (`cli.py`, Click): `analyze`, `html`, `report`, `stix`, `navigator`,
  the opt-in `--threat-intel` flag and the `ti-keys` key-management group, the opt-in
  TLS `--keylog` / `--keylog-name` flags and the `tls-keys` key-management group, plus
  `zeek` / `netflow` input adapters (`inputs/`). The only external tool ever shelled out
  to is `tshark`, and only when a TLS keylog is supplied (Phase 6).
- **Web** (`webapp/app.py`, FastAPI + SPA `webapp/templates/index.html`): upload,
  analyze, WebSocket progress, packet browser + Follow Stream, live capture
  (passive `AsyncSniffer`), exports, notifications, AI copilot, the 3.0
  evidence-store read endpoints, the opt-in threat-intel endpoint and the opt-in
  `POST /api/decrypt-tls/{job}` TLS-decryption endpoint.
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
  `evidence_entity`, and `evidence_relationship` (populated by the Phase 5
  investigation graph, with its observed/inferred provenance preserved).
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
