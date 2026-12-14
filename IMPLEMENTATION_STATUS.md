# PacketIQ 3.0 — Implementation Status

Honest, phase-by-phase status of the 3.0 upgrade. The full audit and migration
plan live in the session hand-over notes; this file tracks what is **actually
built** versus planned, and the known limitations of each slice.

Legend: ✅ done · 🟡 partial / schema-only · ⬜ planned · ⚠️ known limitation

---

## Phase 1 — Architecture foundation (evidence store) — ✅ DONE

A local-first SQLite + SQLAlchemy persistence layer, added **additively**. 2.x
behaviour is unchanged: analysis still runs entirely in memory and produces the
same events, chains and reports; the store is written best-effort at the end.

### Implemented ✅
- `packetiq/persistence/` package: engine/path resolution, ORM schema, a
  `PRAGMA user_version` migration runner, pure serializers, and the
  write/read repository.
- Unified schema: `evidence_analysis`, `evidence_event`, `evidence_chain`
  (+ `evidence_chain_event`), `evidence_file`, `evidence_entity`,
  `evidence_relationship`.
- Persists, from a real analysis: the analysis summary, every `DetectionEvent`
  (with JSON-safe `evidence`), every `AttackChain` (with its event links, MITRE
  techniques and kill-chain phases), every carved file (name/url/type/size,
  MD5/SHA-1/SHA-256, malware verdict), and the **observed** entities (the IPs on
  events, and carved files keyed by SHA-256).
- Additive persist hook on both analyse paths — the CLI `analyze` command
  (`cli.py`) and the web analyze flow (`webapp/app.py` `_build_result_data`) —
  beside the existing history summary and wrapped best-effort.
- Read-only API: `GET /api/evidence-store/analyses` and
  `GET /api/evidence-store/analyses/{id}`.
- `sqlalchemy>=2.0.0` added to `pyproject.toml` + `requirements.txt` (in
  lockstep). New autouse test guard `isolate_evidence_store` isolates the store
  per test. Full suite + **100 % statement coverage** green on Linux py3.11/3.12
  (verified locally on py3.12); `ruff` and `mypy` clean.

### Schema-only (defined, intentionally not populated yet) 🟡
- `evidence_relationship` — typed graph edges. Defined so the schema is stable,
  but populating observed-vs-inferred edges is the Investigation Graph (Phase 5).
- `evidence_file.reconstruction_status` — **now populated by Phase 2** with a
  real `COMPLETE` / `PARTIAL` verdict (see below); no longer a constant default.

### Known limitations ⚠️
- **Only the primary analyse paths persist.** Both `packetiq analyze` (CLI) and
  the web analyze flow write to the store; the `zeek` / `netflow` input adapters
  and live capture do not yet.
- **`source_kind` defaults to `"pcap"`** on the web path; it is not yet threaded
  from the real input kind (pcap / zeek / netflow / live).
- **Offline install bundle not regenerated.** `vendor/wheels/` does not yet
  contain `sqlalchemy` (+ `typing-extensions`) for the three supported OSes, so
  an *air-gapped* 3.0 install will not resolve until `vendor/download_wheels.sh`
  is re-run. Online installs (`pip install .`) are unaffected.

---

## Phase 2 — Reconstruction Engine (PRE) v1 — ✅ DONE

A pure reconstruction layer (`packetiq/reconstruction/`) that assigns a status to
each reconstructed object from signals PacketIQ already extracts — no new pass
over the capture, no new dependency, no schema migration.

### Implemented ✅
- **Status taxonomy** (`ReconstructionStatus`): COMPLETE / PARTIAL / ENCRYPTED /
  UNSUPPORTED / FAILED, with stable string values (what `evidence_file` stores).
- **Carved files classified for real.** `classify_file` returns PARTIAL when the
  bytes carved fall short of the HTTP `Content-Length` the server declared, or
  when the per-flow 8 MB reassembly cap was reached with no declared length to
  confirm completeness; otherwise COMPLETE. The file carver now records the two
  signals it already had (`declared_length`, `capped`) and counts
  reassembled-but-unidentified streams.
- **Persisted.** `evidence_file.reconstruction_status` now holds the real verdict
  (the column has existed since Phase 1); the evidence-store detail adds a
  per-status count rollup over the stored files.
- **Follow Stream.** `classify_stream` labels a followed conversation ENCRYPTED
  (first bytes are a TLS record), PARTIAL (reassembly truncated), FAILED (nothing
  to show) or COMPLETE; `GET /api/packets/{job}/stream` returns it.
- **Per-analysis summary** on `result.reconstruction` (objects + counts +
  UNSUPPORTED / skipped-flow aggregates), carried on the web result and shown as
  a CLI `RECONSTRUCTION` panel.
- Full suite + **100 % statement coverage** green; `ruff` + `mypy` clean.

### Scope of this first slice 🟡
- **Files are classified COMPLETE / PARTIAL only.** They are cleartext downloads,
  so ENCRYPTED and FAILED never apply to a carved file — those two are produced by
  the on-demand Follow-Stream classifier. A stored file summary therefore shows
  COMPLETE / PARTIAL / UNSUPPORTED.
- **UNSUPPORTED is an aggregate count**, not a per-object row: reassembled streams
  the carver cannot identify are counted, not persisted as empty file records.
- Chunked-transfer / connection-close reassembly and protocol-aware object
  extraction (DNS / SMTP / SMB) are later work; this slice reuses the file carver
  and Follow-Stream as they are.

### Known limitations ⚠️
- A download with **no** `Content-Length`, under the reassembly cap, is reported
  COMPLETE — the honest best statement when the capture holds no evidence of
  truncation. Chunked or close-terminated responses are not yet length-checked.

## Phase 3 — File Forensics — ⬜ PLANNED
Entropy + `pefile` (imports/sections/signing) + richer MIME over carved files
(YARA already wired in `detection/yara_scan.py`); persist verdicts.

## Phase 4 — Threat Intelligence Aggregator — ⬜ PLANNED
A provider abstraction over the existing feed layer (`enrichment/`) adding keyed,
hash-first live lookups (VirusTotal/OTX/URLhaus/ThreatFox/Safe Browsing/Talos/
Hybrid Analysis/OPSWAT) with caching and rate limits. **Needs user-supplied API
keys** (stored via OS keyring; never committed or logged). Note VirusTotal's
public API is non-commercial.

## Phase 5 — Investigation Graph — ⬜ PLANNED
Populate `evidence_entity` + `evidence_relationship` with typed, evidence-linked
entities and edges (observed vs inferred); new frontend section.

## Phase 6 — Authorised TLS decryption — ⬜ PLANNED
`SSLKEYLOGFILE` via `tshark` (external binary, GPLv2, subprocess-only) with
OS-backed secret storage. Strictly opt-in; keys never leave the host.

## Phase 7 — Autonomous Response — ⬜ PLANNED (design-heavy)
Typed action registry, three response levels (L3 = human approval), local
nftables / Windows Firewall / macOS + external EDR/SIEM/SOAR adapters, emergency
stop, rollback, append-only audit.

> ⚠️ **Hard capability limit (true in every phase):** PacketIQ captures
> **passively** and cannot block traffic inline. Any response is out-of-band — it
> instructs a *separate* enforcement point. The product must never imply inline
> blocking.
