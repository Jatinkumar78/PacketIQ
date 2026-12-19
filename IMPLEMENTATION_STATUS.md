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

### Now populated by later phases 🟢
- `evidence_entity` / `evidence_relationship` — typed graph nodes and edges,
  **now populated by Phase 5** (the Investigation Graph) with observed-vs-inferred
  provenance preserved through the store.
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

## Phase 3 — File Forensics — ✅ DONE

A pure `packetiq/forensics/` layer over the bytes the file carver already reassembled
(no new pass over the capture). It never claims more than the bytes and headers show.

### Implemented ✅
- **Entropy** — Shannon entropy (bits/byte) of every carved file; a high whole-file
  reading is flagged only for a type whose content is not already compressed/encrypted.
- **MIME** — a dependency-free map from the carver's magic `file_type` (no libmagic).
- **PE structure via `pefile`** — sections (name, sizes, per-section entropy,
  writable+executable / high-entropy flags), imported DLLs and symbols (notable APIs
  flagged), certificate-table presence (an embedded Authenticode signature, **not**
  verified), compile timestamp, machine type and DLL flag, plus honest indicators
  (RWX / high-entropy sections).
- **Persisted** to the new `evidence_file.forensics` JSON column via the evidence
  store's **first real migration (v2)** — an idempotent `ADD COLUMN` that upgrades an
  existing v1 database and is a no-op on one created fresh.
- **Surfaced** from one synthesis onto four surfaces: the CLI `FILE TRANSFERS` panel,
  the web Files panel, the copilot context (`copilot/file_transfers.forensic_lines`,
  shared by the CLI and web copilots) and the evidence-store detail.
- `pefile>=2023.2.7` added (pure-Python, no C deps), lockstep `pyproject` + `requirements`.
- Full suite + **100 % statement coverage** green; `ruff` + `mypy` clean. PE code is
  tested against a minimal **real** PE (built in the test) that `pefile` genuinely
  parses, so no behaviour is asserted from a stub.

### Scope of this first slice 🟡
- PE structural analysis only for the **PE/EXE** type; ELF and Mach-O get entropy + MIME
  but no structural parse yet.
- "signed" means a **certificate table is present**, not that the Authenticode chain is
  valid — PacketIQ does not verify signatures.
- Entropy and indicators are **observations**, not a maliciousness verdict; the
  malware-feed reputation check (2.x) remains the verdict source.

### Known limitations ⚠️
- The compile timestamp and section names are **author-controllable** and reported
  as-is (a packer can forge both).
- **Offline install bundle not regenerated** — `vendor/wheels/` must gain `pefile`
  (and SQLAlchemy from Phase 1) for the three OSes before an air-gapped 3.0 install
  resolves; online installs are unaffected.

## Phase 4 — Threat Intelligence Aggregator — ✅ DONE (first slice)

A `packetiq/threatintel/` provider abstraction **over** the existing offline feed layer
(`enrichment/`), adding keyed, hash-first live lookups with caching and per-provider
rate limits. It is **opt-in only** — a lookup sends an indicator to a third party, so it
never runs in the default `analyze`. With no API keys configured it still works, querying
only the offline bundled feeds.

### Implemented ✅
- **Provider framework** — a small `Provider` contract and an aggregator that extracts
  the capture's own indicators (carved-file **sha256** first, then external IPs, then
  resolved domains; deduped and capped at 25 per kind), runs each active provider over
  each supported indicator, and reports an **honest consensus**: an indicator is
  `malicious` iff *any* provider flagged it, with every per-source verdict kept and shown.
- **`LocalFeedProvider`** (keyless, the backbone) — wraps the bundled `IOCStore`
  (`lookup_hash`/`lookup_ip`/`lookup_domain`). Fully offline and deterministic; it is the
  one provider exercised end-to-end for real in the suite.
- **`VirusTotalProvider`** (API v3) and **`OTXProvider`** (AlienVault OTX API v1) —
  key-gated live providers coded to each vendor's documented contract, every HTTP status
  branch handled (hit / clean / not-found / rate-limited / error).
- **Key storage** — `env → OS keyring → .env` precedence (`keyvault`), mirroring the
  copilot's key handling. Managed from the CLI with a new **`ti-keys`** group
  (`list` / `set` / `remove`); `set` reads the key with a hidden prompt and never echoes
  it. Keys are **never committed or logged**.
- **Cache + rate limit** — a sqlite KV cache with a TTL (default 24 h; the durable TI
  store for now) and an injectable-clock per-provider `RateLimiter` (VirusTotal defaults
  to 4/min for the public tier).
- **Surfaced** from one payload onto four surfaces: the CLI `THREAT INTELLIGENCE` panel
  (`--threat-intel` on `analyze` and `chat`), the web Threat-Intel panel + opt-in
  `POST /api/threat-intel/{job}` endpoint, and **both** copilot contexts (CLI
  `context_builder` and web `_build_chat_context`), via the shared
  `copilot/threat_intel` formatter.
- `keyring>=25.0` added (pure-Python), lockstep `pyproject` + `requirements`.
- Full suite + **100 % statement coverage** green; `ruff` + `mypy` clean. Every live path
  is tested against an **injected fake HTTP client** and a mocked keyring — **no test
  touches the network or the real OS keyring**.

### Scope of this first slice 🟡
- Three providers shipped: **bundled feeds + VirusTotal + OTX**. The remaining roadmap
  sources (**URLhaus, ThreatFox, AbuseIPDB, Google Safe Browsing, Hybrid Analysis,
  OPSWAT**) are deferred — each is a new `Provider` subclass against the same framework,
  with no change to the aggregator.
- The cache **is** the durable threat-intel store for now; folding verdicts into the
  evidence store (`evidence_*`) is deferred.

### Known limitations ⚠️
- **Live providers are coded to their documented APIs but not verified end-to-end here** —
  a real lookup needs a user-supplied key, and no live call is made in tests or during
  development. The offline `LocalFeedProvider` is the only path proven against real data.
- **Cisco Talos has no public lookup API** — it is intentionally **not** implemented; the
  roadmap mention stands as unsupported rather than faked.
- **VirusTotal's public API is non-commercial** and rate-limited (~4/min); PacketIQ states
  this and defaults the limiter accordingly. A commercial key is the user's own to supply.
- **Privacy:** a lookup discloses capture indicators (hashes, IPs, domains) to the chosen
  third party. This is why it is opt-in and never part of the default analysis.
- **Offline install bundle not regenerated** — `vendor/wheels/` must gain `keyring`
  (and its pure-Python deps) for the three OSes before an air-gapped 3.0 install resolves;
  online installs are unaffected. (Offline use still has the full bundled-feed provider.)

## Phase 5 — Investigation Graph — ✅ DONE

A `packetiq/investigation/` package that **synthesises** a typed entity-relationship graph
from values the pipeline already extracted — IPs, hosts, domains, users and carved files as
**nodes**, and the relationships between them as **edges** — and persists it into the
`evidence_entity` + `evidence_relationship` tables that have existed since the v1 schema.
Purely additive: it reads the finished `ExtractionResult`, invents no data, and the default
`analyze` is unchanged except for one new read-only panel.

### Implemented ✅
- **Builder** (`investigation/graph.py`) — one `build_graph(result, events, chains)` pass
  with a deduplicating `_Builder` whose invariant is that **every edge first materialises
  both of its endpoints**, so a persisted relationship can never dangle. Nodes dedupe on
  `(type, value)`; edges on the full `(src, dst, rel_type)` tuple.
- **Honest observed-vs-inferred provenance** — the heart of the phase. **Observed** edges
  are raw wire facts: `resolved_to` (DNS answers), `served_file` / `downloaded_file` (HTTP
  transfers), `authenticated_to` + `member_of` (WinRM/Kerberos principals). The
  `attacked` edge is **inferred** (`observed=False`) — it restates the detectors'
  interpretation of traffic, folding every event for one `(src, dst)` pair into a single
  edge carrying the worst severity, the event types, the ports and the protocols. All
  **nodes** are observed; v1 synthesises no inferred entities.
- **Identity reconciliation** — a principal seen as `DOMAIN\user` (WinRM) and as
  `user` / `user@REALM` (Kerberos) folds to one bare-account user node, with the NETBIOS
  and DNS realm forms kept as separate `member_of` domain nodes (both genuinely appear on
  the wire — truthful, not deduped away).
- **Threat-intel annotation** — when a prior `--threat-intel` run flagged an indicator,
  the matching node is marked `malicious` (no new node is invented).
- **Persistence** (`persistence/serializers.graph_rows` + `repository`) — the graph is
  built once, entities are inserted and flushed, then relationships are resolved to the
  flushed entity ids. `get_analysis` round-trips both tables with provenance intact. **No
  migration needed** — the tables and columns already existed (confirmed against
  `migrations.py`; `SCHEMA_VERSION` stays 2).
- **Surfaced** from one payload onto every surface via the shared `copilot/investigation`
  formatter: the CLI **`INVESTIGATION GRAPH`** panel (always on in `analyze` + `chat`),
  **both** copilot contexts (CLI `context_builder` + web `_build_chat_context`), and a new
  web **Investigation Graph** panel — a deterministic force-directed node-link diagram
  (observed = solid edges, inferred = dashed red) over the grouped relationship table.
- **No new runtime dependency** — the package is pure standard library.
- Full suite + **100 % statement coverage** green; `ruff` + `mypy` clean.

### Known limitations ⚠️
- **The graph is only as rich as the capture** — it draws nodes and edges from what the
  extractors found. An encrypted or sparse capture yields a sparse graph; nothing is
  inferred to fill gaps.
- **`attacked` is an interpretation, not a packet field** — it is marked inferred
  everywhere (dashed in the UI, `[inferred]` in text, `observed=False` in the store)
  precisely so a reader never mistakes a detector's conclusion for a raw observation.
- **The web diagram caps at the 70 most-connected entities** for legibility; the full
  graph is always complete in the evidence store and the relationship table notes any
  omission.

## Phase 6 — Authorised TLS decryption — ✅ DONE

A `packetiq/tlsdecrypt/` package that decrypts TLS **only** when the operator supplies
the session's own key material (an `SSLKEYLOGFILE`-format NSS keylog). Decryption is done
by shelling out to **`tshark`** (the Wireshark CLI, GPLv2) over a fixed-argument,
no-shell subprocess seam; PacketIQ links no GPL code. Strictly opt-in and strictly
local: a capture is analysed exactly as before unless a keylog is given, and the key
material never leaves the host — it is held in the OS keyring (names only in an on-disk
index) and written to a `0600` temp file only for the length of one `tshark` call, then
deleted. **Genuinely verified end-to-end** against a real TLS 1.3 session (see below),
not coded-but-unproven.

### Implemented ✅
- **Keylog parser** (`tlsdecrypt/keylog.py`) — a tolerant NSS-keylog reader that counts
  the secret labels actually present (`CLIENT_RANDOM` + the TLS 1.3 traffic/handshake/
  exporter secrets) and ignores blanks, comments and malformed lines. "No usable
  secrets" is detected by *absence of a valid line*, not by a process exit code.
- **tshark seam** (`tlsdecrypt/tshark.py`) — the one place PacketIQ spawns a process:
  `locate()` (honours a `PACKETIQ_TSHARK` override, else `PATH`), `version()`, and a
  `fields()` runner that builds the exact argv (`-r <pcap> -T fields -E separator=\t`,
  `-o tls.keylog_file:<keylog>` only when a keylog is given) and returns rows. The
  `subprocess.run` call is `# nosec`-annotated (fixed argv, no shell, located binary) and
  the whole seam is injected in tests via a fake `runner`, so the suite spawns nothing.
- **Decryptor** (`tlsdecrypt/decryptor.py`) — `decrypt_capture()` that **never raises** and
  reports one honest status: `ok`, `no_match`, `no_tls`, `no_keys`, `tshark_unavailable`
  or `error`. It reads SNI from ClientHello and the negotiated version + cipher from
  ServerHello — **preferring `tls.handshake.extensions.supported_version`** so a TLS 1.3
  session is reported as TLS 1.3 (not "1.2" from the legacy field) — and attaches decrypted
  HTTP request/response exchanges **only** to streams that were actually TLS.
- **OS-backed key storage** (`tlsdecrypt/keystore.py`) — `store` / `load` / `names` /
  `remove` over the system keyring, with a names-only JSON index (never secrets) and a
  `materialized()` context manager that puts a keylog on disk at `0600` only for one call.
- **Surfaced** from one payload via the shared `copilot/tls_decrypt` formatter onto every
  surface: the CLI **`TLS DECRYPTION`** panel and `--keylog` / `--keylog-name` on
  `analyze` + `chat`, a **`tls-keys`** CLI group (`list` / `set` / `remove`), **both**
  copilot contexts (CLI `context_builder` + web `_build_chat_context`), and a web
  **`POST /api/decrypt-tls/{job}`** endpoint + opt-in panel (keylog upload capped at 8 MiB).
- **No new runtime dependency** — it reuses the `keyring` library already added in Phase 4
  (threat-intel key storage). No new autouse test guard. Full suite + **100 % statement
  coverage** green (2878 tests); `ruff` + `mypy` + `bandit` clean.

### Verification (real tshark, not a mock) 🔬
- A vendored fixture (`tests/fixtures/tls_http.pcap` + `.keylog`, generated in-memory by
  `make_tls_sample.py` with **no sockets/network**) is a genuine TLS 1.3 exchange.
- Proven three ways with the installed `tshark`: the package (`decrypt_capture` → `ok`,
  `GET /secret` → `200`), the real CLI panel, and the web round-trip via the Starlette
  `TestClient`. A `skipif(shutil.which('tshark') is None)` smoke test re-proves it when
  tshark is present (skipped in CI); every line it touches is already covered by the
  fake-runner tests, so **coverage never depends on tshark being installed**.

### Known limitations ⚠️
- **Needs the session keys** — PacketIQ does not break TLS. Without the matching keylog
  (which only an endpoint under the operator's control can produce) the status is
  `no_keys` / `no_match` and nothing is decrypted. This is the authorisation boundary, by
  design.
- **Needs `tshark` on the host** — absent it, the status is `tshark_unavailable` and the
  rest of the analysis is unaffected. `tshark` is invoked as an external GPLv2 binary; it
  is never bundled.
- **HTTP-in-TLS is what is surfaced** — decrypted request/response lines are extracted for
  HTTP(S). Other decrypted application protocols are decrypted by tshark but not yet parsed
  into exchanges.

## Phase 7 — Autonomous Response — ✅ DONE (advisory slice)

A `packetiq/response/` package that turns a finished analysis into a prioritised,
evidence-tied **response plan** — typed actions, each at a response level, with
ready-to-apply firewall rule text — plus an **append-only audit** of what was advised.

> ⚠️ **Hard capability limit, honoured by design:** PacketIQ captures **passively** and
> **cannot block traffic inline.** Every action is out-of-band — a recommendation for a
> *separate* enforcement point (firewall / EDR / SOAR). PacketIQ **never enforces**: it
> executes nothing, and every surface says so. This is the Phase 0 architectural constraint,
> kept front-and-centre rather than papered over.

### Implemented ✅
- **Plan generator** (`response/planner.py`) — `build_plan(result, events, chains)` derives
  typed `ResponseAction`s from values the detectors and the optional threat-intel pass already
  produced; it **invents nothing**. Action kinds: `block_ip`, `block_domain`, `block_file_hash`,
  `isolate_host`, `reset_credential`. External attackers → IP blocks; the internal endpoints
  they compromised → host isolation; exposed/roasted accounts → credential resets; malicious
  files and confirmed indicators → IOC blocks. Only **external** IPs are ever blocked; only
  **internal** hosts are isolated — the extractor's own boundary decides which is which.
- **Three response levels** (`ResponseLevel`) classify confidence/blast-radius: **L1** a
  threat-intel-confirmed indicator (safe to automate downstream), **L2** inferred from
  behaviour (review first), **L3** no machine action — a human must act (isolate, reset).
  The levels never cause PacketIQ to act; they guide the operator.
- **Ready-to-apply rule text** (`response/rules.py`) — each IP block carries `nftables`,
  `iptables` and Windows `netsh` command text, with the exact inverse recorded so the action
  is reversible. Domain and hash blocks carry the IOC (for a resolver / proxy / EDR), not a
  packet-filter rule.
- **Append-only audit** — a new `evidence_response_action` table (the evidence store's **v3
  migration**, `SCHEMA_VERSION` 2→3, created idempotently like every table-adding step) records
  the advised actions alongside the analysis, written once and never mutated.
- **Surfaced** from one payload via the shared `copilot/response` formatter: the CLI
  **`RESPONSE PLAN`** panel (always on in `analyze` + `chat`), **both** copilot contexts
  (CLI `context_builder` + web `_build_chat_context`), and a read-only web **Response Plan**
  panel — every one carrying the passive-capture disclaimer.
- **No new runtime dependency** (pure standard library). No new autouse test guard. Full suite
  + **100 % statement coverage** green; `ruff` + `mypy` + `bandit` clean. Still 34 detections /
  21 detector modules (response/ is not a detector).
- **Verified on real traffic** — `packetiq analyze` on the demo capture produces a correct,
  prioritised plan (block the external scanner + the C2 peer, isolate the beaconing host, reset
  the exposed account); the plan persists and round-trips through the evidence store; the web
  panel renders it with no console errors.

### Known limitations ⚠️ (honest scope — the advisory slice, not auto-enforcement)
- **PacketIQ executes nothing.** This slice *generates and records* recommendations and the
  rule text to apply them; it does not run firewall commands, call an EDR/SIEM/SOAR, isolate a
  host or reset an account. Those adapters — and the emergency-stop / live-rollback machinery
  that only makes sense once something can be executed — are deliberately **deferred**. The
  value shipped is the evidence-tied plan and audit; wiring it to an enforcement point is the
  operator's step, by design and by the passive-capture limit above.
- **Domain blocks come from threat-intel-confirmed domains and DNS-tunnelling evidence**; other
  suspicious-domain heuristics are not yet turned into block actions.
- **A credential-reset action names an account only when a detector put one in its evidence**;
  where the account is not on the wire, no action is fabricated.
