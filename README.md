<div align="center">

  
<img src="https://github.com/user-attachments/assets/390aa3a6-bd5f-4291-a2bb-934d25a6931e" width="100%" alt="PacketIQ"/>



<a href="https://github.com/Jatinkumar78/PacketIQ">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=18&duration=3000&pause=800&color=3B82F6&center=true&vCenter=true&multiline=false&width=760&lines=Detect+threats+in+seconds+%F0%9F%94%8D;Real+threat-intel+enrichment+%E2%80%94+no+fabricated+data+%E2%9C%85;JA3%2FJA4+%C2%B7+YARA+%C2%B7+file+carving+%C2%B7+SIGMA+%C2%B7+STIX+%C2%B7+MISP;Map+MITRE+ATT%26CK+%2B+kill+chains+%F0%9F%8E%AF;PCAP+%C2%B7+Zeek+logs+%C2%B7+live+capture+%E2%9A%A1" alt="Typing SVG" />
</a>

<br/><br/>

[![CI](https://img.shields.io/github/actions/workflow/status/Jatinkumar78/PacketIQ/ci.yml?branch=main&style=for-the-badge&logo=githubactions&logoColor=white&label=CI)](https://github.com/Jatinkumar78/PacketIQ/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3b82f6?style=for-the-badge&logo=python&logoColor=white)](https://github.com/Jatinkumar78/PacketIQ/blob/main/pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-2%2C615%20passing-22c55e?style=for-the-badge&logo=pytest&logoColor=white)](https://github.com/Jatinkumar78/PacketIQ/tree/main/tests)
[![Coverage](https://img.shields.io/badge/coverage-100%25-22c55e?style=for-the-badge&logo=pytest&logoColor=white)](#-testing--quality)
[![Ruff](https://img.shields.io/badge/lint-ruff%20clean-000000?style=for-the-badge&logo=ruff&logoColor=white)](https://github.com/Jatinkumar78/PacketIQ/blob/main/.github/workflows/ci.yml)
[![License](https://img.shields.io/github/license/Jatinkumar78/PacketIQ?style=for-the-badge&color=8b5cf6)](https://github.com/Jatinkumar78/PacketIQ/blob/main/LICENSE)
[![Version](https://img.shields.io/badge/Version-2.0.0-60a5fa?style=for-the-badge)](https://github.com/Jatinkumar78/PacketIQ/blob/main/CHANGELOG.md)

[![Detections](https://img.shields.io/badge/detections-34%20types-dc2626?style=for-the-badge&logo=shield&logoColor=white)](#-detection-capabilities)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20mapped-eab308?style=for-the-badge&logo=target&logoColor=white)](https://attack.mitre.org/)
[![SIGMA](https://img.shields.io/badge/SIGMA-pySigma%20valid-f97316?style=for-the-badge&logo=yaml&logoColor=white)](https://github.com/SigmaHQ/sigma)
[![Threat Intel](https://img.shields.io/badge/Threat%20Intel-abuse.ch%20feeds-10b981?style=for-the-badge)](#-threat-intelligence)
[![GUI](https://img.shields.io/badge/100%25-GUI%20web%20app-3b82f6?style=for-the-badge&logo=googlechrome&logoColor=white)](#-web-interface)
[![FastAPI](https://img.shields.io/badge/FastAPI-async-009688?style=for-the-badge&logo=fastapi&logoColor=white)](#-web-interface)
[![Scapy](https://img.shields.io/badge/Scapy-packet%20engine-ef4444?style=for-the-badge&logo=python&logoColor=white)](#-inputs)
[![Security](https://img.shields.io/badge/security-policy-0ea5e9?style=for-the-badge&logo=openssf&logoColor=white)](https://github.com/Jatinkumar78/PacketIQ/blob/main/SECURITY.md)
[![Contributing](https://img.shields.io/badge/PRs-welcome-22c55e?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Jatinkumar78/PacketIQ/blob/main/CONTRIBUTING.md)

<br/>

[**Why PacketIQ**](#-why-packetiq) ·
[**Quick Start**](#-quick-start) ·
[**Detectors**](#-detection-capabilities) ·
[**Threat Intel**](#-threat-intelligence) ·
[**CLI**](#-cli-reference) ·
[**Web UI**](#-web-interface) ·
[**Integrations**](#-integrations--exports) ·
[**Architecture**](#-architecture) ·
[**Config**](#-configuration)

<br/><br/>

<img src="docs/screenshots/01-dashboard.png" alt="PacketIQ analyst dashboard — risk score, kill-chain coverage, protocol and severity breakdowns" width="100%"/>

<sub>⬆︎ <i>The live web app on the bundled <code>samples/demo_attack.pcap</code>: risk 100/100, 39 threat events, 5 correlated attack chains, 7 predicted follow-on attacks. <b>Every screenshot in this README is the real running app</b> — nothing mocked, nothing staged.</i></sub>

<br/><br/>

**`100%` recall** · **`90%` precision** on real CTU-13 malware · **`34`** detection types · **`7,855`** threat-intel indicators · **`2,615`** tests · **`100%`** coverage · **`ruff`-clean**

</div>

---

## 📡 What is PacketIQ?

**PacketIQ** is a defensive network-forensics platform for SOC analysts, threat hunters and incident responders. Feed it a packet capture (`.pcap` / `.pcapng` / `.cap`), a **Zeek `conn.log`**, a **NetFlow / IPFIX export**, or a **live interface**, and it produces a complete, evidence-backed analysis:

- **34 detection types** (across 21 detector modules) spanning recon, brute force, C2 beaconing, NetSupport RAT C2, DNS/ICMP tunneling and reconstruction, credential exposure, TLS fingerprinting, file transfers, multi-layer payload decoding, HTTP deep inspection and exploitation
- **Real threat-intel enrichment** — every IP and domain is checked against real OSINT feeds (abuse.ch, Tor, Spamhaus) bundled as dated snapshots and refreshable with `packetiq feeds update` (ThreatFox & MalwareBazaar need a free [abuse.ch Auth-Key](https://auth.abuse.ch/) since Oct 2026 — the bundled snapshots work without one)
- **Attack-chain correlation** with **MITRE ATT&CK** and Lockheed-Martin kill-chain mapping
- **Deployable detections** — pySigma-valid SIGMA rules, STIX 2.1 bundles, MISP push, evidence PCAP slices
- **Three interfaces** — a rich terminal UI, a real-time FastAPI web app, and a local dashboard
- **An optional AI SOC copilot** (Gemini / Groq / Claude) that answers questions about the capture

> [!IMPORTANT]
> **Built to be real, not flashy.** Threat-intel matches come from *actual* abuse.ch/Tor/Spamhaus feeds bundled in the repo — no invented hashes or IOCs. Threat-actor output is framed as **behavioural TTP overlap, not confirmed attribution**. The core analysis runs **fully offline**; AI is optional. No detector is perfect — always validate findings against the raw capture.

---

## 🎬 See It In Action

<div align="center"><sub>A guided tour of the browser app. Every image is the <b>real running app</b> — nothing mocked, nothing staged. All but one panel analyse the bundled <code>samples/demo_attack.pcap</code>; the tile marked <b>CTU-13</b> analyses <code>donbot.pcap</code>, a genuine Stratosphere botnet capture, because vendor lookup can only be shown on real hardware addresses — the demo capture's MACs are locally administered precisely so they name no real manufacturer.</sub></div>

<br/>

<table>
<tr>
<td width="50%" valign="top">
<img src="docs/screenshots/02-threat-events.png" alt="Threat events with an expanded 'why was this flagged' explainability panel"/>
<b>🔍 Threat Events → “Why was this flagged?”</b><br/>
<sub>Every detection expands into <b>what · why · evidence · recommended action · MITRE</b>, and every row carries a one-click <b>evidence-PCAP download</b>. No black box — each alert defends itself.</sub>
</td>
<td width="50%" valign="top">
<img src="docs/screenshots/03-attack-chains.png" alt="Attack-chain correlation with MITRE ATT&CK coverage heatmap and kill-chain pipeline"/>
<b>🔗 Attack-Chain Correlation</b><br/>
<sub>A <b>MITRE ATT&CK coverage heatmap</b> — 23 techniques across 8 tactics in this capture — plus a visual kill-chain pipeline per attacker and a one-click ATT&CK Navigator layer.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="docs/screenshots/04-possible-attacks.png" alt="Possible Attacks threat-forecast panel with per-prediction evidence"/>
<b>🔮 Possible Attacks — Threat Forecast</b><br/>
<sub>What this capture is <i>exposed to</i>, inferred from the services and behaviour actually observed — each with <b>the evidence that produced it</b> and why it follows. Labelled a prediction, not an event; when a scan found nothing open, it says so.</sub>
</td>
<td width="50%" valign="top">
<img src="docs/screenshots/05-network-graph.png" alt="Device-level network connection graph showing nine real hosts and the attacker's scan fan-out"/>
<b>🌐 Network Connection Graph</b><br/>
<sub>Device-level topology built from <b>link-layer evidence</b> — attacker, target, internal hosts, gateway/infra. Only NICs that actually transmitted are drawn: the sweep touched 25 addresses and 23 of them never answered, so they are counted on the attacker rather than invented as hosts.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="docs/screenshots/06-device-inventory.png" alt="Device inventory with MAC, OUI vendor, role and passive OS fingerprints"/>
<b>🖧 Device Inventory & OS Fingerprints <sup>CTU-13</sup></b><br/>
<sub>Every physical device that transmitted, keyed by <b>MAC</b> with OUI vendor, inferred role (host / gateway) and protocols — beside passive <b>TTL-based OS inference</b> and hop distance. On real hardware the vendor resolves: a Dell NIC and a VirtualBox NIC, and one MAC fronting eight addresses that is therefore the router.</sub>
</td>
<td width="50%" valign="top">
<img src="docs/screenshots/07-packet-inspector.png" alt="Wireshark-style packet inspector with layer tree and hex"/>
<b>🧬 Wireshark-style Packet Inspector</b><br/>
<sub>Every packet, searchable, colour-by-protocol — click any one for its <b>layer/field tree, raw hex</b> and “Explain with AI”. Protocol and Info come from <b>payload inspection like Wireshark</b>, not from the port number.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="docs/screenshots/08-timeline.png" alt="Attack timeline with activity density and phase transitions"/>
<b>🕰️ Attack Timeline</b><br/>
<sub>Activity density over the capture beside the reconstructed sequence — <b>phase transitions, chain starts and the silent gaps</b> between bursts, each traceable to its packets.</sub>
</td>
<td width="50%" valign="top">
<img src="docs/screenshots/09-sigma-rules.png" alt="Deployable SIGMA detection rules with inline YAML"/>
<b>📜 Deployable SIGMA Rules</b><br/>
<sub>Auto-generated and <b>pySigma-valid</b> (validated in CI), compatible with Splunk / Elastic / Sentinel / QRadar — readable inline as YAML, exported as a ZIP.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="docs/screenshots/10-threat-intel.png" alt="Real OSINT threat-intelligence feeds panel with provenance"/>
<b>📡 Real OSINT Threat Intel</b><br/>
<sub><b>7,855 indicators</b> across six abuse.ch / Spamhaus / Tor feeds ship in the box and refresh from source on demand (shown here freshly updated), each carrying <b>its provenance and age</b>. <b>Nothing fabricated</b> — and when a capture matches nothing, it says exactly that.</sub>
</td>
<td width="50%" valign="top">
<img src="docs/screenshots/11-attribution.png" alt="Threat-actor TTP overlap panel with disclaimers"/>
<b>🎯 Threat-Actor TTP Overlap</b><br/>
<sub>Behavioural similarity to known APT / crime-group profiles — <b>clearly labelled an investigative lead, <i>not</i> confirmed attribution</b>, on every single card. Honesty over hype.</sub>
</td>
</tr>
<tr>
<td width="50%" valign="top">
<img src="docs/screenshots/12-exports.png" alt="Export and share panel"/>
<b>📤 Export & Share</b><br/>
<sub><b>Court-ready PDF</b> (chain-of-custody + SHA-256), STIX 2.1, MISP push, ATT&CK Navigator layer, SIGMA ZIP, evidence-PCAP carving, Telegram / Slack / email.</sub>
</td>
<td width="50%" valign="top">
<b>…and the rest of the app</b><br/>
<sub>Also in the browser, and not pictured here: a streaming <b>AI SOC copilot</b>; a <b>live-capture monitor</b> that streams packets and findings straight off a NIC; a version-aware <b>NVD/CVE + CISA-KEV</b> vulnerability panel; and a local <b>analysis history</b> of every capture you have run.</sub>
</td>
</tr>
</table>

---

## 🧠 Why PacketIQ?

| | Most "PCAP analyzers" | **PacketIQ** |
|---|---|---|
| Threat intel | hardcoded / made-up signatures | **real abuse.ch + Tor + Spamhaus feeds**, refreshable |
| Attribution | "this is APT28 (92%)" from a port scan | **honest TTP-overlap score with disclaimers** |
| Output | a wall of text | SIGMA (pySigma-valid), STIX, MISP, HTML report, evidence PCAP |
| Inputs | PCAP only | **PCAP · Zeek conn.log · NetFlow/IPFIX · live capture** |
| Detections | a few heuristics | **34 detection types** incl. NetSupport RAT C2, recursive payload decoding + XOR, CTF-flag/secret extraction, cleartext session recovery, Kerberos, LDAP, SMB, DCERPC and WinRM AD attacks, JA4, TLS certs, YARA, file carving |
| Trust | unverifiable claims | **2,615 tests, 100% line coverage, CI, ruff-clean, fuzz-tested parser** |
| Interface | terminal | **100% GUI web app — double-click to launch** |

---

## 🚀 Quick Start

> [!TIP]
> **PacketIQ is a 100% GUI web app — you never need the terminal.** Everything (upload, detection, threat-intel, SIGMA/STIX/MISP export, evidence PCAPs, history, AI chat) lives in the browser.

### ⭐ Easiest — just double-click

1. **Download / clone** this repo.
2. Double-click **`PacketIQ.command`** (macOS / Linux) or **`PacketIQ.bat`** (Windows).
3. That's it — the first run installs everything automatically (~1–2 min), then your browser opens to the app. Drag in a capture and go.

> First time on macOS? If you get a security prompt, right-click `PacketIQ.command` → **Open** → **Open**. You only do this once.

<details>
<summary><b>Windows: if your anti-virus objects to the download</b></summary>

PacketIQ detects webshells and other malicious content carried in network traffic, so its YARA rules have to contain the patterns they match, and the tests for those rules have to contain something for them to match. Written out plainly, that reads to a desktop scanner exactly like the thing it detects — Microsoft Defender flagged an earlier source zip as `Backdoor:PHP/Remoteshell.F` over a Python test fixture that is never executed, and deleted the whole archive.

That is fixed rather than excused. **No file in this repository contains a contiguous malware signature**: the EICAR pattern is written as bytes in the rule file, the webshell patterns are deliberately fragments with no PHP tag, and the test fixtures are assembled at runtime. `tests/test_repo_hygiene.py` scans the tracked file set on every CI run and fails the build if a literal reappears, so the download stays clean. Detection is unchanged — the same rules match the same bytes, and `tests/test_yara.py` proves it against the published EICAR digest.

If a scanner on a managed machine still queries it: nothing here is an executable, the repository ships **no binaries and no packet captures** (the demo capture is generated locally on first run and contains synthetic attack *behaviour*, not malware), and `PacketIQ.bat` is a plain launcher that creates a virtualenv and runs `pip install .`. All of it is readable source you can inspect before running.

</details>

### Alternative — one command

```bash
git clone https://github.com/Jatinkumar78/PacketIQ.git
cd PacketIQ
./quickstart.sh                 # creates venv, installs, builds a demo capture, opens the web app
```

<details>
<summary><b>Linux / Ubuntu — install two prerequisites first</b></summary>

PacketIQ needs **Python 3.11+**, plus `git` and the `venv` module. macOS ships these; a fresh Ubuntu may not, so install them once:

```bash
sudo apt update && sudo apt install -y git python3-venv python3-pip
```

`python3-venv` is the one people miss — without it `python3 -m venv` fails with *“ensurepip is not available”*.

Then check your version:

```bash
python3 --version
```

**Ubuntu 24.04** ships Python 3.12 — you're set. **Ubuntu 22.04** ships Python 3.10, which is below the floor; install 3.11 alongside it (no need to change the system default — `quickstart.sh` looks for `python3.11` by name):

```bash
sudo apt install -y python3.11 python3.11-venv
```

On an older release where `python3.11` isn't in `apt`, add it first with `sudo add-apt-repository ppa:deadsnakes/ppa`. Then run `./quickstart.sh` and open **http://localhost:8080**. No `sudo` on a managed machine? If Python 3.11+ is already installed, `./quickstart.sh` works without the `apt` step.

**Air-gapped / no internet?** PacketIQ ships a full offline bundle: every dependency is pre-downloaded as a wheel under `vendor/wheels/`, for **Linux (x86_64), Windows (x86_64) and Apple-Silicon macOS**, each on Python 3.11 / 3.12 / 3.13. Copy the project folder to the target and run [`./install_offline.sh`](install_offline.sh) (Linux/macOS) or [`install_offline.bat`](install_offline.bat) (Windows) — it builds a fresh venv and installs everything with **zero network**. The copilot then runs against your local/bridged Ollama. Full guide: [vendor/README.md](vendor/README.md).

</details>

### Alternative — Docker

```bash
docker compose up --build       # → http://localhost:8080
```

Then open **http://localhost:8080** and drag in `samples/demo_attack.pcap` — `./quickstart.sh` writes it for you, and `python samples/generate_sample.py` rebuilds it byte-for-byte at any time (the Docker image does not ship it).

> The core analysis needs **no API keys** and runs **fully offline** (the web UI bundles its own JS — no CDN). Keys are only for the optional AI copilot: click **⚙ Keys** in the copilot panel and paste a free `GEMINI_API_KEY` or `GROQ_API_KEY` right in the app — it applies **instantly, no restart** (or add it to `.env`). Prefer zero keys? Run a **local model with Ollama** — offline and private.

<details>
<summary>Developer / CLI install (optional)</summary>

```bash
python3 -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev,yara,geoip]"                   # everything (tests, YARA, GeoIP)
pytest                                                # run the 2,615-test suite
pytest --cov=packetiq --cov-report=term-missing      # with line-coverage report
```
The CLI (`packetiq …`) is the same engine the web app uses — handy for scripting/CI, but not required.

**Test coverage: 100%** — every one of the 14,546 statements in `packetiq/` is executed by the suite (`pytest-cov`), measured over the *whole* codebase including the hardware-dependent live-capture path, the terminal renderers and every AI provider arm. Nothing is omitted to flatter the number: the only exclusions are `if TYPE_CHECKING`, `...` Protocol stubs, `raise NotImplementedError` and `__main__` guards. Code that proved genuinely unreachable was **deleted**, not excluded. CI enforces the **100% floor** on every push for **every supported interpreter, 3.11 and 3.12**, so a line can never ship untested.

Coverage here is a property of the *suite*, not of the machine that runs it, and that distinction is enforced rather than assumed. Eight rules are fixed in `tests/conftest.py`, and `tests/test_harness_guards.py` asserts each one still holds: a test gets its own history database and its own evidence store, may not open a socket, may not open a real capture device, never sees the machine's own list of network interfaces, never resolves a link-layer address on the wire (neither the destination nor its own), is told the machine has one fixed amount of RAM (the local-model picker branches on it), and renders every table at one fixed width. Without those guards a workstation quietly flatters the number — a Mac with capture privileges really does start a live capture, a machine running `ollama serve` really does find an AI provider, a laptop with four Thunderbolt bridge adapters really does exercise the branch that ranks them, a Mac whose account may capture really does put the ARP request on the wire that scapy needs to finish building a packet, and a frame built with no source MAC really does carry the address of whichever NIC the host has. Every OS-specific and host-specific path — the macOS/Linux/Windows capture-privilege checks, the interface enumerator, the whole `/api/live/*` lifecycle — is therefore driven from a fixture, so a line is covered on every matrix leg or on none. Verified by measuring the suite under simulated runner environments (Linux dispatch, denied capture socket, denied `/dev/bpf`, no local model, no external tools) on 3.11 and 3.12: 100.00% in every one.

The floor is **Python 3.11**. 3.9 reached end of life in October 2025 and 3.10 in October 2026, and on both of them the dependency closure resolved to releases with published advisories and no newer version to install — 111 of them on 3.9, and still 42 on 3.10, because the `pillow` release that fixes them requires 3.11. Support was dropped rather than that residual being carried quietly; [SECURITY.md](SECURITY.md) records what each floor cost.

The 3.9 leg left something behind, though, and it is worth recording why the suite is shaped the way it is. CPython 3.9 threaded the conditional jump for each operand of a short-circuit guard straight past the `continue` that followed it, so the line was recorded only when the *last* operand fired. That was never a quirk to work around: the twelve lines it reported unhit were twelve guards whose second half nothing tested — a Zeek record with an originator but no responder, a `Server:` banner naming a product with no version, a commented-out `.env` assignment, a NetFlow template whose fields declare zero width. 3.10 and later record the line whichever operand fires and called all twelve covered. The twelve tests written to answer 3.9 are still here; the leg that exposed them is not.

**Platforms.** The suite runs in CI on Linux (all four interpreters), macOS and Windows. The coverage gate stays on the Linux legs deliberately: coverage of the platform branches is necessarily different on each OS, so one number measured three ways would be three different claims.
</details>

---

## 🛡️ Detection Capabilities

Every detector emits a structured event with severity, confidence, evidence and a MITRE technique.

| Detector | Method | MITRE | Severity |
|----------|--------|-------|----------|
| **Brute Force** | SYN-burst sliding window per auth port + avg-bytes/conn legitimacy filter (SSH/FTP/Telnet/RDP/VNC) | T1110 | HIGH → CRITICAL |
| **Port Scan** | Distinct dest-ports per (src→dst) | T1046 | MEDIUM → CRITICAL |
| **Host Scan** | Distinct dest-hosts per (src, port) | T1018 | MEDIUM → HIGH |
| **Stealth SYN Scan** | Half-open SYNs with no SYN-ACK | T1046 | MEDIUM → HIGH |
| **ARP Scan** | One sender ARP-requesting ≥ 20 distinct targets — layer-2 host discovery that never sends an IP packet | T1018 / T1595 | MEDIUM → HIGH |
| **ARP Spoofing** | One IPv4 announced by more than one MAC (IP→MAC conflict) | T1557.002 | HIGH |
| **DoS Flood** | ≥ 60 *unanswered* SYNs concentrated on one endpoint, tiered by volume and rate | T1499 / T1499.002 | MEDIUM → HIGH |
| **C2 Beacon** | Coefficient-of-variation **+ jitter-tolerant periodicity** on inter-arrival times | T1071 | MEDIUM → CRITICAL |
| **NetSupport RAT** | NetSupport Manager abused as a RAT, read from its self-identifying HTTP headers (`User-Agent: NetSupport Manager`, `Server: NetSupport Gateway`, `CMD=` protocol) on plain HTTP — including port 443 — with the C2, first-seen start time and infected host | T1219 | CRITICAL |
| **DNS DGA** | Shannon entropy + trusted-domain allowlist + compound-word filter | T1071.004 | HIGH |
| **DNS Tunneling** | Oversized query-name length analysis **plus full exfil reconstruction** — subdomain labels grouped by base domain, ordered, concatenated and run through the recursive decoder to recover the file/flag/command that left | T1048 / T1071.004 | HIGH → CRITICAL |
| **ICMP Tunneling** | Sustained ICMP byte volume, **plus echo-payload reassembly** (ordered by sequence number) through the artifact decoder to recover smuggled data | T1095 / T1048.003 | MEDIUM → HIGH |
| **Credential Exposure** | Cleartext creds in HTTP/FTP/SMTP/IMAP/POP3/Telnet | T1552 | HIGH → CRITICAL |
| **Suspicious TCP Flags** | RFC-violating XMAS / FIN scans (order-independent) | T1046 | HIGH |
| **Protocol Misuse** | SMB-to-internet (EternalBlue/ransomware), cleartext to external | T1021 / T1571 | HIGH → CRITICAL |
| **JA3 / JA4 Fingerprint** | TLS ClientHello hash vs **real abuse.ch SSLBL JA3 feed** (+ JA4 surfaced) | T1573 | HIGH → CRITICAL |
| **TLS Certificate** | Self-signed / expired / abnormally-long-validity server certs | T1573 / T1036 | LOW → HIGH |
| **HTTP Attack** | SQLi · XSS · path traversal · command injection · **Log4Shell** · webshell · scanner UAs | T1190 / T1059 | MEDIUM → CRITICAL |
| **File Carving** | TCP reassembly → magic-byte ID (incl. PNG/JPEG) → **MD5 + SHA-1 + SHA-256** → **MalwareBazaar** + **YARA**, with embedded strings (URLs, flags) and document/image metadata (PDF Title/Author, PNG tEXt, JPEG comment) in the finding | T1105 / T1204 | MEDIUM → CRITICAL |
| **IOC Match** | External IP/CIDR/domain vs real threat-intel feeds | T1071 / T1090 | MEDIUM → CRITICAL |
| **Kerberos User Enumeration** | AS-REQ principals paired with the KDC's own reply — `KDC_ERR_C_PRINCIPAL_UNKNOWN` means no such account, `KDC_ERR_PREAUTH_REQUIRED` means it exists. Names the accounts found | T1087.002 | MEDIUM → HIGH |
| **Kerberos Brute Force** | `KDC_ERR_PREAUTH_FAILED` across many distinct accounts from one source: password spraying under the lockout threshold | T1110.003 | HIGH |
| **Kerberos Roasting** | AS-REP issued to a request carrying no pre-authentication (AS-REP roasting), and service tickets requested for non-krbtgt SPNs, RC4 flagged (Kerberoasting) | T1558.003 / T1558.004 | MEDIUM → CRITICAL |
| **Kerberos Anomaly** | Ticket requests offering only RC4 where a current Windows client negotiates AES: a deliberate downgrade to cheaper-to-crack material | T1558 / T1600 | MEDIUM |
| **WinRM Execution** | WS-Management POSTs to `/wsman` on 5985/5986: the remote-shell channel, graded by volume and by whether the client is Microsoft's own or tooling (Evil-WinRM, Ruby/Python PSRP) | T1021.006 / T1059.001 | MEDIUM → CRITICAL |
| **NTLM Authentication** | Account, domain and claimed workstation lifted from the NTLM type 3 message in an `Authorization` header, which stays in clear text even when the payload does not | T1557.001 | MEDIUM → HIGH |
| **LDAP Enumeration** | Searches decoded back into the filter an operator typed, with the base object and attributes asked for; RootDSE discovery called out, and `servicePrincipalName` / `userAccountControl` named for what they hunt | T1087.002 / T1482 | MEDIUM → HIGH |
| **SMB Lateral Movement** | Tree connects to `ADMIN$` / `C$` / `IPC$` and the named pipes behind them (`svcctl` = PsExec, `atsvc` = scheduled task), plus the account from the SPNEGO blob | T1021.002 / T1569.002 | HIGH → CRITICAL |
| **SMB File Access** | Filenames from SMB2 Create, with bytes read and written per direction | T1570 / T1039 | MEDIUM → HIGH |
| **DCERPC Suspect Bind** | RPC binds identified by interface UUID: `svcctl` (PsExec), `atsvc` (scheduled task), `drsuapi` (DCSync), `spoolss` (PrintNightmare), named by what they are used for even when the call is encrypted | T1021.003 / T1003.006 | MEDIUM → CRITICAL |
| **DCERPC Recon** | Endpoint-mapper probing and rejected binds: the RPC surface being mapped before a service is chosen | T1135 / T1046 | LOW |
| **Cleartext Credentials** | FTP/Telnet/HTTP/**SMTP/IRC** logins reassembled from the stream, the **password shown** because it was sent unencrypted; the login that worked separated from the brute-force spray | T1552.001 | CRITICAL |
| **HTTP Deep Inspection** | Full request/response reassembly: POST parameters, Basic/Bearer auth, session cookies, custom `X-*` headers, multipart uploads, and **gzip/deflate response bodies decompressed before scanning** — flags and secrets recovered from any body | T1552.001 / T1071.001 | HIGH → CRITICAL |
| **Email / Chat / Terminal** | SMTP envelopes, subjects and AUTH creds; IRC nicks, channels and the messages themselves; Telnet logins read from the echoed prompts — the real-world *conversations* on the wire | T1552.001 / T1071 | MEDIUM → CRITICAL |
| **Suspicious File Transfer** | FTP uploads reconstructed from the control channel: the working directory and the uploaded filename, plus indicators (URLs, call-back addresses) carved from the file | T1105 / T1071.002 | MEDIUM → HIGH |
| **Reverse Shell** | An interactive shell reassembled from a cleartext TCP stream: the commands the attacker typed, the hostname, privilege escalation, and any tool pulled from GitHub | T1059.004 / T1571 | CRITICAL |
| **Encoded Payload** | Recursive multi-layer decoder (Base64 / Base32 / hex / gzip / zlib / URL / ROT13, up to 4 passes) plus a single-byte XOR solver with known-plaintext cribs — the transform chain is recorded | T1140 / T1132 | HIGH |
| **Extracted Secret** | CTF flags (forward, reversed, hex-encoded), JWTs, PEM/OpenSSH private keys (by fingerprint), AWS/Slack/Google API keys, PowerShell `-EncodedCommand` and bash `/dev/tcp` shells carved from decoded streams | T1552 / T1119 | MEDIUM → CRITICAL |
| **Passive OS Fingerprint** | TTL-based OS inference (informational) | — | info |

---

## 📊 Validated on *Real* Malware — Not Just Self-Made Fixtures

PacketIQ is measured against the **Stratosphere CTU-13 / Malware Capture Facility** dataset — genuine botnet captures with authoritative third-party ground-truth labels — by running the exact same detection pipeline the CLI and web app use.

| Metric | Score | What it actually means |
|---|:--:|---|
| **Recall** | **100%** | every one of **9 real malware captures** (6 families, ~1.64 M packets) was caught — **zero misses** |
| **Precision** | **90%** | there is **1** "false positive" — and it is itself a *correct* detection of real inbound internet scanning, on a host the dataset labels host-benign |
| **F1** | **94.7%** | balanced score across the confusion matrix |
| **Per-detector recall** | transparent | every decision traces to a specific, inspectable detector carrying its own evidence — the opposite of a black box |

> [!NOTE]
> **The precision is an honest 90%, not a fabricated 100%.** The single false alarm is [documented and analysed openly](reports/detection_real.md) rather than suppressed — because a triage tool that stays silent on real inbound scanning would be *worse*, not better. Recall is the priority for forensic triage, and it is 100%. Reproduce it yourself:
> ```bash
> bash datasets/fetch_ctu.sh
> python tools/validate.py --manifest datasets/ctu13_manifest.json
> ```
> Full breakdown, per-capture and per-detector: [`reports/detection_real.md`](reports/detection_real.md).

---

## 🌐 Threat Intelligence

PacketIQ ships **real, verbatim snapshots** of public OSINT feeds and matches every observed indicator against them. Nothing is fabricated.

| Feed | Source | What it catches |
|------|--------|-----------------|
| **Feodo Tracker** | abuse.ch | Active botnet C2 IPs (QakBot, Dridex, …) |
| **ThreatFox** | abuse.ch | IPs / domains / URLs tied to malware families |
| **MalwareBazaar** | abuse.ch | Known-malware file hashes (used by file carving) |
| **Tor exit list** | Tor Project | Anonymised-source traffic |
| **Spamhaus DROP** | Spamhaus | Hijacked / bad netblocks (CIDR) |
| **SSLBL JA3** | abuse.ch | Malicious TLS client fingerprints |
| **NetAPI** *(opt-in)* | netapi.com | Recent honeypot-attacker IPs — **unverified, off by default**, loaded at MEDIUM so it never overrides a curated hit |

```bash
packetiq feeds status      # show loaded feeds + entry counts + abuse.ch key state
packetiq feeds update      # refresh from source into ~/.packetiq/feeds
packetiq feeds keys set    # store your free abuse.ch Auth-Key (unlocks ThreatFox + MalwareBazaar refresh)
```

Since **21 Oct 2026** abuse.ch requires a **free Auth-Key** ([auth.abuse.ch](https://auth.abuse.ch/)) to refresh ThreatFox and MalwareBazaar; store it with `packetiq feeds keys set` (resolved env → OS keyring → `.env`). The bundled snapshots still load without one. The opt-in NetAPI feed is enabled with `PACKETIQ_ENABLE_NETAPI=1` (or `[enrichment] netapi_enabled = true`).

Bring your own feed with `PACKETIQ_JA3_BLOCKLIST` / `PACKETIQ_YARA_RULES` / `PACKETIQ_FEED_DIR`.

---

## 📟 CLI Reference

```
packetiq <command> [options]
```

| Command | Description | Example |
|---------|-------------|---------|
| `analyze` | Full threat analysis with terminal report | `packetiq analyze dump.pcap --full` |
| `webapp` | Launch the real-time web app | `packetiq webapp --port 9090` |
| `dashboard` | Launch the local single-capture dashboard | `packetiq dashboard dump.pcap` |
| `report` | AI-generated SOC incident report (markdown) | `packetiq report dump.pcap -o report.md` |
| `html` | **Self-contained offline HTML report** (with network graph) | `packetiq html dump.pcap -o report.html` |
| `chat` | Interactive AI Q&A about the capture | `packetiq chat dump.pcap --provider ollama --model qwen2.5:3b` |
| `crack` | **Opt-in offline**: crack an AS-REP roast and decrypt the WinRM session it unlocks (recovers the password, commands and flag). `--crack` also works on `analyze` and `chat`, feeding the recovery to the copilot | `packetiq crack dump.pcap -w rockyou.txt` · `packetiq chat dump.pcap --crack` |
| `timeline` | Chronological kill-chain timeline | `packetiq timeline dump.pcap --full` |
| `sigma` | Export pySigma-valid SIGMA rules | `packetiq sigma dump.pcap --out ./rules/` |
| `stix` | Export IOCs as a STIX 2.1 bundle | `packetiq stix dump.pcap -o iocs.json` |
| `cve` | Look up real CVEs (NIST NVD) for software seen in the capture | `packetiq cve dump.pcap` |
| `vulns` | Version-aware vuln assessment — NVD CPE + CVSS + **CISA KEV** | `packetiq vulns dump.pcap` |
| `navigator` | Export a MITRE ATT&CK Navigator layer of detected techniques | `packetiq navigator dump.pcap -o layer.json` |
| `misp` | Push IOCs to a MISP instance | `packetiq misp dump.pcap --dry-run` |
| `slice` | Carve a finding's packets into an evidence PCAP | `packetiq slice dump.pcap --ip 1.2.3.4 -o ev.pcap` |
| `zeek` | Analyze a Zeek `conn.log` (no PCAP needed) | `packetiq zeek conn.log` |
| `netflow` | Analyze a NetFlow v5/v9/IPFIX export (no PCAP needed) | `packetiq netflow flows.bin` |
| `live` | Real-time monitoring on a NIC (or `--read` replay) | `packetiq live -i en0` |
| `setup-capture` | **One-time** capture-privilege setup (no per-run sudo) | `packetiq setup-capture` |
| `fuse` | Fuse multiple captures into one campaign | `packetiq fuse day1.pcap day2.pcap` |
| `feeds` | Manage threat-intel feeds | `packetiq feeds update` |
| `history` | List recent analyses (local SQLite) | `packetiq history` |
| `notify` | Test Slack / email / webhook alert channels | `packetiq notify --status` |
| `alert` | Configure & test Telegram alerts | `packetiq alert setup` |
| `version` | Print version | `packetiq version` (or `packetiq --version` / `-V`) |

---

## 🖥️ Web Interface

**Everything PacketIQ can do is in the browser — no terminal required.** A modern FastAPI single-page app with real-time WebSocket progress:

- **Drag-and-drop upload** — `.pcap` / `.pcapng` / `.cap`, a Zeek `conn.log`, a **NetFlow/IPFIX export**, **or 2+ captures for a fused campaign**
- **Risk dashboard** — score, severity breakdown, protocol mix, top talkers, and the predicted follow-on attacks
- **Possible Attacks** panel — a **threat forecast**: what the capture is *exposed to*, inferred from the services and behaviour actually observed, each prediction carrying the evidence that produced it, why it follows, the recommended action and its MITRE techniques. Explicitly a prediction, never reported as an event — and it stays quiet on a benign capture
- **Interactive connection graph** — force-directed and draggable, drawn at **device level from link-layer evidence**: one node per NIC that actually transmitted, colour-coded attacker / target / internal / gateway-infra, with scan and attack edges. Addresses that were only ever *probed* are left out rather than drawn as hosts that may not exist
- **Assets** panel — a **device inventory** (MAC, OUI vendor, inferred role, protocols, packet counts) beside passive **TTL-based OS fingerprints** with hop distance and internal/external scope
- **Packet inspector** — browse **every packet** with search; click any packet to see its layer/field tree + hex (Wireshark-style, but friendly), and **"Explain with AI"**. Protocol + Info columns are decided by **payload inspection like Wireshark** (a bare SYN on :80 reads "TCP", a real handshake reads "TLS 1.2 Client Hello", etc.), not by port alone
- **Threat events** table with evidence, confidence, a **precision grade** (Confirmed/High/Probable/Tentative) and an expandable **"Why was this flagged?"** panel (what · why · evidence · recommended action · MITRE), plus a **per-finding evidence-PCAP download (⬇)**
- **Attack chains** with a **visual kill-chain pipeline**, a **MITRE ATT&CK coverage heatmap**, and a one-click **ATT&CK Navigator layer** export
- **Threat-actor TTP overlap** (clearly labelled *not* attribution)
- **Export & Share** panel — HTML report, **court-ready PDF report** (chain-of-custody + SHA-256 + ATT&CK coverage + per-finding reasoning), **AI SOC report (markdown)**, **ATT&CK Navigator layer**, SIGMA ZIP, STIX bundle, **MISP push**, evidence-PCAP carving
- **Notifications** — **one-click ✈️ Connect Telegram** (paste a @BotFather token, it **auto-detects your chat ID** and sends a live test — no file editing), then test + send findings to Telegram / Slack / email / webhook right from the panel
- **Threat Intel** panel — **dynamic per capture**: shows exactly which feed indicators (IOC IPs/domains, malicious JA3, known-malware hashes) matched *this* PCAP and on which hosts, above the loaded-feed inventory with **one-click "Update feeds"**
- **Vulnerabilities** panel — one-click assessment that maps each host's observed software → **CPE** → **real NVD CVEs** (version-aware) → **CVSS** → **CISA KEV** (actively-exploited) → a vulnerability risk score, and **correlates observed exploit attempts against the target's real software** (attack seen + target vulnerable). All data from NVD + CISA; encrypted traffic exposes no banners
- **History** panel — every past analysis, recorded locally
- **Live Monitor** panel — pick an interface, watch **every packet + findings** stream live, **download the captured PCAP**, or **"Stop & Analyze"** to run the full report on it. First run needs capture rights — a **"🔓 Enable live capture (one-time)"** button does the OS setup for you (one password prompt), so no per-run `sudo` afterwards
- **Timeline** — an activity-density bar beside the reconstructed sequence: kill-chain phase transitions, chain starts, individual findings and the silent gaps between bursts
- **WinRM offline recovery** — when a capture holds an encrypted WS-Management (PowerShell Remoting / Evil-WinRM) session, PacketIQ **automatically** cracks the account's AS-REP roast and decrypts the session **offline** during analysis, revealing the password, the commands that ran and any flag, and hands them to the copilot so it answers about them with no extra step (a **Recover credentials & commands** button re-runs it on demand; set `PACKETIQ_AUTO_RECOVER=0` to make it manual-only). Pure offline crypto, no network
- **AI copilot** chat panel (streaming, optional)

> **100% feature parity with the CLI.** Single & multi-capture analysis, Zeek logs, NetFlow/IPFIX exports, live capture, SIGMA / STIX / MISP / HTML / AI reports, evidence PCAPs, threat-intel feeds, history, and alerts are all driveable from the browser — the CLI just shares the same engine for scripting/CI.

```bash
packetiq webapp --host 0.0.0.0 --port 8080
```

**REST API (for scripts / CI):**

```bash
curl -F file=@capture.pcap http://localhost:8080/api/analyze        # full JSON analysis
curl -X POST http://localhost:8080/api/recover/<job>                 # crack AS-REP + decrypt WinRM (offline)
curl http://localhost:8080/api/report/<job>.html                    # HTML report
curl http://localhost:8080/api/stix/<job>                           # STIX bundle
curl http://localhost:8080/api/sigma/<job>/rules.zip                # SIGMA rules
```

---

## 🔌 Integrations & Exports

| Output | Format | How |
|--------|--------|-----|
| **SIGMA** | pySigma-valid YAML (validated in CI) | `packetiq sigma` · web ZIP |
| **STIX 2.1** | indicator bundle (MISP / OpenCTI / TAXII) | `packetiq stix` · `/api/stix` |
| **MISP** | pushed Event via REST | `packetiq misp` |
| **Evidence PCAP** | Wireshark-ready sub-capture | `packetiq slice` |
| **HTML report** | offline, self-contained, with graph | `packetiq html` |
| **Markdown report** | AI-written SOC report | `packetiq report` |
| **Alerts** | Telegram · Slack · email (SMTP) · webhook | `packetiq notify` / `alert` |

---

## 🧩 Inputs

- **PCAP / PCAPNG / CAP** — streamed packet-by-packet (memory-bounded)
- **Zeek `conn.log`** (TSV or JSON) — flow-log analysis without a raw capture
- **NetFlow / IPFIX** (v5 · v9 · IPFIX export files) — flow-telemetry analysis at collector scale, no raw capture
- **Live capture** — `packetiq live -i <iface>` (sliding-window IDS) or `--read file.pcap` to replay offline. Capturing raw packets needs OS privileges; run **`packetiq setup-capture` once** (or click *"🔓 Enable live capture (one-time)"* in the web Live Monitor) and you won't need `sudo` per run. It installs **ChmodBPF** on macOS (the same mechanism Wireshark uses), grants **CAP_NET_RAW** to Python on Linux via `setcap`, and checks **Npcap** on Windows.

---

## 🤖 AI Copilot (optional)

| Provider | Starting model | Cost |
|----------|----------------|------|
| Google Gemini | `gemini-flash-lite-latest` | 🆓 free |
| Groq | `openai/gpt-oss-120b` | 🆓 free |
| Anthropic | `claude-sonnet-4-6` | 💳 paid |
| Local Ollama | `qwen2.5:7b-instruct` | 🆓 free, offline |

These are starting points, not a catalogue — the real list is loaded from each provider (see below), and a model you pick there overrides them.

**Pick the model, don't be given one** — every provider has a **model dropdown** next to the provider selector in the AI Copilot panel (and in *Keys → Providers*), so you can choose which model answers instead of accepting whatever the runtime picked. Choosing applies immediately, is saved to `.env` as `<PROVIDER>_MODEL`, and works from the CLI too — `packetiq chat capture.pcap --provider ollama --model qwen2.5:3b`. Set it by hand with `GEMINI_MODEL`, `GROQ_MODEL`, `ANTHROPIC_MODEL` or `OLLAMA_MODEL` if you prefer. (Endpoint: `POST /api/ai/model`; send an empty model to go back to automatic.)

**Every name in that dropdown came from the provider, not from us** — opening the panel asks each configured provider's own models endpoint what *your key* can actually call, and lists exactly that, with the display name and context window the provider reports (`gemini-2.5-pro · 1M ctx · Gemini 2.5 Pro`, `openai/gpt-oss-120b · 128K ctx · OpenAI`). Measured on one real setup: **37 Gemini models, 9 Groq models, 3 local**. Entries the provider marks as something other than text-to-text — Whisper transcription, Orpheus speech — are dropped, because they cannot answer a chat request at all. The list is cached for 15 minutes and reloaded by the **Refresh** button or whenever a key changes. If a provider cannot be reached the panel says so and falls back to PacketIQ's built-in names, **labelled as built-in** rather than presented as confirmed — and any model you typed in yourself is shown as `unverified`. Endpoint: `POST /api/ai/models/refresh`.

> This is not cosmetic. Groq retired `llama-3.3-70b-versatile`, which was this project's compiled-in default, and every Groq request began returning **404**. A hardcoded model list is a claim with a shelf life; the live catalogue is the provider's own answer, and `_model_for` now prefers it over any name compiled in here.

**Local models are chosen against your actual RAM** — the local list is read from your Ollama daemon and shows each model's **real size and parameter count** next to your machine's memory, because that is the choice that matters offline: a model larger than your RAM does not fail, it swaps, and a question that took seconds takes minutes.

**Automatic is deterministic** — with no model chosen, the local runtime used to fall through to whichever model the daemon happened to list first, so pulling anything new silently changed which model served the copilot. It now prefers the tuned default when it is installed and fits your RAM budget (60% of physical memory), then the largest installed model that fits, and otherwise the smallest one installed. Erring small is deliberate: an oversized model swaps, while an undersized one is only less eloquent — the grounding guardrail holds either way.

**Smart auto-switch** — by default PacketIQ uses whichever provider is available (priority **Gemini → Groq → Anthropic → local Ollama**) and switches automatically the moment one is rate-limited. The switch is *sticky*: a provider that returns `429` is put on a short cooldown (honouring the API's own retry hint), so subsequent requests go straight to a healthy provider instead of retrying the dead one. A quota that will not recover soon — a *per-day* limit, or Google's `limit: 0` free tier — benches that provider for an hour instead of trusting its (misleading) few-second retry hint.

**Per-model quota recovery, and per-model retirement** — Google grants free-tier quota *per model*, so a perfectly valid key can answer `limit: 0` for one model while others reply normally. PacketIQ treats that as a wrong-model problem rather than a dead provider: it marks the model unusable, silently retries the same provider on its next candidate model, and remembers the result for the rest of the session. The same walk covers a model retired outright — which is not hypothetical, and is why the defaults above prefer `-latest` aliases: measured against the live API, every version-pinned Gemini name this project shipped (`gemini-2.0-flash` among them) now answers *"no longer available"*, while the aliases keep working across model generations. A dropdown in the AI Copilot panel lets you pick **Auto** or lock a specific provider, and shows which one is active plus any cooldowns. (Endpoints: `GET /api/ai/status`, `POST /api/ai/provider`.) Auto-switch covers **chat, "Explain with AI", and AI reports**. The copilot only sees the **structured analysis summary** — raw packets are never sent.

**Grounded, low-hallucination prompts** — the system prompts enforce evidence-only answers (*never invent an IP/domain/technique/CVE; say "not present in this capture" when there's no evidence*) at temperature `0.15`. The detectors, not the LLM, decide what was found — the AI only explains it. Copilot groundedness is measured quantitatively by `tools/eval_copilot.py` (see [Validation harnesses](#validation-harnesses)).

**Grounding guardrail (a guarantee, not just a prompt)** — a deterministic post-filter sits on the copilot's output stream and checks every specific claim it makes — IP, MITRE technique ID, CVE, **domain and file hash (MD5/SHA-1/SHA-256)** — against the exact evidence it was given, redacting anything ungrounded before it reaches you (and dropping a wholly-invented list item). It only ever *removes* an invented entity, never adds or changes a real one, so a faithful answer is untouched. This is what makes even a small local model hit **0 hallucinations**: on a real botnet capture (`donbot.pcap`), raw `qwen2.5:7b-instruct` scores **62.5%** faithful — *reproducibly*, because PacketIQ pins the sampling seed (`OLLAMA_SEED`) so the same evidence yields the same words — rising to a deterministic **100.0%** with the guardrail on. The [multi-model ablation](#validation-harnesses) reaches the same **100%** on `llama3.1:8b` and `llama3.2:3b` too (the raw models emit 47 ungrounded entities between them; the guardrail removes every one). On by default (`PACKETIQ_GROUNDING_GUARD=0` disables it, used only to measure the raw model). Covers chat, "Explain with AI", AI reports and the CLI. Full methodology: [docs/grounding_guardrail.md](docs/grounding_guardrail.md); formal write-up with the multi-model ablation in [docs/paper/deterministic_output_grounding.md](docs/paper/deterministic_output_grounding.md).

**Local model (no key, fully offline)** — install [Ollama](https://ollama.com), run `ollama pull qwen2.5:7b-instruct` (or `llama3.2:3b` on a smaller machine), and the copilot works with **no API key and no data leaving your machine** — ideal for sensitive captures. Auto-detected when the daemon is running; or pick **"Local (Ollama)"** in the selector, then the model beside it.

```bash
# .env
GEMINI_API_KEY=AIza...      # https://aistudio.google.com
GROQ_API_KEY=gsk_...        # https://console.groq.com
ANTHROPIC_API_KEY=sk-ant-.. # https://console.anthropic.com
OLLAMA_MODEL=qwen2.5:7b-instruct  # optional — local, offline copilot via https://ollama.com
                            # (the in-app model dropdown writes this line for you)
OLLAMA_SEED=42              # optional — same capture ⇒ same words; "random" to opt out
```

The local copilot pins its sampling seed by default, so re-running an analysis
regenerates the same prose. That matters when the copilot's text is quoted in a
report. Model choice is the lever that improves the *raw* model's factual
accuracy — see [`reports/faithfulness_ablation.md`](reports/faithfulness_ablation.md),
which measures all three local models on the same capture.

---

## 📐 Architecture

```
        ┌──────────────────── INPUTS ────────────────────┐
        │  PCAP / PCAPng / cap        Zeek conn.log      │
        │  NetFlow v5 / v9 / IPFIX    Live interface     │
        └───────────────────────┬────────────────────────┘
                                ▼
    Parser ──▶ Extractor (flows, DNS/HTTP, TCP state, MAC devices)
                                │
                                ▼
   ┌──────────────── Detection Engine (sequential) ─────────────────┐
   │ brute force · port/host/stealth scan · ARP scan+spoof · DoS    │
   │ C2 beacon · DNS anomaly · ICMP tunnel · credential exposure    │
   │ protocol misuse · suspicious flags · HTTP attack · JA3/JA4     │
   │ TLS certs · file carving+YARA · IOC enrichment · passive OSfp  │
   └────────────────────────────┬───────────────────────────────────┘
                                ▼
   Correlation (8 rules) ─▶ MITRE ATT&CK + kill chain · TTP overlap · risk 0–100
                                │
                                ▼
   Threat forecast ─▶ what this exposure leads to next, with its evidence
                                │
       ┌────────────────────────┼─────────────────────────────┐
       ▼                        ▼                             ▼
  Terminal UI           Web app / dashboard           Exports & alerts
  (rich tables)         (FastAPI + WS + graph)   SIGMA · STIX · MISP · HTML
                         + AI copilot            evidence PCAP · Telegram/Slack
```

---

## ⚙️ Configuration

Tune detector thresholds without touching code — drop a `packetiq.toml` in your working dir (or point `PACKETIQ_CONFIG` at one). See [`packetiq.toml.example`](packetiq.toml.example).

```toml
[brute_force]
ssh_threshold = 20            # SYNs/60s to flag SSH brute force

[beacon]
cv_threshold_med  = 0.25      # regularity bar
periodicity_ratio = 0.70      # jitter-tolerant beacon detection

[dns]
dga_entropy_threshold = 3.8   # bits/char to suspect a DGA
```

**Sensitivity profiles (`--profile`).** A CTF or lab capture is small and targeted, and the production thresholds above would correctly suppress a three-packet scan or a five-try brute force as below the noise floor. The bundled **`ctf`** profile drops those minimums to 2–3 so a small capture still trips detection and feeds the full MITRE correlation and timeline — a precision-for-recall trade, opt-in, never the default:

```bash
packetiq --profile ctf analyze capture.pcap     # applies to any subcommand
PACKETIQ_PROFILE=ctf packetiq webapp            # or via the environment
```

Layering is `defaults < profile < your packetiq.toml`, so your own file always has the last word.

**Environment variables**

| Var | Purpose |
|-----|---------|
| `GEMINI_API_KEY` / `GROQ_API_KEY` / `ANTHROPIC_API_KEY` | AI copilot |
| `TELEGRAM_BOT_TOKEN` / `TELEGRAM_CHAT_ID` | Telegram alerts |
| `SLACK_WEBHOOK_URL` / `ALERT_WEBHOOK_URL` / `SMTP_*` / `ALERT_EMAIL_TO` | Slack / webhook / email alerts |
| `MISP_URL` / `MISP_KEY` / `MISP_VERIFY_TLS` | MISP push (`MISP_VERIFY_TLS=0` skips cert verification, for self-signed lab instances only) |
| `PACKETIQ_PROFILE` | Sensitivity profile to apply (e.g. `ctf`); same effect as `--profile` |
| `PACKETIQ_ALLOWED_HOSTS` | extra hostnames the web app's `Host`-header guard accepts, comma separated (loopback is always allowed) |
| `PACKETIQ_CONFIG` / `PACKETIQ_FEED_DIR` | config + feed cache paths |
| `PACKETIQ_JA3_BLOCKLIST` / `PACKETIQ_YARA_RULES` / `PACKETIQ_GEOIP_DB` | custom intel sources |

---

## 🧪 Testing & Quality

```bash
pip install -e ".[dev]"
pytest                 # 2,615 tests: parser, detectors, enrichment, TLS, SIGMA, export, fuzz, AI, security
ruff check packetiq tools tests
```

CI (GitHub Actions) runs **pytest + ruff + mypy across Python 3.11 and 3.12** on every push/PR. The parser is fuzz-tested against malformed/truncated captures, and generated SIGMA rules are validated with the real `pysigma` toolkit.

### Validation harnesses

Two harnesses turn "it works" into measured numbers you can cite:

```bash
# 1. Detection precision / recall / F1 (per-detector recall too)
python tools/validate.py --suite --markdown reports/detection_synthetic.md   # built-in synthetic fixtures
bash   datasets/fetch_ctu.sh                                                 # real labeled captures (Stratosphere CTU-13)
python tools/validate.py --manifest datasets/ctu13_manifest.json \
       --markdown reports/detection_real.md                                  # → real-world precision/recall/F1

# 2. Copilot faithfulness (share of the AI's specific claims that are grounded
#    in the evidence; any invented IP / technique / CVE is flagged). Runs offline.
python tools/eval_copilot.py --demo --provider ollama --markdown reports/copilot_faithfulness_local.md
python tools/ablation.py --markdown reports/faithfulness_ablation.md    # guardrail across local models

# 3. Pipeline throughput (real packets/s, MB/s, peak memory)
python tools/benchmark.py --dir datasets/real/pcaps --markdown reports/performance.md
```

- **`validate.py`** runs the real detection pipeline over labeled captures. `--suite` uses crafted fixtures (one per detector + benign) so it needs no downloads — a **regression/sanity check, not a real-world accuracy claim**. Point `--manifest` at real captures for real figures: `datasets/fetch_ctu.sh` pulls a labeled Stratosphere CTU-13 sample (six malware families across **nine real infected captures + benign**), on which PacketIQ scores **100% recall · 90.0% precision · 94.7% F1** — every real malware capture caught with a transparent, per-detector account of every decision — see [`reports/detection_real.md`](reports/detection_real.md) and the [public datasets guide](datasets/README.md).
- **`eval_copilot.py`** measures copilot **groundedness** deterministically (regex entity-matching against the exact context the model saw) — a human-free hallucination metric, ideal for a validation chapter. **`ablation.py`** sweeps it across several local models to show the guardrail's 100% is model-independent.
- **`benchmark.py`** measures real throughput and memory through the exact analysis pipeline (`--demo` needs no download).

---

## 📊 Performance

Real, measured numbers from `tools/benchmark.py` over the full parse→extract→detect
pipeline (the same one the CLI and web app use). Reproduce on any machine with
`python tools/benchmark.py --demo` (no download) or `--dir <pcaps>`. Figures below
were measured **2026-08-11**, single-threaded, on an Apple-silicon Mac
(macOS 26.6.1, Python 3.12.13, PacketIQ v1.0.0); throughput is CPU-bound in
parsing + detection.

Because parsing is streaming — it never loads the whole PCAP into RAM — **memory
grows far more slowly than capture size**: benchmarked on its own, the smallest
capture here (5.0 MB) peaks at **112 MB** RSS and the largest (122.6 MB, 495,056
packets) at **226 MB**, so a 24× bigger capture costs about 2× the memory.

| Capture (real, CTU-13) | Packets | Size | Time | Packets/s |
|---|--:|--:|--:|--:|
| sogou.pcap        |    20,663 |  18.0 MB |   4.80 s | 4,303 |
| donbot.pcap       |    24,764 |   5.0 MB |   4.91 s | 5,039 |
| qvod.pcap         |    85,735 |  20.4 MB |  22.57 s | 3,799 |
| neris-42.pcap     |   323,154 |  55.6 MB |  99.23 s | 3,256 |
| rbot-44.pcap      |   495,056 | 122.6 MB | 112.56 s | 4,398 |
| **aggregate (12)** | **1,668,975** | **427.7 MB** | **416.77 s** | **4,005** |

Detection dominates the wall time (~1.7× parsing). Full report, including all
twelve captures and the per-stage split:
[`reports/performance.md`](reports/performance.md).

> File carving and TLS inspection do extra full passes, so very large captures (multi-GB) run slower — acceptable for forensics.

---

## 📦 Project Structure

```
PacketIQ/
├── packetiq/
│   ├── cli.py                     # Click CLI (analyze, webapp, sigma, stix, misp, slice, zeek, live, feeds, history…)
│   ├── config.py                  # tunable thresholds (packetiq.toml)
│   ├── storage.py                 # SQLite analysis history
│   ├── live.py                    # live capture / replay engine
│   ├── capture_setup.py           # one-time capture-privilege setup (ChmodBPF / setcap / Npcap)
│   ├── triage.py                  # per-finding explainability + precision grading + allow-list/FP suppression
│   ├── parser/ · extractor/       # PCAP → records → flows/DNS/HTTP/TCP-state
│   ├── detection/                 # detectors + data/ (real JA3 feed, YARA rules)
│   │   ├── brute_force · port_scan · beacon · dns_anomaly · protocol_misuse
│   │   ├── credential · http_inspect · ja3 (JA3/JA4) · tls_inspect · file_carver
│   │   ├── yara_scan · fingerprint · risk_scorer · engine · models
│   ├── enrichment/                # IOC store + real OSINT feeds + geoip + feed updater + NVD CVE lookup
│   ├── correlation/               # attack-chain rules + MITRE mapping
│   ├── attribution/               # threat-actor TTP-overlap (not attribution)
│   ├── sigma/                     # pySigma-valid rule generation
│   ├── export/                    # stix · misp · pcap_slicer · html_report
│   ├── timeline/ · display/       # reconstruction + rich terminal UI
│   ├── copilot/                   # AI SOC copilot (optional)
│   ├── alerts/                    # Telegram + Slack/email/webhook channels
│   ├── inputs/                    # Zeek conn.log + NetFlow/IPFIX (v5·v9·v10) ingestion
│   ├── dashboard/ · webapp/       # FastAPI UIs (+ interactive graph, REST API)
│   └── utils/
├── tools/                         # dev harnesses: validate · eval_copilot · ablation · benchmark
├── datasets/                      # detection-validation manifests + CTU-13 fetch script
├── reports/                       # generated results (detection · faithfulness · performance)
├── docs/                          # documentation + evidence
│   ├── grounding_guardrail.md     # deterministic output-grounding methodology (methods write-up)
│   ├── paper/                     # formal short paper: deterministic output grounding
│   ├── RELEASE.md                 # build/verify/publish the wheel (PEP 621)
│   ├── reports/                   # Security Audit · Sandbox Test · Minutes (PDF/DOCX)
│   ├── security_audit/            # reproducible audit scripts + raw bandit/pip-audit output
│   ├── sandbox_test/              # end-to-end campaign runner + results.json
│   ├── screenshots/               # README UI screenshots — real running web app
│   └── assets/                    # images (bot avatar)
├── samples/generate_sample.py     # build a demo PCAP
├── tests/                         # 2,615 pytest tests
├── .github/
│   ├── workflows/ci.yml           # CI (pytest + ruff + mypy + bandit + pip-audit)
│   ├── ISSUE_TEMPLATE/            # bug · detection issue · feature request (+ config)
│   ├── PULL_REQUEST_TEMPLATE.md · dependabot.yml · CODEOWNERS
├── PacketIQ.command · PacketIQ.bat · quickstart.sh   # double-click / one-command launchers
├── Dockerfile · docker-compose.yml
├── pyproject.toml · requirements.txt · MANIFEST.in   # PEP 621 packaging
├── packetiq.toml.example · .env.example
├── CITATION.cff                   # "Cite this repository" metadata (CFF 1.2.0)
└── LICENSE · CHANGELOG.md · README.md · SECURITY.md
    CONTRIBUTING.md · CODE_OF_CONDUCT.md · SUPPORT.md
```

---

## 🗺️ Roadmap

- [x] Real OSINT IOC enrichment · JA4 · TLS certs · file carving + YARA
- [x] SIGMA (pySigma-valid) · STIX 2.1 · MISP push · evidence PCAP slicing
- [x] Zeek log ingestion · live capture · interactive web graph · HTML report
- [x] Local-LLM (Ollama) copilot — offline, private, no API key
- [x] Copilot grounding + faithfulness evaluation harness (`tools/eval_copilot.py`)
- [x] Detection precision/recall harness + report (`tools/validate.py --suite --markdown`)
- [x] NetFlow / IPFIX ingestion (v5 · v9 · IPFIX → same detectors as PCAP)
- [ ] GeoIP map in the SPA (loader ships; needs a MaxMind GeoLite2 DB)
- [ ] PyPI release

---

## 🔐 Security & Privacy

- **Core analysis runs fully offline.** The AI copilot is optional and only receives the structured summary — never raw packets.
- Uploaded PCAPs are processed and removed; API keys live only in your local `.env` (gitignored).
- This is a **defensive** tool. The bundled sample generator produces synthetic captures — nothing is ever transmitted on your network.
- **Hardened by default:** loopback bind, a DNS-rebinding/CSRF `Host`-header guard, streamed size-capped uploads, `0700` data directories, parameterised SQL, and no `eval`/`exec`/`shell=True`. Policy and reporting: [SECURITY.md](SECURITY.md). Full white-box audit (bandit + pip-audit + manual review + live exploitation): [docs/reports/PacketIQ_Security_Audit_Report.pdf](docs/reports/PacketIQ_Security_Audit_Report.pdf).

---

## 🤝 Contributing

```bash
git checkout -b feature/my-detector
pip install -e ".[dev,yara,geoip]"
# add code + tests
ruff check packetiq tools tests && mypy packetiq && pytest -q
```

**[CONTRIBUTING.md](CONTRIBUTING.md)** has the full guide: the eight gates CI runs verbatim, the house rules a review will hold you to (100% coverage with unreachable code deleted rather than excluded, no test touching the network or the host, no unreproducible number in any document), and a seven-step walkthrough for adding a detector. Please read the **[Code of Conduct](CODE_OF_CONDUCT.md)** too.

Great places to start: new detectors (`packetiq/detection/`), YARA rules (`packetiq/detection/data/yara_rules/`), threat-actor TTP profiles (`packetiq/attribution/actors.py`), and SIEM backend export.

| | |
|---|---|
| Something is broken, or a detector is wrong | [open an issue](https://github.com/Jatinkumar78/PacketIQ/issues/new/choose) |
| A question about using it | [SUPPORT.md](SUPPORT.md) |
| A security vulnerability | [SECURITY.md](SECURITY.md), privately |

---

## 📚 Citation

If PacketIQ supports academic or published work, please cite it. GitHub renders a
**Cite this repository** button from [`CITATION.cff`](CITATION.cff), which offers
APA and BibTeX directly.

```bibtex
@software{kumar_packetiq_2026,
  author  = {Kumar, Jatin},
  title   = {{PacketIQ: an offline-first network forensics and SOC triage
              platform with deterministic output grounding}},
  version = {2.0.0},
  year    = {2026},
  license = {MIT},
  url     = {https://github.com/Jatinkumar78/PacketIQ}
}
```

For the grounding guarantee specifically, cite the short paper that documents the
method and the multi-model ablation, held in this repository at
[`docs/paper/deterministic_output_grounding.md`](docs/paper/deterministic_output_grounding.md):

```bibtex
@techreport{kumar_grounding_2026,
  author      = {Kumar, Jatin},
  title       = {{Deterministic Output Grounding: A Post-Generation Guarantee
                  Against Entity Hallucination in LLM Security Copilots}},
  institution = {Birmingham City University},
  year        = {2026},
  url         = {https://github.com/Jatinkumar78/PacketIQ/blob/main/docs/paper/deterministic_output_grounding.md}
}
```

It has no venue or DOI yet, so none is claimed in either entry.

---

## 📄 License

MIT © 2025 Jatin Kumar — see [`LICENSE`](LICENSE).

---

<div align="center">

<img src="https://readme-typing-svg.demolab.com?font=Fira+Code&size=15&duration=2500&pause=1000&color=60A5FA&center=true&vCenter=true&width=560&lines=Jatin+Kumar+%E2%80%94+Cybersecurity+Researcher;Threat+Hunting+%C2%B7+Network+Forensics+%C2%B7+SOC+Tooling;Building+real-world+defensive+intelligence" alt="Developer"/>

[![Portfolio](https://img.shields.io/badge/🌐%20Portfolio-ogxodin.netlify.app-3b82f6?style=for-the-badge)](https://ogxodin.netlify.app)
[![GitHub](https://img.shields.io/badge/GitHub-Jatinkumar78-171515?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Jatinkumar78)
[![Stars](https://img.shields.io/github/stars/Jatinkumar78/PacketIQ?style=for-the-badge&color=eab308)](https://github.com/Jatinkumar78/PacketIQ)

<br/>

> *PacketIQ brings production-grade, evidence-backed network forensics to every security team — with threat intel that's actually real.*
> If it helped you catch something, drop a ⭐.

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:3b82f6,100:0b0f1a&height=100&section=footer&animation=fadeIn" width="100%" alt="Footer"/>

<sub>Made with ❤️ and a lot of PCAP files · PacketIQ v2.0.0, released 2026-12-09 · <a href="CHANGELOG.md">Release notes</a> · MIT License</sub>

</div>
