# Offline / air-gapped install

This folder makes PacketIQ installable on a machine with **no internet**. Every
Python dependency is shipped as a pre-built wheel under `wheels/`, so nothing is
ever fetched from PyPI on the target box. The AI copilot runs against your local
or bridged **Ollama** (set `OLLAMA_HOST` / `OLLAMA_BASE_URL` in `.env`); cloud API
keys are not needed air-gapped.

## Supported targets

| OS | Architecture | Python |
|----|--------------|--------|
| Linux (glibc) | x86_64 / amd64 | 3.11, 3.12, 3.13 |
| Windows | x86_64 / amd64 | 3.11, 3.12, 3.13 |
| macOS | **Apple Silicon (arm64)** | 3.11, 3.12, 3.13 |

> **Intel Macs (x86_64) are not supported by the offline bundle.** `cryptography`
> — a hard dependency, held at `>=50.0.0` for security — stopped publishing Intel
> and universal2 macOS wheels at 49.0.0; the last Intel build (48.0.1) is below
> that floor, and building from source needs Rust + network. Use an Apple-Silicon
> Mac, or a Linux / Windows box, for air-gapped installs.

## Install on the offline box

1. Copy the **whole project folder** onto the target (USB stick, etc.).
   Copy the folder itself — do **not** `git clone`, because `wheels/*.whl` are
   git-ignored (large binaries, regenerated on demand — see below) and would be
   missing from a clone. Leave any `.venv/` behind: a virtualenv built on another
   OS will not run here; the installer builds a fresh one.

2. Run the installer for your OS:

   **Linux / macOS**
   ```bash
   ./install_offline.sh            # set up only
   ./install_offline.sh analyze    # set up + analyze the bundled demo capture
   ./install_offline.sh webapp     # set up + launch the web UI on :8080
   ```

   **Windows** — in PowerShell, or just double-click `install_offline.bat`:
   ```powershell
   .\install_offline.bat           # set up only
   .\install_offline.bat analyze   # set up + analyze the bundled demo capture
   .\install_offline.bat webapp    # set up + launch the web UI on :8080
   ```

The installer finds a Python >= 3.11, creates `.venv`, and installs PacketIQ plus
every dependency from `wheels/` with `pip --no-index` (no network). It then
imports the native packages to prove the install is sound.

Afterwards (activate the venv, then use the `packetiq` command):

```text
Linux/macOS:  source .venv/bin/activate
Windows:      .venv\Scripts\Activate.ps1

packetiq analyze <file.pcap>      # terminal analysis + copilot
packetiq webapp                   # web UI  -> http://localhost:8080
packetiq dashboard <file.pcap>    # 3D dashboard (JS libs bundled, no CDN)
```

## If the box has no Python 3.11+

PacketIQ needs CPython >= 3.11. Get one **offline** (download on an internet
machine, copy across), then re-run the installer. If it isn't found automatically,
point at it with `PYTHON=/path/to/python ./install_offline.sh` (Linux/macOS) or
`$env:PYTHON="C:\path\to\python.exe"` before `install_offline.bat` (Windows).

- **Linux** — a newer distro (Ubuntu 24.04 ships 3.12; 24.10 / 25.04 ship 3.13),
  the **deadsnakes** `.deb`s for `python3.12` + `python3.12-venv`
  (`sudo dpkg -i *.deb`), or a **python-build-standalone** tarball.
- **Windows** — the python.org installer `.exe` (tick *Add python.exe to PATH*),
  or a python-build-standalone `*-x86_64-pc-windows-msvc` build.
- **macOS (Apple Silicon)** — the python.org universal `.pkg`, or a
  python-build-standalone `*-aarch64-apple-darwin` build.

python-build-standalone downloads (self-contained CPython, nothing to install) are
at <https://github.com/astral-sh/python-build-standalone/releases>: unpack on the
target and run e.g. `PYTHON=/path/to/python/bin/python3 ./install_offline.sh`.

## Live capture (optional, out-of-band)

PacketIQ analyses capture **files** with a pure-Python parser — no system driver
needed, which is the air-gapped workflow. Only **live** capture needs a packet
driver, installed out-of-band like Ollama: `libpcap` on Linux
(`apt-get install libpcap0.8`), **Npcap** (<https://npcap.com>) on Windows. File
analysis works without either.

## Regenerating the wheelhouse (on a machine WITH internet)

The wheels are not committed to git. To rebuild them (e.g. after a dependency
bump), run on any internet-connected machine — the host OS does not matter, pip
cross-downloads for every target below:

```bash
./vendor/download_wheels.sh                          # all OSes, CPython 3.11/3.12/3.13
OSES="linux windows" ./vendor/download_wheels.sh     # build a subset of OSes
python -m build --wheel --outdir vendor/wheels .     # the PacketIQ wheel itself
```

`download_wheels.sh` pulls only binary wheels (`--only-binary=:all:`) for Linux
x86_64, Windows amd64 and macOS arm64, so it fails loudly rather than leaving a
gap that would break the offline install. Edit the `PYVERS` / `LINUX_PLATS` /
`MAC_PLATS` arrays in that script to target a different Python or architecture.

## What's here

| Path | What it is |
|------|------------|
| `wheels/packetiq-*.whl` | PacketIQ itself, universal (`py3-none-any`) — templates, detection data, YARA rules, profiles and vendored JS all bundled in. |
| `wheels/*.whl` | Every runtime dependency, as wheels for Linux x86_64, Windows amd64 and macOS arm64, CPython 3.11/3.12/3.13, plus `pip`/`setuptools`/`wheel` for bootstrapping. |
| `download_wheels.sh` | Regenerates `wheels/` from `requirements.txt` for all three OSes (needs internet). |

> Security note: the wheels are the exact, security-patched versions pinned in
> `requirements.txt` / `pyproject.toml`. Because they bypass PyPI on the target,
> they also bypass a fresh advisory check there — refresh the wheelhouse whenever
> you bump a floor for a CVE.
