# Offline / air-gapped install

This folder makes PacketIQ installable on a machine with **no internet**. Every
Python dependency is shipped as a pre-built wheel under `wheels/`, so nothing is
ever fetched from PyPI on the target box.

- **Target:** Ubuntu / Linux, **x86_64 (amd64)**, **CPython 3.11, 3.12 or 3.13**.
- **AI copilot:** optional and offline — point it at your bridged Ollama in `.env`
  (`OLLAMA_HOST` / `OLLAMA_BASE_URL`). Cloud keys are not needed air-gapped.

## Install on the offline box

1. Copy the **whole project folder** onto the target (USB stick, etc.).
   Copy the folder itself — do **not** `git clone`, because `wheels/*.whl` are
   git-ignored (they are large binaries, regenerated on demand — see below) and
   would be missing from a clone.
   Leave any `.venv/` behind: a virtualenv built on another OS will not run here;
   the installer builds a fresh one.
2. Run the installer:

   ```bash
   ./install_offline.sh            # set up only
   ./install_offline.sh analyze    # set up + analyze the bundled demo capture
   ./install_offline.sh webapp     # set up + launch the web UI on :8080
   ```

That is all. The installer finds a Python ≥ 3.11, creates `.venv`, and installs
PacketIQ plus every dependency from `wheels/` with `pip --no-index` (no network).
It then imports the native packages to prove the install is sound.

Afterwards:

```bash
source .venv/bin/activate
packetiq analyze <file.pcap>      # terminal analysis + copilot
packetiq webapp                   # web UI  -> http://localhost:8080
packetiq dashboard <file.pcap>    # 3D dashboard (JS libs bundled, no CDN)
```

## If the box has no Python 3.11+

Ubuntu 22.04 ships only Python 3.10, which PacketIQ does not support. The wheels
here cannot help with that — you need a newer interpreter on the target first.
Offline options, in rough order of simplicity:

- **A newer Ubuntu** (24.04 LTS ships 3.12; 24.10 / 25.04 ship 3.13).
- **The deadsnakes `.deb` files** for `python3.12` + `python3.12-venv`, downloaded
  on an internet machine and copied over (`sudo dpkg -i *.deb`).
- **A `python-build-standalone` tarball** (self-contained CPython, no install):
  download the `cpython-3.12.*-x86_64-unknown-linux-gnu` build from
  <https://github.com/astral-sh/python-build-standalone/releases>, unpack it on
  the target, and run the installer with that interpreter:
  `PYTHON=/path/to/python/bin/python3 ./install_offline.sh` *(the installer auto-detects
  `python3.x` on PATH; set `PYTHON=` only for a non-PATH interpreter.)*

Then re-run `./install_offline.sh`.

## Regenerating the wheelhouse (on a machine WITH internet)

The wheels are not committed to git. To rebuild them (e.g. after a dependency
bump), run on any internet-connected machine — the host OS does not matter, pip
cross-downloads for the Linux x86_64 targets:

```bash
./vendor/download_wheels.sh                 # all deps, for CPython 3.11/3.12/3.13
python -m build --wheel --outdir vendor/wheels .   # the PacketIQ wheel itself
```

`download_wheels.sh` pulls only binary wheels (`--only-binary=:all:`) for
`manylinux_2_17+` x86_64, so it fails loudly rather than leaving a gap that would
break the offline install. Edit the `PYVERS` / `PLATS` arrays in that script to
target a different architecture (e.g. `aarch64`) or Python version.

## What's here

| Path | What it is |
|------|------------|
| `wheels/packetiq-*.whl` | PacketIQ itself, universal (`py3-none-any`) — templates, detection data, YARA rules, profiles and vendored JS all bundled in. |
| `wheels/*.whl` | Every runtime dependency, as Linux x86_64 wheels for CPython 3.11/3.12/3.13, plus `pip`/`setuptools`/`wheel` for bootstrapping. |
| `download_wheels.sh` | Regenerates `wheels/` from `requirements.txt` (needs internet). |

> Security note: the wheels are the exact, security-patched versions pinned in
> `requirements.txt` / `pyproject.toml`. Because they bypass PyPI on the target,
> they also bypass a fresh advisory check there — refresh the wheelhouse whenever
> you bump a floor for a CVE.
