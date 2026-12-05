#!/usr/bin/env bash
#
# PacketIQ — OFFLINE installer for an air-gapped Linux box (Ubuntu x86_64).
# ===========================================================================
# No internet required. Every dependency ships as a wheel under vendor/wheels/,
# and PacketIQ is installed from them into a fresh .venv here.
#
#   ./install_offline.sh            # set up only
#   ./install_offline.sh analyze    # set up, then analyze the demo capture
#   ./install_offline.sh webapp     # set up, then launch the web UI (:8080)
#
# Re-runnable: it rebuilds .venv from scratch each time, so a half-finished or
# wrong-platform .venv (e.g. one copied from macOS on the USB stick) is replaced.
#
# Requirements on the target: CPython >= 3.11 for x86_64. Nothing else — not
# system pip, not the python3-venv apt package: pip is run straight from the
# bundled pip wheel, and the venv is created with --without-pip when ensurepip
# is unavailable.
# ===========================================================================
set -eu
cd "$(dirname "$0")"

WHEELS="vendor/wheels"
VENV=".venv"
GREEN='\033[0;32m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
say()  { printf "${GREEN}* %s${NC}\n" "$1"; }
info() { printf "${CYAN}  %s${NC}\n" "$1"; }
warn() { printf "${YELLOW}%s${NC}\n" "$1"; }
die()  { printf "${RED}ERROR: %s${NC}\n" "$1" >&2; exit 1; }

# 1) Sanity: the wheelhouse must be present and populated.
[ -d "$WHEELS" ] || die "$WHEELS/ not found. Copy the whole project folder (it carries the offline wheels)."
PKG_WHL=$(ls "$WHEELS"/packetiq-*.whl 2>/dev/null | head -1) \
  || die "No packetiq-*.whl in $WHEELS/. The bundle is incomplete."
[ -n "$PKG_WHL" ] || die "No packetiq-*.whl in $WHEELS/. The bundle is incomplete."
PIP_WHL=$(ls "$WHEELS"/pip-*.whl 2>/dev/null | head -1 || true)

# 2) Find a CPython >= 3.11. Take the first candidate that MEETS the floor, not
#    merely the first that exists (a stray python3.10 must not win over python3).
PY=""; SEEN=""
for cand in python3.12 python3.11 python3.13 python3 python; do
  command -v "$cand" >/dev/null 2>&1 || continue
  V=$("$cand" -c 'import sys;print("%d.%d"%sys.version_info[:2])' 2>/dev/null) || continue
  SEEN="${SEEN:+$SEEN, }$cand($V)"
  if "$cand" -c 'import sys;raise SystemExit(0 if sys.version_info[:2]>=(3,11) else 1)' 2>/dev/null; then
    PY="$cand"; break
  fi
done
if [ -z "$PY" ]; then
  warn "PacketIQ needs CPython 3.11 or newer on this machine.${SEEN:+ Found: $SEEN.}"
  warn "Ubuntu 22.04 ships only 3.10. Install a newer Python (offline options are in"
  warn "vendor/README.md -> 'If the box has no Python 3.11+'), then re-run this script."
  exit 1
fi
say "Using $("$PY" --version) at $(command -v "$PY")"

# 3) (Re)create the virtual environment. Prefer a normal venv; if this box lacks
#    the ensurepip bundle (python3-venv not installed), fall back to --without-pip
#    and rely on the bundled pip wheel in step 4.
if [ -e "$VENV" ] && ! "$VENV/bin/python" -c 'import sys' >/dev/null 2>&1; then
  warn "Existing $VENV/ is not runnable here (likely copied from another OS) — rebuilding it."
  rm -rf "$VENV"
fi
if [ ! -d "$VENV" ]; then
  say "Creating virtual environment ($VENV)..."
  if ! "$PY" -m venv "$VENV" >/dev/null 2>&1; then
    warn "Standard venv failed (no ensurepip bundle) — creating without pip and bootstrapping it."
    "$PY" -m venv --without-pip "$VENV" \
      || die "Could not create a virtualenv. Install the 'python3-venv' package (its .deb can be copied via USB) and re-run."
  fi
fi
VPY="$VENV/bin/python"

# 4) Install PacketIQ + all dependencies from the local wheelhouse. No network:
#    --no-index forbids PyPI, --find-links points pip at the wheels. pip is run
#    from the bundled wheel so a venv created --without-pip still works.
say "Installing PacketIQ and dependencies from $WHEELS/ (offline)..."
if "$VPY" -c 'import pip' >/dev/null 2>&1; then
  RUN_PIP() { "$VPY" -m pip "$@"; }
elif [ -n "$PIP_WHL" ]; then
  RUN_PIP() { "$VPY" "$PIP_WHL/pip" "$@"; }   # execute pip directly from its wheel zip
else
  die "This venv has no pip and no pip wheel is bundled. Re-run vendor/download_wheels.sh."
fi

# Make sure the venv ends up with a real pip/setuptools/wheel too (handy, still offline).
RUN_PIP install --no-index --find-links "$WHEELS" --upgrade pip setuptools wheel >/dev/null 2>&1 || true
RUN_PIP install --no-index --find-links "$WHEELS" packetiq \
  || die "Offline install failed. The wheelhouse may not match this Python ($("$PY" -c 'import sys;print("%d.%d"%sys.version_info[:2])') x86_64). See vendor/README.md."

# 5) Verify the critical imports actually load (native wheels included).
say "Verifying the install..."
"$VPY" - <<'PY' || die "Install verification failed — see the traceback above."
import importlib
mods = ["packetiq", "scapy", "fastapi", "uvicorn", "cryptography",
        "pydantic_core", "reportlab", "anthropic", "groq", "google.genai", "rich", "click"]
for m in mods:
    importlib.import_module(m)
import packetiq
print("  OK  packetiq", getattr(packetiq, "__version__", ""), "+", len(mods), "core imports")
PY

# 6) .env (AI keys are optional; on an air-gapped box the copilot uses Ollama via your bridge).
if [ ! -f ".env" ] && [ -f ".env.example" ]; then
  say "Creating .env from template..."
  cp .env.example .env
  info "Point the copilot at your Ollama bridge in .env (OLLAMA_HOST / OLLAMA_BASE_URL)."
fi

printf "${GREEN}OK Setup complete — fully offline.${NC}\n"
case "${1:-setup}" in
  analyze)
    [ -f samples/demo_attack.pcap ] && say "Analyzing the demo capture..." && "$VPY" -m packetiq.cli analyze samples/demo_attack.pcap \
      || info "No demo capture bundled; run: $VPY -m packetiq.cli analyze <your.pcap>" ;;
  webapp)
    say "Launching the web UI -> http://localhost:8080  (Ctrl+C to stop)"; "$VPY" -m packetiq.cli webapp ;;
  *)
    printf "\nNext:\n"
    info "source .venv/bin/activate         # then the 'packetiq' command is on PATH"
    info "packetiq analyze <file.pcap>      # terminal analysis + copilot"
    info "packetiq webapp                   # web UI at http://localhost:8080"
    info "packetiq dashboard <file.pcap>    # 3D dashboard (assets are bundled, no CDN)" ;;
esac
