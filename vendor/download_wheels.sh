#!/usr/bin/env bash
#
# Regenerate PacketIQ's offline wheelhouse  ->  vendor/wheels/
# ---------------------------------------------------------------------------
# Run this ON A MACHINE WITH INTERNET. It cross-downloads Linux x86_64 wheels
# for CPython 3.11, 3.12 AND 3.13, so an air-gapped Ubuntu box can install
# PacketIQ with no network at all (see ../install_offline.sh).
#
# The host OS does not matter: pip cross-downloads for the target tags below
# no matter which machine (macOS/Linux/Windows) you run it on.
#
#   ./vendor/download_wheels.sh                    # uses `python3`
#   PYTHON=python3.12 ./vendor/download_wheels.sh  # pick the pip to drive
#
# Only binary wheels are fetched (--only-binary=:all:); if a dependency ever
# ships source-only for a target, the download fails loudly rather than
# silently leaving a gap that would break the offline install.
# ---------------------------------------------------------------------------
set -euo pipefail
cd "$(dirname "$0")/.."                         # repo root

REQ="requirements.txt"
OUT="vendor/wheels"
PY="${PYTHON:-python3}"

# PacketIQ supports >= 3.11; 3.13 is covered too so "whatever Ubuntu ships" works.
PYVERS=(3.11 3.12 3.13)

# glibc floors, broadest first. manylinux_2_17 (== manylinux2014, CentOS 7) covers
# every currently-supported Ubuntu; _2_28 / _2_34 are listed so pip can still pick a
# newer-only wheel (e.g. recent cryptography) when that is all a project publishes.
PLATS=(manylinux2014_x86_64 manylinux_2_17_x86_64 manylinux_2_28_x86_64 manylinux_2_34_x86_64)

PLAT_ARGS=()
for p in "${PLATS[@]}"; do PLAT_ARGS+=(--platform "$p"); done

mkdir -p "$OUT"
echo "* target: linux x86_64 | CPython ${PYVERS[*]} | -> $OUT"
for v in "${PYVERS[@]}"; do
  abi="cp${v//./}"
  echo "* downloading dependency wheels for CPython $v (abi $abi + abi3)..."
  "$PY" -m pip download -r "$REQ" \
      --no-cache-dir --only-binary=:all: --implementation cp \
      --python-version "$v" --abi "$abi" --abi abi3 \
      "${PLAT_ARGS[@]}" \
      -d "$OUT"
done

# Bootstrap trio (universal py3-none-any). install_offline.sh runs pip straight
# from the vendored pip wheel, so the target needs neither system pip nor the
# Debian/Ubuntu python3-venv ensurepip bundle.
echo "* downloading bootstrap wheels: pip setuptools wheel..."
"$PY" -m pip download pip setuptools wheel \
    --no-cache-dir --only-binary=:all: -d "$OUT"

COUNT=$(find "$OUT" -name '*.whl' | wc -l | tr -d ' ')
echo "OK wheelhouse ready: $COUNT wheels in $OUT"
echo "   (build the PacketIQ wheel itself with:  python -m build --wheel --outdir $OUT .)"
