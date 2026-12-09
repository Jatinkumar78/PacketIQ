#!/usr/bin/env bash
#
# Regenerate PacketIQ's offline wheelhouse  ->  vendor/wheels/   (ALL supported OSes)
# ===========================================================================
# Run this ON A MACHINE WITH INTERNET. It cross-downloads binary wheels for
# every platform PacketIQ supports offline, so an air-gapped box can install
# with no network at all (see ../install_offline.sh and ../install_offline.ps1):
#
#     * Linux   x86_64  (glibc / manylinux)
#     * Windows x86_64  (amd64)
#     * macOS   Apple Silicon (arm64)
#
# ...each for CPython 3.11, 3.12 and 3.13. The host OS you run this on does not
# matter -- pip cross-downloads for the target tags below from any machine.
#
#   ./vendor/download_wheels.sh                        # all OSes, drives `python3`
#   PYTHON=python3.12 ./vendor/download_wheels.sh      # pick the pip to drive
#   OSES="linux windows" ./vendor/download_wheels.sh   # build a subset of OSes
#
# macOS Intel (x86_64) is intentionally NOT built. `cryptography` (a hard
# dependency; security floor >= 50.0.0) ships macOS wheels for arm64 ONLY from
# 49.0.0 onward -- the last universal2/Intel build is 48.0.1, which is below the
# floor. There is no in-policy binary wheel to ship, and building from source
# needs Rust + network, so Intel Macs can't be served from an offline wheelhouse.
#
# Only binary wheels are fetched (--only-binary=:all:); if a dependency ever
# ships source-only for a target the download fails loudly rather than leaving a
# gap that would silently break the offline install.
# ===========================================================================
set -euo pipefail
cd "$(dirname "$0")/.."                         # repo root

REQ="requirements.txt"
OUT="vendor/wheels"
PY="${PYTHON:-python3}"
PYVERS=(3.11 3.12 3.13)
OSES="${OSES:-linux windows macos}"

mkdir -p "$OUT"

# Linux x86_64 (glibc). manylinux_2_17 (== manylinux2014, CentOS 7) covers every
# currently-supported Ubuntu; newer floors are listed so pip can still pick a
# newer-only wheel (e.g. recent pillow/cryptography) when that is all a project ships.
LINUX_PLATS=(manylinux2014_x86_64 manylinux_2_17_x86_64 manylinux_2_27_x86_64
             manylinux_2_28_x86_64 manylinux_2_34_x86_64)

# macOS Apple Silicon (arm64). Several OS floors + universal2 variants are listed
# so pip can pick whichever tag a project actually publishes.
MAC_PLATS=(macosx_11_0_arm64 macosx_12_0_arm64 macosx_13_0_arm64 macosx_14_0_arm64
           macosx_15_0_arm64 macosx_10_9_universal2 macosx_10_12_universal2
           macosx_10_13_universal2 macosx_11_0_universal2)

# Download the full closure of a requirements file for one OS, across every
# CPython version, into $OUT. $1 = label, $2 = requirements file, rest = platforms.
dl_for_os() {
  local os="$1" req="$2"; shift 2
  local pargs=(); local p; for p in "$@"; do pargs+=(--platform "$p"); done
  local v abi
  for v in "${PYVERS[@]}"; do
    abi="cp${v//./}"
    echo "* [$os] CPython $v (abi $abi + abi3)"
    "$PY" -m pip download -r "$req" \
        --no-cache-dir --only-binary=:all: --implementation cp \
        --python-version "$v" --abi "$abi" --abi abi3 \
        "${pargs[@]}" -d "$OUT"
  done
}

echo "* targets: [$OSES] | CPython ${PYVERS[*]} | -> $OUT"

case " $OSES " in *" linux "*)
  dl_for_os linux "$REQ" "${LINUX_PLATS[@]}" ;;
esac

case " $OSES " in *" macos "*)
  # arm64 only -- see the Intel note in the header.
  dl_for_os macos "$REQ" "${MAC_PLATS[@]}" ;;
esac

case " $OSES " in *" windows "*)
  # uvicorn[standard] pulls Unix-only uvloop. When cross-downloading for Windows
  # from a non-Windows machine, pip evaluates the `sys_platform != "win32"` marker
  # against THIS host (not the target), so it wrongly demands a win_amd64 uvloop
  # wheel -- which does not exist -- and the whole resolve fails. Pass plain uvicorn
  # plus the Windows-relevant members of the [standard] extra instead (no uvloop).
  # On the target, `pip install packetiq` evaluates the marker correctly and never
  # asks for uvloop, so the installed closure is identical. Specifiers go on the
  # command line (no temp requirements file) so this stays portable everywhere.
  WIN_SPECS=()
  while IFS= read -r raw || [ -n "$raw" ]; do
    raw="${raw%%#*}"                             # strip trailing comment
    raw="${raw#"${raw%%[![:space:]]*}"}"         # ltrim
    raw="${raw%"${raw##*[![:space:]]}"}"         # rtrim
    [ -n "$raw" ] || continue
    case "$raw" in uvicorn\[standard\]*) continue ;; esac
    WIN_SPECS+=("$raw")
  done < "$REQ"
  WIN_SPECS+=("uvicorn>=0.29.0" "httptools" "websockets" "watchfiles" "PyYAML")
  for v in "${PYVERS[@]}"; do
    abi="cp${v//./}"
    echo "* [windows] CPython $v (abi $abi + abi3)"
    "$PY" -m pip download "${WIN_SPECS[@]}" \
        --no-cache-dir --only-binary=:all: --implementation cp \
        --python-version "$v" --abi "$abi" --abi abi3 \
        --platform win_amd64 -d "$OUT"
  done
  ;;
esac

# Bootstrap trio (universal py3-none-any) so a target with neither system pip nor
# the python3-venv ensurepip bundle can still be set up: install_offline.* run pip
# straight from this vendored pip wheel.
echo "* bootstrap wheels: pip setuptools wheel"
"$PY" -m pip download pip setuptools wheel --no-cache-dir --only-binary=:all: -d "$OUT"

COUNT=$(find "$OUT" -name '*.whl' | wc -l | tr -d ' ')
echo "OK wheelhouse ready: $COUNT wheels in $OUT"
echo "   (build the PacketIQ wheel itself with:  python -m build --wheel --outdir $OUT .)"
