"""The tshark subprocess seam — the one place PacketIQ shells out to Wireshark.

tshark is GPLv2, so it is used **only** as an external process (never imported or
linked), which keeps PacketIQ's own licensing clean. Every call runs locally with
no network. Tests inject a fake ``runner`` so the suite never needs tshark
installed and never actually spawns a process.
"""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404 # only the fixed-argument, no-shell tshark call below
from collections.abc import Callable

TSHARK_ENV = "PACKETIQ_TSHARK"
_SEP = "\t"

# A runner takes (argv, timeout) and returns (returncode, stdout, stderr).
Runner = Callable[[list[str], int], "tuple[int, str, str]"]


def locate() -> str | None:
    """Find the tshark binary: an explicit ``PACKETIQ_TSHARK`` override (a full
    path or a name on PATH) if set, otherwise ``tshark`` on PATH. ``None`` when it
    cannot be found."""
    override = os.environ.get(TSHARK_ENV)
    if override:
        if os.path.isfile(override) and os.access(override, os.X_OK):
            return override
        return shutil.which(override)
    return shutil.which("tshark")


def _run(argv: list[str], timeout: int) -> tuple[int, str, str]:
    """Spawn tshark and capture its output. argv[0] is an absolute path from
    :func:`locate`, and the arguments are fixed flags plus a user-chosen file, so
    there is no shell and no untrusted command string."""
    proc = subprocess.run(  # nosec B603 # fixed argv, no shell, located binary
        argv, capture_output=True, text=True, timeout=timeout, check=False)
    return proc.returncode, proc.stdout, proc.stderr


def version(path: str, *, runner: Runner = _run, timeout: int = 15) -> str:
    """The first line of ``tshark -v`` (e.g. ``TShark (Wireshark) 4.6.7 ...``), or
    ``""`` if it cannot be determined."""
    try:
        code, out, _ = runner([path, "-v"], timeout)
    except (OSError, subprocess.SubprocessError):
        return ""
    if code != 0 or not out:
        return ""
    return out.splitlines()[0].strip()


def fields(path: str, pcap: str, display_filter: str, field_names: list[str], *,
           keylog: str | None = None, runner: Runner = _run,
           timeout: int = 120) -> list[list[str]]:
    """Run ``tshark -T fields`` and return one list of column values per matching
    packet. With ``keylog`` set, the capture is decrypted via
    ``tls.keylog_file``. Any spawn failure or non-zero exit yields no rows rather
    than raising — the caller reports the degraded outcome."""
    argv = [path, "-r", pcap]
    if keylog:
        argv += ["-o", f"tls.keylog_file:{keylog}"]
    argv += ["-Y", display_filter, "-T", "fields",
             "-E", f"separator={_SEP}", "-E", "occurrence=f"]
    for name in field_names:
        argv += ["-e", name]
    try:
        code, out, _ = runner(argv, timeout)
    except (OSError, subprocess.SubprocessError):
        return []
    if code != 0:
        return []
    return [line.split(_SEP) for line in out.splitlines() if line != ""]
