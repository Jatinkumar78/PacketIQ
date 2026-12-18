"""Optional OS-backed storage for keylogs.

TLS secrets are sensitive, so when a user wants to keep a keylog around rather
than pass a file each time, the secret text goes into the OS keyring (the same
secure store the threat-intel keys use), never a plaintext database column. Only
the *names* of stored keylogs are kept in a small local index file — never the
secrets. Materialising a stored keylog writes it to a private temp file that is
deleted as soon as tshark has read it, so the secrets never linger on disk.
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from collections.abc import Iterator

import keyring
import keyring.errors

_SERVICE = "packetiq-tls-keylog"
_INDEX_ENV = "PACKETIQ_TLS_KEYLOG_INDEX"


def _index_path() -> str:
    override = os.environ.get(_INDEX_ENV)
    if override:
        return override
    return os.path.join(os.path.expanduser("~"), ".packetiq", "tls_keylogs.json")


def _load_index() -> list[str]:
    try:
        with open(_index_path(), encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [str(name) for name in data]


def _save_index(names: list[str]) -> None:
    path = _index_path()
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(sorted(set(names)), handle)


def names() -> list[str]:
    """The names of stored keylogs (the secrets are never listed)."""
    return sorted(set(_load_index()))


def store(name: str, text: str) -> None:
    """Store a keylog's text under ``name`` in the OS keyring. Raises
    ``keyring.errors.KeyringError`` if the backend rejects it (e.g. too large)."""
    keyring.set_password(_SERVICE, name, text)
    index = _load_index()
    if name not in index:
        index.append(name)
        _save_index(index)


def load(name: str) -> str | None:
    """The stored keylog text for ``name``, or ``None`` if absent/unavailable."""
    try:
        return keyring.get_password(_SERVICE, name)
    except keyring.errors.KeyringError:
        return None


def remove(name: str) -> bool:
    """Forget a stored keylog. Returns whether it was in the index."""
    index = _load_index()
    present = name in index
    with contextlib.suppress(keyring.errors.KeyringError):
        keyring.delete_password(_SERVICE, name)
    if present:
        index.remove(name)
        _save_index(index)
    return present


@contextlib.contextmanager
def materialized(text: str) -> Iterator[str]:
    """Write ``text`` to a private (0600) temp file for the duration of the block,
    then delete it — so a materialised keylog never outlives the tshark run."""
    fd, path = tempfile.mkstemp(prefix="packetiq-keylog-", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        yield path
    finally:
        with contextlib.suppress(OSError):
            os.remove(path)
