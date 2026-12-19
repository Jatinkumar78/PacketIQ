"""abuse.ch Auth-Key storage for live feed refresh.

Since **21 October 2026** abuse.ch requires a (free) Auth-Key for ThreatFox and
MalwareBazaar exports — the old unauthenticated export URLs now answer ``410
Gone``. Register once at https://auth.abuse.ch/ and store the key with
``packetiq feeds keys set``.

The key is resolved in order — environment variable, OS keyring, then a ``.env``
file — so it can be supplied however the deployment prefers, and is never written
to a log or printed back (``configured()`` reports only *whether* one is set).

This lives in the enrichment layer because the feeds it unlocks are enrichment
feeds; it deliberately does not depend on the threatintel layer built above it,
so the two key stores stay independent (threatintel keys are for IOC *lookups*,
this one is for refreshing the bundled *feeds*).
"""

from __future__ import annotations

import os

import keyring
import keyring.errors

_SERVICE = "packetiq-feeds"
_PROVIDER = "abusech"

# The first (PACKETIQ_*) is ours; the second is the conventional name a user may
# already have exported for abuse.ch tooling.
_ENV_NAMES = ("PACKETIQ_ABUSECH_AUTH_KEY", "ABUSECH_AUTH_KEY")


def _from_env() -> str | None:
    for name in _ENV_NAMES:
        val = os.environ.get(name)
        if val:
            return val.strip()
    return None


def _from_keyring() -> str | None:
    try:
        return keyring.get_password(_SERVICE, _PROVIDER)
    except keyring.errors.KeyringError:
        return None


def _from_dotenv() -> str | None:
    for path in (".env", os.path.join("..", ".env")):
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                if key.strip() in _ENV_NAMES:
                    return val.strip().strip('"').strip("'")
    return None


def get_auth_key() -> str | None:
    """Resolve the abuse.ch Auth-Key, or None if it is not configured anywhere."""
    return _from_env() or _from_keyring() or _from_dotenv()


def set_auth_key(key: str) -> None:
    """Store the Auth-Key in the OS keyring. Raises ``keyring.errors.KeyringError``
    if the platform has no usable backend."""
    keyring.set_password(_SERVICE, _PROVIDER, key)


def delete_auth_key() -> bool:
    """Remove the stored Auth-Key. Returns False if there was none to remove."""
    try:
        keyring.delete_password(_SERVICE, _PROVIDER)
        return True
    except keyring.errors.PasswordDeleteError:
        return False


def configured() -> bool:
    """Whether an Auth-Key is available — without revealing its value."""
    return get_auth_key() is not None
