"""API-key storage for the threat-intel providers.

Keys are resolved in order — environment variable, then the OS keyring, then a
``.env`` file — so a key can be supplied however the deployment prefers, and the
secure store (keyring) is the recommended one. A key value is never written to a
log or printed back; ``configured()`` reports only *whether* a provider has one.
"""

from __future__ import annotations

import os

import keyring
import keyring.errors

_SERVICE = "packetiq-threatintel"

# Each provider id and the environment variable names checked for it, in order.
# The first (PACKETIQ_*) is ours; the rest are the conventional names a user may
# already have exported for that service.
_ENV_NAMES: dict[str, tuple[str, ...]] = {
    "virustotal": ("PACKETIQ_VT_API_KEY", "VIRUSTOTAL_API_KEY", "VT_API_KEY"),
    "otx": ("PACKETIQ_OTX_API_KEY", "OTX_API_KEY", "ALIENVAULT_OTX_API_KEY"),
}


def known_providers() -> tuple[str, ...]:
    """Provider ids that take an API key."""
    return tuple(_ENV_NAMES)


def _from_env(provider_id: str) -> str | None:
    for name in _ENV_NAMES.get(provider_id, ()):
        val = os.environ.get(name)
        if val:
            return val.strip()
    return None


def _from_keyring(provider_id: str) -> str | None:
    try:
        return keyring.get_password(_SERVICE, provider_id)
    except keyring.errors.KeyringError:
        return None


def _from_dotenv(provider_id: str) -> str | None:
    names = set(_ENV_NAMES.get(provider_id, ()))
    if not names:
        return None
    for path in (".env", os.path.join("..", ".env")):
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                line = raw.strip()
                if line.startswith("#") or "=" not in line:
                    continue
                key, val = line.split("=", 1)
                if key.strip() in names:
                    return val.strip().strip('"').strip("'")
    return None


def get_key(provider_id: str) -> str | None:
    """Resolve a provider's API key, or None if it is not configured anywhere."""
    return _from_env(provider_id) or _from_keyring(provider_id) or _from_dotenv(provider_id)


def set_key(provider_id: str, key: str) -> None:
    """Store a key in the OS keyring. Raises ``keyring.errors.KeyringError`` if the
    platform has no usable backend."""
    keyring.set_password(_SERVICE, provider_id, key)


def delete_key(provider_id: str) -> bool:
    """Remove a key from the OS keyring. Returns False if there was none to remove."""
    try:
        keyring.delete_password(_SERVICE, provider_id)
        return True
    except keyring.errors.PasswordDeleteError:
        return False


def configured(provider_id: str) -> bool:
    """Whether a key is available for this provider — without revealing its value."""
    return get_key(provider_id) is not None
