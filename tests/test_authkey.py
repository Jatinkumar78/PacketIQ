"""abuse.ch Auth-Key resolution (``enrichment/authkey.py``).

The key unlocks the ThreatFox / MalwareBazaar live refresh. These pin the
resolution order (env → keyring → .env) and that a value is never required to be
present — a missing key resolves to ``None`` so the refresher skips gracefully.
Nothing here touches a real keyring: the backend is faked per test.
"""

from __future__ import annotations

import keyring.errors
import pytest

from packetiq.enrichment import authkey


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch, tmp_path):
    for name in authkey._ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    # run in an empty dir so a stray ./.env never leaks in
    monkeypatch.chdir(tmp_path)


def _fake_keyring(monkeypatch, *, get=None, set_=None, delete=None):
    monkeypatch.setattr(authkey.keyring, "get_password", get or (lambda s, u: None))
    if set_ is not None:
        monkeypatch.setattr(authkey.keyring, "set_password", set_)
    if delete is not None:
        monkeypatch.setattr(authkey.keyring, "delete_password", delete)


# ── env ───────────────────────────────────────────────────────────────────────────
def test_env_var_is_read_and_stripped(monkeypatch):
    monkeypatch.setenv("PACKETIQ_ABUSECH_AUTH_KEY", "  KEY123  ")
    assert authkey._from_env() == "KEY123"


def test_the_conventional_env_name_is_also_honoured(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "ALT")
    assert authkey._from_env() == "ALT"


def test_env_absent_is_none():
    assert authkey._from_env() is None


# ── keyring ────────────────────────────────────────────────────────────────────────
def test_keyring_value_is_returned(monkeypatch):
    _fake_keyring(monkeypatch, get=lambda s, u: "FROM-KEYRING")
    assert authkey._from_keyring() == "FROM-KEYRING"


def test_keyring_error_is_swallowed(monkeypatch):
    def boom(s, u):
        raise keyring.errors.KeyringError("no backend")
    _fake_keyring(monkeypatch, get=boom)
    assert authkey._from_keyring() is None


# ── .env ───────────────────────────────────────────────────────────────────────────
def test_dotenv_is_parsed_skipping_comments_and_non_matching_keys(tmp_path):
    (tmp_path / ".env").write_text(
        "# a comment\nNOEQUALS\nOTHER=ignored\nPACKETIQ_ABUSECH_AUTH_KEY=\"DOTENV-KEY\"\n",
        encoding="utf-8")
    assert authkey._from_dotenv() == "DOTENV-KEY"


def test_dotenv_absent_everywhere_is_none():
    assert authkey._from_dotenv() is None


def test_dotenv_without_the_key_is_none(tmp_path):
    (tmp_path / ".env").write_text("SOMETHING=else\n", encoding="utf-8")
    assert authkey._from_dotenv() is None


# ── resolution order + helpers ──────────────────────────────────────────────────────
def test_env_beats_keyring_and_dotenv(monkeypatch, tmp_path):
    monkeypatch.setenv("PACKETIQ_ABUSECH_AUTH_KEY", "ENV")
    (tmp_path / ".env").write_text("PACKETIQ_ABUSECH_AUTH_KEY=DOTENV\n", encoding="utf-8")
    _fake_keyring(monkeypatch, get=lambda s, u: "KEYRING")
    assert authkey.get_auth_key() == "ENV"


def test_keyring_used_when_env_absent(monkeypatch):
    _fake_keyring(monkeypatch, get=lambda s, u: "KEYRING")
    assert authkey.get_auth_key() == "KEYRING"


def test_none_when_nothing_is_configured(monkeypatch):
    _fake_keyring(monkeypatch, get=lambda s, u: None)
    assert authkey.get_auth_key() is None
    assert authkey.configured() is False


def test_configured_true_when_a_key_exists(monkeypatch):
    monkeypatch.setenv("PACKETIQ_ABUSECH_AUTH_KEY", "X")
    assert authkey.configured() is True


def test_set_key_writes_to_the_keyring(monkeypatch):
    saved = {}
    _fake_keyring(monkeypatch, set_=lambda s, u, k: saved.update(service=s, user=u, key=k))
    authkey.set_auth_key("NEW")
    assert saved == {"service": authkey._SERVICE, "user": authkey._PROVIDER, "key": "NEW"}


def test_delete_key_true_on_success_false_when_absent(monkeypatch):
    _fake_keyring(monkeypatch, delete=lambda s, u: None)
    assert authkey.delete_auth_key() is True

    def missing(s, u):
        raise keyring.errors.PasswordDeleteError("none")
    _fake_keyring(monkeypatch, delete=missing)
    assert authkey.delete_auth_key() is False
