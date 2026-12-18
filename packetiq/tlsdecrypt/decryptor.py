"""Orchestration: turn a capture + a keylog into a :class:`TlsDecryptionResult`.

The flow is deliberately boring and honest: validate the keylog, find tshark,
enumerate the TLS handshakes (so we know which TCP streams were encrypted and
their SNI/version), then decrypt and read back the application-layer exchanges.
A stream is only ever reported as decrypted if it carried a TLS handshake *and*
cleartext was recovered from it, so plain-HTTP traffic can never be passed off as
"decrypted".
"""

from __future__ import annotations

from . import keylog as _keylog
from . import tshark as _tshark
from .models import DecryptedFlow, HttpExchange, TlsDecryptionResult

_TLS_VERSIONS = {
    "0x0300": "SSL 3.0", "0x0301": "TLS 1.0", "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2", "0x0304": "TLS 1.3",
}

# The five TLS 1.3 cipher suites are fixed by RFC 8446; naming them is safe and
# far more legible than a bare hex code. Older suites fall back to their hex id.
_TLS13_CIPHERS = {
    "0x1301": "TLS_AES_128_GCM_SHA256",
    "0x1302": "TLS_AES_256_GCM_SHA384",
    "0x1303": "TLS_CHACHA20_POLY1305_SHA256",
    "0x1304": "TLS_AES_128_CCM_SHA256",
    "0x1305": "TLS_AES_128_CCM_8_SHA256",
}


def _friendly_version(hexv: str) -> str:
    return _TLS_VERSIONS.get(hexv.lower(), hexv)


def _friendly_cipher(hexv: str) -> str:
    return _TLS13_CIPHERS.get(hexv.lower(), hexv)


def _col(row: list[str], index: int) -> str:
    return row[index] if index < len(row) and row[index] else ""


def _stream_id(row: list[str]) -> int | None:
    raw = _col(row, 0)
    try:
        return int(raw)
    except ValueError:
        return None


def decrypt_capture(pcap_path: str, keylog_path: str, *, tshark_path: str | None = None,
                    runner: _tshark.Runner | None = None,
                    timeout: int = 120) -> TlsDecryptionResult:
    """Decrypt ``pcap_path`` using ``keylog_path``. Never raises: every failure
    mode (unreadable keylog, no secrets, no tshark, no TLS, no match) comes back
    as a status on the result."""
    try:
        with open(keylog_path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
    except OSError as exc:
        return TlsDecryptionResult(status="error",
                                   detail=f"could not read the keylog file: {exc.strerror or exc}")

    info = _keylog.parse_keylog(text)
    if info.secrets == 0:
        return TlsDecryptionResult(
            status="no_keys",
            detail="the keylog file contains no usable TLS secrets")

    path = tshark_path or _tshark.locate()
    run = runner or _tshark._run
    if not path:
        return TlsDecryptionResult(
            status="tshark_unavailable",
            detail="tshark (Wireshark) is not installed or not on PATH; install "
                   "Wireshark to enable TLS decryption",
            secrets_loaded=info.secrets, secret_labels=info.labels)

    ver = _tshark.version(path, runner=run)
    flows: dict[int, DecryptedFlow] = {}

    # ClientHello: the TLS streams and their SNI.
    for row in _tshark.fields(path, pcap_path, "tls.handshake.type==1",
                              ["tcp.stream", "tls.handshake.extensions_server_name"],
                              runner=run, timeout=timeout):
        sid = _stream_id(row)
        if sid is None:
            continue
        flow = flows.setdefault(sid, DecryptedFlow(stream=sid))
        sni = _col(row, 1)
        if sni:
            flow.sni = sni

    # ServerHello: the negotiated version and cipher. For TLS 1.3 the real version
    # is in the supported_versions extension (the legacy field reads 0x0303), so
    # prefer the extension when tshark reports it.
    for row in _tshark.fields(path, pcap_path, "tls.handshake.type==2",
                              ["tcp.stream", "tls.handshake.version",
                               "tls.handshake.extensions.supported_version",
                               "tls.handshake.ciphersuite"], runner=run, timeout=timeout):
        sid = _stream_id(row)
        if sid is None:
            continue
        flow = flows.setdefault(sid, DecryptedFlow(stream=sid))
        version_hex = _col(row, 2) or _col(row, 1)
        if version_hex:
            flow.tls_version = _friendly_version(version_hex)
        cipher = _col(row, 3)
        if cipher:
            flow.cipher = _friendly_cipher(cipher)

    if not flows:
        return TlsDecryptionResult(
            status="no_tls",
            detail="no TLS handshakes were found in this capture — nothing to decrypt",
            tshark_version=ver, secrets_loaded=info.secrets, secret_labels=info.labels)

    # Decrypted application data: HTTP requests/responses, attached only to streams
    # that carried a TLS handshake (so cleartext HTTP is never counted here).
    for row in _tshark.fields(path, pcap_path, "http.request || http.response",
                              ["tcp.stream", "http.request.method", "http.request.uri",
                               "http.host", "http.response.code", "http.content_type"],
                              keylog=keylog_path, runner=run, timeout=timeout):
        sid = _stream_id(row)
        if sid is None or sid not in flows:
            continue
        flow = flows[sid]
        flow.decrypted = True
        code = _col(row, 4)
        if code:
            flow.exchanges.append(HttpExchange(
                stream=sid, kind="response", status=code,
                content_type=_col(row, 5), uri=_col(row, 2)))
        else:
            flow.exchanges.append(HttpExchange(
                stream=sid, kind="request", method=_col(row, 1),
                uri=_col(row, 2), host=_col(row, 3)))

    ordered = [flows[key] for key in sorted(flows)]
    decrypted_any = any(flow.decrypted for flow in ordered)
    if decrypted_any:
        return TlsDecryptionResult(status="ok", tshark_version=ver,
                                   secrets_loaded=info.secrets, secret_labels=info.labels,
                                   flows=ordered)
    return TlsDecryptionResult(
        status="no_match",
        detail="TLS flows were found but the keylog decrypted no application data — "
               "it does not match this capture",
        tshark_version=ver, secrets_loaded=info.secrets, secret_labels=info.labels,
        flows=ordered)
