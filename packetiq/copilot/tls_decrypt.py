"""Human-readable rendering of an authorised TLS-decryption run.

One formatter over the decryptor's JSON payload, shared by the CLI panel and both
copilot context builders so they never disagree — the same discipline the file,
host-identity, threat-intel and investigation views follow. It states only what
tshark actually decrypted and is explicit about every non-success outcome (no
keys, no match, tshark missing) rather than implying more was recovered.
"""

from __future__ import annotations

_STATUS_NOTE = {
    "no_keys": "The supplied keylog held no usable TLS secrets.",
    "no_tls": "No TLS handshakes were in this capture — nothing to decrypt.",
    "no_match": "TLS flows were found, but the keylog decrypted none of them "
                "(it does not match this capture).",
    "tshark_unavailable": "tshark (Wireshark) is not installed, so TLS decryption "
                          "could not run.",
}

_FLOW_CAP = 12


def _flow_line(flow: dict) -> str:
    sni = flow.get("sni") or "no SNI"
    bits = [flow.get("tls_version") or "", flow.get("cipher") or ""]
    meta = ", ".join(b for b in bits if b)
    head = f"flow {flow.get('stream')} {sni}" + (f" [{meta}]" if meta else "")
    parts = []
    for ex in flow.get("exchanges", []):
        if ex.get("kind") == "request":
            host = f" Host: {ex['host']}" if ex.get("host") else ""
            parts.append(f"{ex.get('method', '')} {ex.get('uri', '')}".strip() + host)
        else:
            ctype = f" {ex['content_type']}" if ex.get("content_type") else ""
            parts.append(f"-> {ex.get('status', '')}{ctype}".rstrip())
    return head + (": " + "; ".join(parts) if parts else "")


def tls_decrypt_lines(payload: dict | None) -> list[str]:
    """Flat lines: a summary, then each decrypted flow with its exchanges. Empty
    when decryption was not run (no payload)."""
    payload = payload or {}
    status = payload.get("status")
    if not status:
        return []

    stats = payload.get("stats") or {}
    secrets = payload.get("secrets_loaded", 0)
    if status == "ok":
        lines = [
            f"Decrypted {stats.get('decrypted_flows', 0)} of "
            f"{stats.get('tls_flows', 0)} TLS flow(s) using {secrets} secret(s) "
            f"from the keylog; {stats.get('http_exchanges', 0)} HTTP exchange(s) recovered."
        ]
        decrypted = [f for f in payload.get("flows", []) if f.get("decrypted")]
        for flow in decrypted[:_FLOW_CAP]:
            lines.append(_flow_line(flow))
        extra = len(decrypted) - _FLOW_CAP
        if extra > 0:
            lines.append(f"... and {extra} more decrypted flow(s)")
        return lines

    if status == "error":
        return [payload.get("detail") or "TLS decryption failed."]
    return [_STATUS_NOTE.get(status, payload.get("detail") or "TLS decryption did not run.")]


def tls_decrypt_section(payload: dict | None) -> str:
    """The copilot-context block. Empty string when decryption was not run."""
    lines = tls_decrypt_lines(payload)
    if not lines:
        return ""
    out = [
        "=== DECRYPTED TLS (opt-in, authorised) ===",
        "  Application data recovered from TLS in THIS capture using a user-supplied "
        "SSLKEYLOGFILE and tshark. Only flows with matching keys are shown; anything "
        "not listed was not decrypted. PacketIQ derived no keys and made no network calls.",
    ]
    out.extend(f"  {line}" for line in lines)
    return "\n".join(out)
