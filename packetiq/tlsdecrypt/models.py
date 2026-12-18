"""Value types for authorised TLS decryption (3.0, Phase 6).

A decryption run yields a :class:`TlsDecryptionResult`: the TLS flows the capture
contained, which of them were actually decrypted with the supplied key material,
and the application-layer exchanges recovered from the decrypted ones. The result
is deliberately honest about *what did not* decrypt — a flow with no matching key
is reported as such, never silently dropped.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field


@dataclass
class HttpExchange:
    """One HTTP request or response recovered from a decrypted TLS stream."""

    stream: int
    kind: str  # "request" | "response"
    method: str = ""
    uri: str = ""
    host: str = ""
    status: str = ""
    content_type: str = ""


@dataclass
class DecryptedFlow:
    """A single TLS stream (one TCP conversation), with whatever was decrypted."""

    stream: int
    sni: str = ""
    tls_version: str = ""
    cipher: str = ""
    decrypted: bool = False
    exchanges: list[HttpExchange] = field(default_factory=list)


@dataclass
class TlsDecryptionResult:
    """The outcome of one decryption attempt over a capture.

    ``status`` is one of: ``ok`` (at least one flow decrypted), ``no_match`` (TLS
    was present but the keylog decrypted nothing), ``no_tls`` (no TLS in the
    capture), ``no_keys`` (the keylog held no usable secrets),
    ``tshark_unavailable`` (the external tool is not installed), or ``error``.
    """

    status: str
    detail: str = ""
    tshark_version: str = ""
    secrets_loaded: int = 0
    secret_labels: dict[str, int] = field(default_factory=dict)
    flows: list[DecryptedFlow] = field(default_factory=list)


def to_payload(result: TlsDecryptionResult) -> dict:
    """Flatten a result to the JSON-friendly payload the CLI panel, the web panel
    and both copilot contexts all read from."""
    flows = []
    decrypted = 0
    exchanges = 0
    for flow in result.flows:
        if flow.decrypted:
            decrypted += 1
        exchanges += len(flow.exchanges)
        flows.append(asdict(flow))
    return {
        "status": result.status,
        "detail": result.detail,
        "tshark_version": result.tshark_version,
        "secrets_loaded": result.secrets_loaded,
        "secret_labels": dict(result.secret_labels),
        "flows": flows,
        "stats": {
            "tls_flows": len(result.flows),
            "decrypted_flows": decrypted,
            "http_exchanges": exchanges,
        },
    }
