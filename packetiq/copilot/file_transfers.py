"""
File-transfer synthesis — the files carved out of the capture's reassembled
streams, each with the hashes a SOC answers with and the exact answer lines for
"what is the SHA-256 of the EXE sent from host:port".

Why this module exists
----------------------
The file carver already reassembles a download, identifies it by magic bytes and
computes its MD5/SHA-1/SHA-256, but it surfaced that only as a detection event
whose description said "review SHA-256" without the digest in reach of a small
local model. Asked "what is the SHA-256 of the Windows EXE sent from
107.175.82.242:9000", the model answered "there is no such hash in the evidence"
— the value was in an event's evidence dict, not in a line it could read.

This module renders the carver's structured inventory (`result.file_transfers`)
into one section that states each file's name, source URL, size and hashes as
fact, and pre-computes the one answer line per file — the digest the question
asks for, already paired with the host and port it came from — so the model reads
it off instead of reasoning toward it.

Pure and deterministic: it takes the already-carved inventory dict and returns
text / JSON, with no I/O and no dependence on scapy, so the CLI copilot context
(`context_builder`) and the web copilot context (`webapp.app._build_chat_context`)
both call the one function and answer identically.
"""

from __future__ import annotations


def build_file_transfers(file_transfers: dict | None) -> list[dict]:
    """The carved-file records, newest-threat-first as the carver ordered them.

    A thin, defensive pass over ``result.file_transfers``: it is already the
    single source of truth, so this only guards the shape and drops entries with
    no hash (nothing to answer with)."""
    files = (file_transfers or {}).get("files") or []
    return [f for f in files if isinstance(f, dict) and f.get("sha256")]


def _endpoint(f: dict) -> str:
    """``server:port`` for a carved file, as the question phrases the source."""
    server = f.get("server", "")
    port = f.get("server_port")
    return f"{server}:{port}" if port else str(server)


def _label(f: dict) -> str:
    name = f.get("name") or "(unnamed file)"
    return f"{name} — {f.get('file_type', 'file')}, {f.get('size', 0):,} bytes"


def file_transfers_section(file_transfers: dict | None) -> str:
    """Render the FILE TRANSFERS section for the copilot context, or "" when no
    file was carried in the clear."""
    files = build_file_transfers(file_transfers)
    if not files:
        return ""

    lines = ["=== FILE TRANSFERS (files carved from the reassembled streams) ==="]
    lines.append("  Each file below was reassembled from THIS capture's own TCP stream and hashed "
                 "over the carved bytes, so every digest is the real file's hash — not an estimate "
                 "and never 'not available'. When asked for the SHA-256 (or MD5/SHA-1) of a file "
                 "sent from a host, read it from the matching entry here.")
    for i, f in enumerate(files, 1):
        lines.append(f"  [{i}] {_label(f)}")
        lines.append(f"        Downloaded by   : {f.get('client', '?')}  from  {_endpoint(f)}")
        if f.get("url"):
            lines.append(f"        Source URL      : {f['url']}")
        if f.get("content_type"):
            lines.append(f"        Content-Type    : {f['content_type']}")
        if f.get("first_seen_utc"):
            lines.append(f"        First seen      : {f['first_seen_utc']}")
        lines.append(f"        SHA-256         : {f['sha256']}")
        if f.get("md5"):
            lines.append(f"        MD5             : {f['md5']}")
        if f.get("sha1"):
            lines.append(f"        SHA-1           : {f['sha1']}")
        if f.get("malicious"):
            src = f" ({f['malware_source']})" if f.get("malware_source") else ""
            lines.append(f"        VERDICT         : KNOWN-MALICIOUS — {f.get('malware_label', 'in the malware feed')}{src}")
        for s in f.get("strings") or []:
            lines.append(f"        embedded string : {s}")

        for line in forensic_lines(f):
            lines.append(f"        {line}")

        # The pre-computed answer: the digest paired with the host:port the file
        # came from, in the two phrasings the question uses.
        endpoint = _endpoint(f)
        lines.append(f"        ANSWER — SHA-256 of the file sent from {endpoint}: {f['sha256']}")
        if f.get("is_executable"):
            lines.append(f"        ANSWER — SHA-256 of the EXE sent from {endpoint}: {f['sha256']}")
    return "\n".join(lines)


def file_transfers_payload(file_transfers: dict | None) -> dict:
    """JSON-ready view for the web Files panel: the carved files and a count of any
    flows declined past the memory cap. Built from the one ``build_file_transfers``
    so the panel, the CLI and the copilot never disagree."""
    files = build_file_transfers(file_transfers)
    return {
        "files": files,
        "skipped_flows": int((file_transfers or {}).get("skipped_flows") or 0),
    } if files else {}


def forensic_lines(f: dict) -> list[str]:
    """Human-readable file-forensics lines for a carved file record — entropy, MIME,
    and (for a PE) its structure — shared by the CLI panel and the copilot context so
    they never disagree. Empty when the record carries no forensics."""
    fo = f.get("forensics") or {}
    if not fo:
        return []
    flags = fo.get("flags") or []
    lines = [
        f"Entropy {fo.get('entropy')}/8.0" + (f" — {flags[0]}" if flags else ""),
        f"MIME {fo.get('mime_type', '')}",
    ]
    pe = fo.get("pe")
    if pe:
        lines.append(f"PE {pe.get('machine', '')}, "
                     f"signed={'yes' if pe.get('signed') else 'no'} (cert table present, not verified), "
                     f"compiled {pe.get('compile_time_utc', '')}")
        notable = pe.get("notable_imports") or []
        if notable:
            lines.append(f"PE notable APIs imported: {', '.join(notable)}")
        for indicator in (pe.get("indicators") or [])[:3]:
            lines.append(f"PE indicator: {indicator}")
    return lines
