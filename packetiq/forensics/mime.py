"""MIME type for a carved file, mapped from the carver's own magic identification.

This is a convenience lookup over `detection/file_carver._MAGIC`, not a second
content-identification: it only names a MIME type for a `file_type` the carver has
already established, and falls back to `application/octet-stream` otherwise. No
libmagic / `python-magic` dependency — the carver's magic bytes are the source.
"""

from __future__ import annotations

_MIME_BY_TYPE = {
    "PE/EXE (Windows)": "application/vnd.microsoft.portable-executable",
    "ELF (Linux)": "application/x-elf",
    "Mach-O (macOS)": "application/x-mach-binary",
    "PDF": "application/pdf",
    "ZIP/Office/JAR": "application/zip",
    "RAR archive": "application/vnd.rar",
    "GZIP": "application/gzip",
    "MS Office (OLE)": "application/x-ole-storage",
    "PNG image": "image/png",
    "JPEG image": "image/jpeg",
}


def mime_for(file_type: str) -> str:
    """MIME type for a carver ``file_type``, or ``application/octet-stream``."""
    return _MIME_BY_TYPE.get(file_type or "", "application/octet-stream")
