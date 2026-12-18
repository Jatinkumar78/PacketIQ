"""PE/EXE structural analysis via `pefile` — the Windows-executable part of file
forensics.

Reports only what the headers actually say, with no claim beyond the evidence:
sections (with per-section entropy and characteristics), imported DLLs and their
symbols (notable APIs flagged), whether an Authenticode certificate table is
**present** (NOT that the signature is valid — PacketIQ does not verify the chain),
the compile timestamp (which an author can set to anything), the machine type and
the DLL flag. Returns ``None`` for anything that is not a parseable PE.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pefile

# APIs commonly abused by malware — reported as facts (present in the import table),
# not as a verdict. Their presence in a benign binary is possible and expected.
_NOTABLE_IMPORTS = frozenset({
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "WriteProcessMemory",
    "CreateRemoteThread", "CreateRemoteThreadEx", "LoadLibraryA", "LoadLibraryW",
    "GetProcAddress", "WinExec", "ShellExecuteA", "ShellExecuteW",
    "URLDownloadToFileA", "URLDownloadToFileW", "CreateProcessA", "CreateProcessW",
    "RegSetValueExA", "RegSetValueExW", "CryptEncrypt", "CryptDecrypt",
    "SetWindowsHookExA", "SetWindowsHookExW", "OpenProcess", "ResumeThread",
    "NtUnmapViewOfSection", "QueueUserAPC",
})

_MACHINE = {0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0x1c4: "ARMv7",
            0xaa64: "ARM64", 0x200: "IA64"}

_SCN_EXECUTE = 0x20000000
_SCN_WRITE = 0x80000000
_HIGH_SECTION_ENTROPY = 7.0


def analyze(body: bytes) -> dict | None:
    """Structural summary of a PE, or ``None`` when ``body`` is not a parseable PE."""
    pe = None
    try:
        pe = pefile.PE(data=body, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        return _extract(pe)
    except Exception:
        return None
    finally:
        if pe is not None:
            pe.close()


def _extract(pe) -> dict:
    sections = []
    indicators: list[str] = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        entropy = round(s.get_entropy(), 2)
        chars = int(s.Characteristics)
        flags: list[str] = []
        if chars & _SCN_EXECUTE and chars & _SCN_WRITE:
            flags.append("writable+executable")
            indicators.append(f"section {name} is writable and executable")
        if entropy >= _HIGH_SECTION_ENTROPY:
            flags.append("high-entropy")
            indicators.append(f"section {name} is high-entropy ({entropy}) — likely packed")
        sections.append({
            "name": name,
            "virtual_size": int(s.Misc_VirtualSize),
            "raw_size": int(s.SizeOfRawData),
            "entropy": entropy,
            "flags": flags,
        })

    imports = []
    notable: list[str] = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("latin-1", "replace") if entry.dll else ""
        symbols = []
        for imp in entry.imports:
            if imp.name:
                name = imp.name.decode("latin-1", "replace")
                symbols.append(name)
                if name in _NOTABLE_IMPORTS:
                    notable.append(name)
        imports.append({"dll": dll, "symbols": symbols, "count": len(symbols)})

    security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    machine = int(pe.FILE_HEADER.Machine)
    return {
        "machine": _MACHINE.get(machine, hex(machine)),
        "is_dll": bool(pe.is_dll()),
        "compile_time_utc": datetime.fromtimestamp(
            int(pe.FILE_HEADER.TimeDateStamp), tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "signed": int(security.Size) > 0,
        "sections": sections,
        "imports": imports,
        "notable_imports": sorted(set(notable)),
        "indicators": indicators,
    }
