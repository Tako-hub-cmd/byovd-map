from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from deepzero.engine.stage import (
    MapProcessor,
    ProcessorContext,
    ProcessorEntry,
    ProcessorResult,
)

log = logging.getLogger("deepzero.processor.sink_filter")

# ---------------------------------------------------------------------------
# Scoring
#
# score >= _PASS_THRESHOLD  →  sample reaches Ghidra.
# Single strong sink (3 pts) passes alone.
# Three weak sinks (1 pt each) together also pass.
#
# Examples:
#   IoCreateDevice alone           → 1 pt  → FILTER  (too common)
#   memcpy alone                   → 1 pt  → FILTER
#   IoCreateDevice + memcpy        → 2 pts → FILTER
#   IoCreateDevice + memcpy + Rtl* → 3 pts → PASS    (classic write-primitive)
#   MmMapIoSpace alone             → 3 pts → PASS
# ---------------------------------------------------------------------------
_PASS_THRESHOLD = 3

# Strong sinks — score 3 each.
_STRONG_SINKS: frozenset[str] = frozenset(
    {
        # physical memory R/W
        "MmMapIoSpace",
        "MmMapIoSpaceEx",
        "MmGetPhysicalAddress",
        "MmUnmapIoSpace",
        "MmMapLockedPages",
        "MmMapLockedPagesSpecifyCache",
        "MmAllocateContiguousMemory",
        "MmAllocateContiguousMemorySpecifyCache",
        "MmFreeContiguousMemory",
        "MmProbeAndLockPages",
        # runtime resolution via PUNICODE_STRING — name appears as UTF-16LE literal
        "MmGetSystemRoutineAddress",
        # HAL physmap helpers
        "HalSetBusDataByOffset",
        "HalGetBusDataByOffset",
        "HalTranslateBusAddress",
        # narrow IOCTL surface (strict variant of IoCreateDevice)
        "IoCreateDeviceSecure",
    }
)

# Weak sinks — score 1 each.
_WEAK_SINKS: frozenset[str] = frozenset(
    {
        "memcpy",
        "memmove",
        "RtlCopyMemory",
        "RtlMoveMemory",
        "RtlFillMemory",
        "IoCreateDevice",
    }
)

# ---------------------------------------------------------------------------
# Intrinsic blind spots
#
# __rdmsr / __wrmsr  → RDMSR (0F 32) / WRMSR (0F 30) — invisible in IAT
# __inbyte / __outbyte / __indword / __outdword  → IN/OUT opcodes — invisible in IAT
#
# Detected by _scan_opcodes(). Treated as strong sinks (3 pts each).
# ---------------------------------------------------------------------------
_OPCODE_VIRTUAL_SINKS: dict[str, int] = {
    "__msr": 3,      # RDMSR / WRMSR
    "__port_io": 3,  # IN / OUT
}

_MAX_SCAN_BYTES = 32 * 1024 * 1024  # skip files > 32 MB (fail-open)


@dataclass
class SinkFilterConfig:
    # Additional function names treated as strong sinks.
    extra_sinks: list[str] = field(default_factory=list)
    # Verbose — log every matched sink name.
    log_matches: bool = False
    # dry_run: pass everything through WITHOUT filtering and log what would
    # have been filtered.  Activate on the command line:
    #   python -m deepzero run -p ... --config sink_filter.dry_run=true
    # Do NOT set this in pipeline.yaml — a forgotten true blocks all filtering.
    dry_run: bool = False


# ---------------------------------------------------------------------------
# PE import-table scan
# ---------------------------------------------------------------------------

def _get_pe_imports(file_data: bytes) -> set[str] | None:
    """Return imported symbol names from the PE IAT, or None on parse error."""
    try:
        import pefile  # type: ignore[import]

        pe = pefile.PE(data=file_data, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
        )
        imports: set[str] = set()
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            for imp in entry.imports:
                if imp.name:
                    try:
                        imports.add(imp.name.decode("ascii", errors="ignore"))
                    except Exception:
                        pass
        pe.close()
        return imports
    except Exception as exc:
        log.debug("pefile IAT parse failed: %s", exc)
        return None


# ---------------------------------------------------------------------------
# String scan — ASCII + UTF-16LE
# ---------------------------------------------------------------------------

def _scan_strings(file_data: bytes, sinks: frozenset[str]) -> set[str]:
    """Scan raw bytes for sink names as null-terminated ASCII or UTF-16LE.

    ASCII catches GetProcAddress-based lazy loaders.
    UTF-16LE catches MmGetSystemRoutineAddress-based loaders (PUNICODE_STRING
    argument — the function name is stored as a wide string literal in .rdata).
    """
    matched: set[str] = set()
    for sink in sinks:
        ascii_needle = sink.encode("ascii") + b"\x00"
        utf16_needle = sink.encode("utf-16-le") + b"\x00\x00"
        if ascii_needle in file_data or utf16_needle in file_data:
            matched.add(sink)
    return matched


# ---------------------------------------------------------------------------
# Opcode scan — Capstone disassembly of .text sections
# ---------------------------------------------------------------------------

def _scan_opcodes(file_data: bytes) -> set[str]:
    """Disassemble .text sections for RDMSR/WRMSR and IN/OUT instructions.

    Returns a subset of {"__msr", "__port_io"}.
    Returns an empty set when pefile or capstone are unavailable.
    """
    try:
        import pefile  # type: ignore[import]
        from capstone import Cs, CS_ARCH_X86, CS_MODE_64  # type: ignore[import]
    except ImportError:
        return set()

    try:
        pe = pefile.PE(data=file_data, fast_load=True)
    except Exception:
        return set()

    _WANT = frozenset({"__msr", "__port_io"})
    found: set[str] = set()

    try:
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.skipdata = True  # advance 1 byte past undecodable sequences

        for section in pe.sections:
            if found >= _WANT:
                break
            name = section.Name.rstrip(b"\x00")
            if b".text" not in name and name != b"CODE":
                continue
            try:
                raw = section.get_data()
            except Exception:
                continue
            if not raw:
                continue

            for insn in md.disasm(raw, section.VirtualAddress):
                m = insn.mnemonic
                if m in ("rdmsr", "wrmsr") and "__msr" not in found:
                    found.add("__msr")
                elif m in ("in", "out") and "__port_io" not in found:
                    found.add("__port_io")
                if found >= _WANT:
                    break
    finally:
        pe.close()

    return found


# ---------------------------------------------------------------------------
# Processor
# ---------------------------------------------------------------------------

class SinkFilter(MapProcessor):
    """Filter samples with insufficient mapper-primitive evidence.

    Three-layer check:
      1. PE import table (static imports)
      2. Binary string scan — ASCII + UTF-16LE (MmGetSystemRoutineAddress pattern)
      3. Capstone opcode scan — RDMSR/WRMSR/IN/OUT (compiler intrinsics)

    Scoring: strong sinks score 3, weak sinks score 1.
    Samples with score < 3 are filtered; score >= 3 reaches Ghidra.

    Stage order: loldrivers_filter → sink_filter → decompile
    """

    cache_global_keys = ()
    description = (
        "scores drivers on mapper-primitive evidence "
        "(PE imports, UTF-16LE strings, opcodes); filters score < 3"
    )
    version = "1.2"
    Config = SinkFilterConfig

    provides = ("sink_imports",)

    def process(self, ctx: ProcessorContext, entry: ProcessorEntry) -> ProcessorResult:
        # -- Dry-run banner (once per pipeline run) --------------------------------
        if self.config.dry_run and not getattr(self, "_dry_run_warned", False):
            log.warning("=" * 64)
            log.warning("SINK FILTER — DRY RUN ACTIVE: ALL SAMPLES PASS THROUGH")
            log.warning("Filter decisions are logged but NOT applied.")
            log.warning("Count [dry_run] WOULD FILTER lines, then set dry_run: false.")
            log.warning("=" * 64)
            self._dry_run_warned: bool = True

        strong_sinks = _STRONG_SINKS | frozenset(self.config.extra_sinks)

        # -- fast path: pe_ingest may have cached dangerous_imports ----------------
        # Sorted iteration so the pick is deterministic regardless of dict order.
        discover_data: dict[str, Any] = {}
        for stage_name in sorted(entry.history):
            stage_output = entry.history[stage_name]
            if hasattr(stage_output, "data") and "dangerous_imports" in stage_output.data:
                discover_data = stage_output.data
                break

        if discover_data:
            known = {str(s) for s in discover_data.get("dangerous_imports", [])}
            strong_matched = strong_sinks & known
            if strong_matched:
                score = len(strong_matched) * 3
                if self.config.log_matches:
                    log.info("%s: score %d (cached: %s)", entry.filename, score, strong_matched)
                return ProcessorResult.ok(
                    data={
                        "sink_imports": sorted(strong_matched),
                        "sink_score": score,
                        "sink_filter_source": "cache",
                    }
                )
            # Cache may be sparse — fall through for a full scan.

        # -- Read binary once ------------------------------------------------------
        binary_path = entry.source_path
        if not binary_path.exists():
            log.warning("%s: source not found — allowing through", entry.filename)
            return ProcessorResult.ok(
                data={"sink_imports": [], "sink_score": 0, "sink_filter_source": "not_found"}
            )

        file_size = binary_path.stat().st_size
        if file_size > _MAX_SCAN_BYTES:
            log.debug(
                "%s: binary > 32 MB (%d MB) — allowing through",
                entry.filename,
                file_size >> 20,
            )
            return ProcessorResult.ok(
                data={"sink_imports": [], "sink_score": 0, "sink_filter_source": "too_large"}
            )

        try:
            file_data = binary_path.read_bytes()
        except OSError as exc:
            log.warning("%s: read failed (%s) — allowing through", entry.filename, exc)
            return ProcessorResult.ok(
                data={"sink_imports": [], "sink_score": 0, "sink_filter_source": "read_error"}
            )

        all_sinks = strong_sinks | _WEAK_SINKS

        # -- 1. PE import table ----------------------------------------------------
        import_hits = _get_pe_imports(file_data)
        if import_hits is None:
            log.debug("%s: PE parse failed — allowing through (fail-open)", entry.filename)
            return ProcessorResult.ok(
                data={"sink_imports": [], "sink_score": 0, "sink_filter_source": "parse_error"}
            )

        strong_import = strong_sinks & import_hits
        weak_import = _WEAK_SINKS & import_hits

        # -- 2. String scan (ASCII + UTF-16LE) ------------------------------------
        already_found = strong_import | weak_import
        string_hits = _scan_strings(file_data, all_sinks - already_found)
        strong_string = strong_sinks & string_hits
        weak_string = _WEAK_SINKS & string_hits

        # -- 3. Opcode scan (Capstone) --------------------------------------------
        opcode_hits = _scan_opcodes(file_data)

        # -- Score ----------------------------------------------------------------
        all_strong = strong_import | strong_string
        all_weak = weak_import | weak_string
        opcode_score = sum(_OPCODE_VIRTUAL_SINKS[k] for k in opcode_hits)
        score = len(all_strong) * 3 + len(all_weak) * 1 + opcode_score
        matched_names = sorted(all_strong | all_weak | opcode_hits)

        source = (
            "pe_scan"
            if (strong_import or weak_import)
            else "string_scan"
            if (strong_string or weak_string)
            else "opcode_scan"
            if opcode_hits
            else "none"
        )

        # -- Decision -------------------------------------------------------------
        if score < _PASS_THRESHOLD:
            if self.config.dry_run:
                log.info(
                    "[dry_run] WOULD FILTER %s — score %d < %d  (sinks: %s)",
                    entry.filename,
                    score,
                    _PASS_THRESHOLD,
                    matched_names,
                )
                return ProcessorResult.ok(
                    data={
                        "sink_imports": matched_names,
                        "sink_score": score,
                        "sink_filter_source": "dry_run_would_filter",
                    }
                )
            return ProcessorResult.filter(
                f"score {score} < {_PASS_THRESHOLD} — no sufficient mapper-primitive sinks",
                data={
                    "sink_imports": matched_names,
                    "sink_score": score,
                    "sink_filter_source": source,
                },
            )

        if self.config.log_matches or self.config.dry_run:
            log.info(
                "%s%s: score %d  strong=%s  weak=%s  opcodes=%s  via %s",
                "[dry_run] " if self.config.dry_run else "",
                entry.filename,
                score,
                sorted(all_strong),
                sorted(all_weak),
                sorted(opcode_hits),
                source,
            )

        return ProcessorResult.ok(
            data={
                "sink_imports": matched_names,
                "sink_score": score,
                "sink_filter_source": source,
            }
        )
