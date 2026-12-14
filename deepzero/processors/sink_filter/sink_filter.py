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
# Sink families — each family contributes its score AT MOST ONCE,
# regardless of how many members matched.  This keeps the score comparable
# across drivers: MmMapIoSpace+MmUnmapIoSpace is the same evidence as
# MmMapIoSpace alone — both map one physical page.
#
# family_name → (members, score)
# ---------------------------------------------------------------------------
_SINK_FAMILIES: dict[str, tuple[frozenset[str], int]] = {
    # physical memory R/W (core mapper primitive — any one member suffices)
    "physmap": (
        frozenset({
            "MmMapIoSpace", "MmMapIoSpaceEx", "MmGetPhysicalAddress",
            "MmUnmapIoSpace", "MmMapLockedPages", "MmMapLockedPagesSpecifyCache",
            "MmProbeAndLockPages",
        }),
        3,
    ),
    # contiguous pool allocation (arb-alloc primitive)
    "contiguous": (
        frozenset({
            "MmAllocateContiguousMemory", "MmAllocateContiguousMemorySpecifyCache",
            "MmFreeContiguousMemory",
        }),
        3,
    ),
    # HAL I/O port / PCI config (physmap helpers)
    "hal": (
        frozenset({"HalSetBusDataByOffset", "HalGetBusDataByOffset", "HalTranslateBusAddress"}),
        3,
    ),
    # narrow IOCTL surface (strict variant of IoCreateDevice)
    "secure_dev": (frozenset({"IoCreateDeviceSecure"}), 3),
    # runtime resolver — 2 pts, not 3: many drivers call this for non-mapper
    # purposes (KeQueryActiveProcessorCount, etc.). Strong signal only in
    # combination.
    "resolver": (frozenset({"MmGetSystemRoutineAddress"}), 2),
}

# Pre-computed union of all family members — used to build scan targets.
_ALL_FAMILY_MEMBERS: frozenset[str] = frozenset().union(
    *(members for members, _pts in _SINK_FAMILIES.values())
)

# ---------------------------------------------------------------------------
# Intrinsic blind spots (compiler intrinsics — invisible in IAT)
#
# Detected via _scan_opcodes() (Capstone, .text sections only).
# __msr:     RDMSR (0F 32) / WRMSR (0F 30) — explicit MSR access, strong
# __port_io: IN / OUT (E4–EF) — 2 pts: common in hardware drivers, not
#            conclusive alone; passes only in combination (port_io + resolver = 4)
# ---------------------------------------------------------------------------
_OPCODE_VIRTUAL_SINKS: dict[str, int] = {
    "__msr":     3,
    "__port_io": 2,
}

# Weak sinks — score 1 each, never grouped.
# Classic arb-write: IoCreateDevice + memcpy + RtlCopyMemory = 3 → passes.
# IoCreateDevice alone or memcpy alone = 1 → filtered.
_WEAK_SINKS: frozenset[str] = frozenset({
    "memcpy",
    "memmove",
    "RtlCopyMemory",
    "RtlMoveMemory",
    "RtlFillMemory",
    "IoCreateDevice",
})

_PASS_THRESHOLD = 3  # score >= 3 → sample reaches Ghidra

_MAX_SCAN_BYTES = 32 * 1024 * 1024       # skip whole binary if > 32 MB (fail-open)
_OPCODE_SCAN_MAX_BYTES = 8 * 1024 * 1024  # max bytes fed to Capstone per section
_OPCODE_SCAN_MAX_INSN = 200_000           # max instructions decoded per section


@dataclass
class SinkFilterConfig:
    # Additional function names treated as a single extra strong family (3 pts).
    extra_sinks: list[str] = field(default_factory=list)
    # Verbose — log every matched sink name.
    log_matches: bool = False
    # dry_run: pass everything through WITHOUT filtering and log what would
    # have been filtered.  Activate on the command line:
    #   python -m deepzero run -p ... --config sink_filter.dry_run=true
    # Do NOT set this in pipeline.yaml — a forgotten true silently passes everything.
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
    argument — the function name is stored as a wide literal in .rdata).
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

    Limits: at most _OPCODE_SCAN_MAX_BYTES bytes and _OPCODE_SCAN_MAX_INSN
    instructions per section to bound cost on large drivers.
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

            insn_count = 0
            for insn in md.disasm(raw[:_OPCODE_SCAN_MAX_BYTES], section.VirtualAddress):
                insn_count += 1
                if insn_count >= _OPCODE_SCAN_MAX_INSN:
                    break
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

    Family-based scoring: each family contributes its score at most once,
    keeping totals comparable across drivers.

    Threshold: score >= 3 → sample reaches Ghidra.

    Score examples:
      physmap family (any member)    = 3  → PASS
      resolver alone                 = 2  → FILTER
      __port_io alone                = 2  → FILTER
      resolver + __port_io           = 4  → PASS
      IoCreateDevice + memcpy + Rtl* = 3  → PASS   (classic write-primitive)

    Stage order: loldrivers_filter → sink_filter → decompile
    """

    cache_global_keys = ()
    description = (
        "family-based mapper-primitive scoring "
        "(PE imports, UTF-16LE strings, opcodes); filters score < 3"
    )
    version = "1.3"
    Config = SinkFilterConfig

    provides = ("sink_imports",)

    def process(self, ctx: ProcessorContext, entry: ProcessorEntry) -> ProcessorResult:
        # -- Dry-run banner (once per worker process) ------------------------------
        # Note: with parallel: 2 this logs twice — one per JVM/worker. Cosmetic.
        if self.config.dry_run and not getattr(self, "_dry_run_warned", False):
            log.warning("=" * 64)
            log.warning("SINK FILTER — DRY RUN ACTIVE: ALL SAMPLES PASS THROUGH")
            log.warning("Filter decisions are logged but NOT applied.")
            log.warning("Count [dry_run] WOULD FILTER lines, then set dry_run: false.")
            log.warning("=" * 64)
            self._dry_run_warned: bool = True

        extra_sinks = frozenset(self.config.extra_sinks)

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
            cache_score = sum(
                pts for _fname, (members, pts) in _SINK_FAMILIES.items()
                if members & known
            )
            if extra_sinks & known:
                cache_score += 3
            if cache_score >= _PASS_THRESHOLD:
                matched_cache = sorted((_ALL_FAMILY_MEMBERS | extra_sinks) & known)
                if self.config.log_matches:
                    log.info(
                        "%s: score %d (cached: %s)", entry.filename, cache_score, matched_cache
                    )
                return ProcessorResult.ok(
                    data={
                        "sink_imports": matched_cache,
                        "sink_score": cache_score,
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

        all_named_sinks = _ALL_FAMILY_MEMBERS | _WEAK_SINKS | extra_sinks

        # -- 1. PE import table ----------------------------------------------------
        iat = _get_pe_imports(file_data)
        if iat is None:
            log.debug("%s: PE parse failed — allowing through (fail-open)", entry.filename)
            return ProcessorResult.ok(
                data={"sink_imports": [], "sink_score": 0, "sink_filter_source": "parse_error"}
            )

        # -- 2. String scan (ASCII + UTF-16LE; only sinks not already in IAT) ------
        str_hits = _scan_strings(file_data, all_named_sinks - iat)

        # -- 3. Opcode scan (Capstone) --------------------------------------------
        opcode_hits = _scan_opcodes(file_data)

        # -- Family scoring -------------------------------------------------------
        all_hits = (all_named_sinks & iat) | str_hits

        family_score = 0
        all_strong_matched: set[str] = set()
        for _fname, (members, pts) in _SINK_FAMILIES.items():
            hit = members & all_hits
            if hit:
                family_score += pts
                all_strong_matched |= hit

        extra_hit = extra_sinks & all_hits
        if extra_hit:
            family_score += 3
            all_strong_matched |= extra_hit

        opcode_score = sum(_OPCODE_VIRTUAL_SINKS[k] for k in opcode_hits)
        all_weak_matched = _WEAK_SINKS & all_hits
        weak_score = len(all_weak_matched)

        score = family_score + opcode_score + weak_score
        matched_names = sorted(all_strong_matched | all_weak_matched | opcode_hits)

        iat_named = all_named_sinks & iat
        source = (
            "pe_scan" if iat_named else
            "string_scan" if str_hits else
            "opcode_scan" if opcode_hits else
            "none"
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
                f"score {score} < {_PASS_THRESHOLD} — no sufficient mapper-primitive evidence",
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
                sorted(all_strong_matched),
                sorted(all_weak_matched),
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
