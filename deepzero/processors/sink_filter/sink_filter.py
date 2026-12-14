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
# Mapper-primitive sinks
#
# A driver that imports none of these cannot expose an arb-R/W or pool-alloc
# primitive — decompiling it wastes JVM time.
#
# Removal rationale (keep this list tight):
#   memcpy / memmove / Rtl*Memory — imported by virtually every kernel driver
#     for struct copies; not a signal for a mapper primitive
#   IoCreateDevice               — every driver that creates a device uses it;
#     too broad
#   ZwMapViewOfSection           — user-mode section mapping, not a physical-
#     mapping primitive
#
# Blind spots (cannot be caught by import-table scan alone):
#   - Port-I/O (__inbyte, __outbyte, __indword, __outdword): compiler intrinsics
#     → IN/OUT machine instructions. Invisible in the import table. The string
#     scan below does NOT catch these either. Classic sensor / mainboard tools
#     fall through. Extend with a capstone disassembly pass on the .text section
#     checking for opcode 0xE4–0xEF (IN/OUT) if false-negative rate is too high.
# ---------------------------------------------------------------------------
_MAPPER_SINKS: frozenset[str] = frozenset(
    {
        # physical memory R/W (core mapper primitives)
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
        # runtime resolution — the driver fetches the kernel function at load
        # time by name instead of importing it; the name is a string literal
        "MmGetSystemRoutineAddress",
        # I/O port / PCI config (HAL physmap helpers)
        "HalSetBusDataByOffset",
        "HalGetBusDataByOffset",
        "HalTranslateBusAddress",
        # device creation with an IOCTL surface (non-trivial; stricter than IoCreateDevice)
        "IoCreateDeviceSecure",
        # MSR access (sometimes linked as intrinsics from ntoskrnl / hal)
        "__rdmsr",
        "__wrmsr",
    }
)


@dataclass
class SinkFilterConfig:
    # Additional function names to treat as sinks, beyond the built-in set.
    extra_sinks: list[str] = field(default_factory=list)
    # When true, log which sinks were matched.
    log_matches: bool = False
    # dry_run: pass every sample through WITHOUT filtering and log what would
    # have been filtered.  Use this to calibrate the filter against an existing
    # corpus before enabling real filtering.
    #
    # To measure against the 269 failed samples from the repair run:
    #   1. Set dry_run: true in pipeline.yaml under sink_filter config
    #   2. Run: python -m deepzero run -p ... --redo sink_filter corpus\sdi_pack
    #   3. Count log lines containing "[dry_run] WOULD FILTER"
    #   4. Compare vs total to get the real cut rate before promoting
    dry_run: bool = False


def _get_pe_imports(binary_path: Path) -> set[str] | None:
    """Return the set of imported symbol names from the PE's import table.

    Returns None when pefile cannot parse the binary (not an error — the
    caller treats this as 'unknown' and allows the sample through).
    """
    try:
        import pefile  # type: ignore[import]

        pe = pefile.PE(str(binary_path), fast_load=True)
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
        log.debug("pefile could not parse %s: %s", binary_path.name, exc)
        return None


def _scan_strings_for_sinks(binary_path: Path, sinks: frozenset[str]) -> set[str]:
    """Scan raw binary bytes for sink names appearing as string literals.

    Catches drivers that resolve imports at runtime via MmGetSystemRoutineAddress
    or GetProcAddress — the target function name is present as a null-terminated
    ASCII string even though it does not appear in the IAT.

    Fast path: simple substring search, O(file_size × n_sinks).
    Typical kernel driver is < 1 MB; 15 sinks × 1 MB = negligible.
    """
    try:
        data = binary_path.read_bytes()
    except OSError:
        return set()

    matched: set[str] = set()
    for sink in sinks:
        needle = sink.encode("ascii") + b"\x00"
        if needle in data:
            matched.add(sink)
    return matched


class SinkFilter(MapProcessor):
    """Filter samples whose binary contains no known mapper-primitive sinks.

    Checks both the PE import table (for static imports) and the raw binary
    for string literals (for runtime-resolved imports via MmGetSystemRoutineAddress).

    Stage order: loldrivers_filter → sink_filter → decompile (Ghidra)

    Drivers whose PE cannot be parsed are allowed through (safe fail-open default:
    rather have a Ghidra run on a false positive than miss a real target).
    """

    cache_global_keys = ()
    description = (
        "filters drivers with no mapper-primitive sinks in import table or strings "
        "(MmMapIoSpace, HalSetBusDataByOffset, MmGetSystemRoutineAddress, …)"
    )
    version = "1.1"
    Config = SinkFilterConfig

    provides = ("sink_imports",)

    def process(self, ctx: ProcessorContext, entry: ProcessorEntry) -> ProcessorResult:
        sinks: frozenset[str] = _MAPPER_SINKS
        if self.config.extra_sinks:
            sinks = sinks | frozenset(self.config.extra_sinks)

        # -- fast path: pe_ingest / discover may have already extracted dangerous_imports
        discover_data: dict[str, Any] = {}
        for _stage_name, stage_output in entry.history.items():
            if hasattr(stage_output, "data") and "dangerous_imports" in stage_output.data:
                discover_data = stage_output.data
                break

        if discover_data:
            known = {str(s) for s in discover_data.get("dangerous_imports", [])}
            matched = sinks & known
            if matched:
                if self.config.log_matches:
                    log.info("%s: passed (cached imports): %s", entry.filename, matched)
                return ProcessorResult.ok(
                    data={"sink_imports": sorted(matched), "sink_filter_source": "cache"}
                )
            # Cache may be sparse (pe_ingest only tracks sinks it knows about).
            # Fall through to full scan to avoid false negatives.

        # -- full scan: PE import table + raw string scan -----------------------
        binary_path = entry.source_path
        if not binary_path.exists():
            log.warning(
                "%s: source not found at %s — allowing through", entry.filename, binary_path
            )
            return ProcessorResult.ok(data={"sink_imports": [], "sink_filter_source": "not_found"})

        # 1. Import table
        import_hits = _get_pe_imports(binary_path)
        if import_hits is None:
            log.debug("%s: PE parse failed — allowing through (fail-open)", entry.filename)
            return ProcessorResult.ok(
                data={"sink_imports": [], "sink_filter_source": "parse_error"}
            )

        matched_imports = sinks & import_hits

        # 2. String scan (catches MmGetSystemRoutineAddress-based lazy loaders)
        matched_strings = _scan_strings_for_sinks(binary_path, sinks - matched_imports)

        matched = matched_imports | matched_strings
        source = "pe_scan" if matched_imports else ("string_scan" if matched_strings else "none")

        if not matched:
            if self.config.dry_run:
                log.info(
                    "[dry_run] WOULD FILTER %s — no mapper-primitive sinks found",
                    entry.filename,
                )
                return ProcessorResult.ok(
                    data={"sink_imports": [], "sink_filter_source": "dry_run_would_filter"}
                )
            return ProcessorResult.filter(
                "no mapper-primitive sinks in import table or binary strings",
                data={"sink_imports": [], "sink_filter_source": source},
            )

        if self.config.log_matches or self.config.dry_run:
            log.info(
                "%s%s: matched sinks via %s: %s",
                "[dry_run] " if self.config.dry_run else "",
                entry.filename,
                source,
                sorted(matched),
            )

        return ProcessorResult.ok(
            data={"sink_imports": sorted(matched), "sink_filter_source": source}
        )
