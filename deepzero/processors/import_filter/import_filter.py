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

log = logging.getLogger("deepzero.processor.import_filter")

# Imports that indicate a driver may expose a mapper primitive.
# A driver without any of these cannot perform arbitrary R/W or pool alloc —
# ruling it out before Ghidra saves the most expensive stage's time.
_MAPPER_SINKS: frozenset[str] = frozenset(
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
        # copy primitives (broad, but required for any write-to-kernel primitive)
        "memcpy",
        "memmove",
        "RtlCopyMemory",
        "RtlMoveMemory",
        "RtlFillMemory",
        # I/O port / PCI config
        "HalSetBusDataByOffset",
        "HalGetBusDataByOffset",
        # device creation (required to expose an IOCTL surface)
        "IoCreateDevice",
        "IoCreateDeviceSecure",
        # MSR access (sometimes linked as intrinsics from ntoskrnl / hal)
        "__rdmsr",
        "__wrmsr",
        # additional common physical-mapping helpers
        "ZwMapViewOfSection",
        "MmProbeAndLockPages",
    }
)


@dataclass
class ImportFilterConfig:
    # additional function names to treat as sinks, beyond the built-in set
    extra_sinks: list[str] = field(default_factory=list)
    # when true, log which sinks were matched (verbose; off by default)
    log_matches: bool = False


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


class ImportFilter(MapProcessor):
    """Filter samples whose import table contains no known mapper-primitive sinks.

    Runs after kernel_filter (structural check) and before the Ghidra decompile
    stage (expensive).  A driver that imports none of the target functions cannot
    expose an arbitrary read/write primitive — decompiling it wastes JVM time.

    Drivers whose PE cannot be parsed are allowed through (safe default).
    """

    cache_global_keys = ()
    description = (
        "filters drivers whose import table contains no mapper-primitive sinks "
        "(MmMapIoSpace, memcpy, HalSetBusDataByOffset, …)"
    )
    version = "1.0"
    Config = ImportFilterConfig

    provides = ("sink_imports",)

    def process(self, ctx: ProcessorContext, entry: ProcessorEntry) -> ProcessorResult:
        sinks = set(_MAPPER_SINKS)
        if self.config.extra_sinks:
            sinks.update(self.config.extra_sinks)

        # -- fast path: pe_ingest may have already extracted dangerous_imports ----
        discover_data: dict[str, Any] = {}
        for stage_name, stage_output in entry.history.items():
            if hasattr(stage_output, "data") and "dangerous_imports" in stage_output.data:
                discover_data = stage_output.data
                break

        if discover_data:
            known = {str(s) for s in discover_data.get("dangerous_imports", [])}
            matched = sinks & known
            if matched:
                if self.config.log_matches:
                    log.info("%s: passed via cached imports %s", entry.filename, matched)
                return ProcessorResult.ok(
                    data={"sink_imports": sorted(matched), "sink_filter_source": "cache"}
                )
            # cached data present but no match — allow through only if cache is sparse
            # (pe_ingest may not list every import, only 'dangerous' ones it knows about)
            # fall through to full PE scan to avoid false negatives

        # -- full PE scan --------------------------------------------------------
        binary_path = entry.source_path
        if not binary_path.exists():
            log.warning("%s: source not found at %s — allowing through", entry.filename, binary_path)
            return ProcessorResult.ok(data={"sink_imports": [], "sink_filter_source": "not_found"})

        imports = _get_pe_imports(binary_path)
        if imports is None:
            # parse error — allow through (safe default: rather have a false positive
            # than miss a genuinely dangerous driver)
            log.debug("%s: PE parse failed — allowing through", entry.filename)
            return ProcessorResult.ok(data={"sink_imports": [], "sink_filter_source": "parse_error"})

        matched = sinks & imports
        if not matched:
            return ProcessorResult.filter(
                "no mapper-primitive sinks in import table",
                data={"sink_imports": [], "sink_filter_source": "pe_scan"},
            )

        if self.config.log_matches:
            log.info("%s: matched sinks %s", entry.filename, sorted(matched))

        return ProcessorResult.ok(
            data={"sink_imports": sorted(matched), "sink_filter_source": "pe_scan"}
        )
