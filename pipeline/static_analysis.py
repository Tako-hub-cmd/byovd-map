"""
static_analysis.py — IOCTL primitive detector for Windows kernel drivers.
Replaces the fictional "deepzero" tool. Uses pefile + capstone disassembly.

Output JSON schema (per driver):
{
  "sha256": "...",
  "primitives": {
    "arb_read":   {"verdict": "PRESENT|ABSENT|UNKNOWN", "evidence": [...], "ioctls": [...]},
    "arb_write":  {...},
    "phys_rw":    {...},
    "execute":    {...},
    "alloc_map":  {...}
  },
  "ioctls":    [...],  // all detected IOCTL codes (uint32 hex)
  "device_names": [...],
  "errors": [...]
}

Usage:
    python pipeline/static_analysis.py <driver.sys> [--json]
    python pipeline/static_analysis.py --batch corpus/index.csv --workers 4
"""

import argparse
import hashlib
import json
import pathlib
import struct
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple

try:
    import pefile
except ImportError:
    sys.exit("[static_analysis] pip install pefile")

try:
    import capstone
    CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    CS.detail = True
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


# ----------------------------------------------------------------
# IOCTL code detection heuristics
# ----------------------------------------------------------------
# Windows IOCTL: DeviceType(16) | Access(2) | Function(12) | Method(2)
# Valid range: 0x00000000 – 0xFFFFFFFF but realistically 0x00_0000 – 0x9F_3FFF
# for custom drivers (DeviceType 0x0001–0x9FFF).

def looks_like_ioctl(val: int) -> bool:
    # Windows CTL_CODE: bits[31:16]=DeviceType, bits[15:14]=Access, bits[13:2]=Function, bits[1:0]=Method
    # Valid custom DeviceType: 0x8000–0xFFFF (3rd-party); kernel-defined: 0x0001–0x7FFF
    # Custom function codes: >= 0x800 for user-defined, 0x000–0x7FF for MS-defined
    # We accept any driver-defined IOCTL: DeviceType 1–0xFFFF, Function 0–0xFFF
    # Only exclude values with DeviceType=0 (invalid) or exact 0x00000000
    if val == 0 or val > 0xFFFFFFFF:
        return False
    device_type = (val >> 16) & 0xFFFF
    function = (val >> 2) & 0xFFF
    if device_type == 0:
        return False
    # Heuristic: third-party driver codes have DeviceType>=0x8000, or custom function>=0x800
    return device_type >= 0x8000 or (device_type >= 0x0001 and function >= 0x800)


# Signatures that suggest a primitive class (searched in imported names and strings)
PRIMITIVE_SIGS = {
    "arb_read": [
        "MmMapIoSpace", "ZwReadVirtualMemory", "MmCopyMemory",
        "IoReadDmaCounter", "RtlCopyMemory",
    ],
    "arb_write": [
        "MmMapIoSpace", "ZwWriteVirtualMemory", "MmCopyMemory",
        "MmMapIoSpaceEx",
    ],
    "phys_rw": [
        "MmMapIoSpace", "MmMapIoSpaceEx", "MmGetPhysicalAddress",
        "MmUnmapIoSpace", "ZwOpenSection", "\\Device\\PhysicalMemory",
    ],
    "execute": [
        "ZwSetSystemInformation", "NtCreateThreadEx", "PsCreateSystemThread",
        "ExAllocatePoolWithTag",
    ],
    "alloc_map": [
        "ExAllocatePool", "ExAllocatePoolWithTag", "ZwAllocateVirtualMemory",
        "MmAllocateContiguousMemory",
    ],
}


class AnalysisResult(NamedTuple):
    sha256: str
    primitives: dict
    ioctls: list
    device_names: list
    errors: list


def _extract_strings(data: bytes, min_len: int = 6) -> list[str]:
    """Extract printable ASCII and wide strings from raw bytes."""
    results = []
    i = 0
    n = len(data)
    while i < n:
        # ASCII run
        j = i
        while j < n and 0x20 <= data[j] < 0x7F:
            j += 1
        if j - i >= min_len:
            results.append(data[i:j].decode("ascii", errors="ignore"))
        # Wide run (UTF-16LE)
        j2 = i
        while j2 + 1 < n and 0x20 <= data[j2] < 0x7F and data[j2+1] == 0:
            j2 += 2
        wide_len = (j2 - i) // 2
        if wide_len >= min_len:
            try:
                results.append(data[i:j2].decode("utf-16-le"))
            except Exception:
                pass
        i += 1
    return results


def analyze_driver(path: pathlib.Path) -> AnalysisResult:
    sha256 = hashlib.sha256(path.read_bytes()).hexdigest()
    errors = []
    ioctls: list[int] = []
    device_names: list[str] = []
    hit_imports: dict[str, list[str]] = {k: [] for k in PRIMITIVE_SIGS}

    try:
        pe = pefile.PE(str(path), fast_load=False)
    except Exception as e:
        return AnalysisResult(sha256, {k: {"verdict": "UNKNOWN", "evidence": [], "ioctls": []} for k in PRIMITIVE_SIGS},
                              ioctls, device_names, [str(e)])

    # Collect imported names
    imported: set[str] = set()
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for imp in pe.DIRECTORY_ENTRY_IMPORT:
            for sym in imp.imports:
                if sym.name:
                    name = sym.name.decode("ascii", errors="ignore")
                    imported.add(name)

    # Match imports against primitive signatures
    for prim, sigs in PRIMITIVE_SIGS.items():
        for sig in sigs:
            if any(sig in imp for imp in imported):
                hit_imports[prim].append(sig)

    # Extract strings from entire image
    raw_data = path.read_bytes()
    strings = _extract_strings(raw_data)

    # Find device names
    for s in strings:
        if "\\Device\\" in s or "\\DosDevices\\" in s:
            device_names.append(s)

    # Scan strings for more primitive evidence
    for prim, sigs in PRIMITIVE_SIGS.items():
        for sig in sigs:
            for s in strings:
                if sig in s and s not in hit_imports[prim]:
                    hit_imports[prim].append(f"string:{s[:80]}")

    # Disassemble code sections for IOCTL codes and switch patterns
    if HAS_CAPSTONE and hasattr(pe, "sections"):
        for section in pe.sections:
            if not (section.Characteristics & 0x20000020):  # IMAGE_SCN_CNT_CODE
                continue
            code = section.get_data()
            base = pe.OPTIONAL_HEADER.ImageBase + section.VirtualAddress
            try:
                for insn in CS.disasm(code, base):
                    # cmp reg, <imm32> pattern — IOCTL comparisons
                    if insn.mnemonic in ("cmp", "sub") and insn.op_str:
                        ops = insn.op_str.split(", ")
                        if len(ops) == 2:
                            try:
                                val = int(ops[1], 16) if ops[1].startswith("0x") else int(ops[1])
                                if looks_like_ioctl(val) and val not in ioctls:
                                    ioctls.append(val)
                            except ValueError:
                                pass
                    # mov eax/ecx/edx, <imm32> before DeviceIoControl
                    if insn.mnemonic == "mov" and insn.op_str:
                        ops = insn.op_str.split(", ")
                        if len(ops) == 2 and ops[0] in ("eax", "ecx", "edx", "r8d", "r9d"):
                            try:
                                val = int(ops[1], 16) if ops[1].startswith("0x") else int(ops[1])
                                if looks_like_ioctl(val) and val not in ioctls:
                                    ioctls.append(val)
                            except ValueError:
                                pass
            except Exception as e:
                errors.append(f"disasm:{section.Name.rstrip(b'\\x00')}: {e}")

    pe.close()

    # Build primitive verdicts
    primitives = {}
    for prim, hits in hit_imports.items():
        evidence = list(dict.fromkeys(hits))[:10]  # dedup, cap
        verdict = "PRESENT" if evidence else "ABSENT"
        primitives[prim] = {
            "verdict": verdict,
            "evidence": evidence,
            "ioctls": [hex(c) for c in ioctls],
        }

    ioctls_hex = [hex(c) for c in sorted(set(ioctls))]
    return AnalysisResult(sha256, primitives, ioctls_hex, list(set(device_names)), errors)


def _run_one(path_str: str) -> dict:
    p = pathlib.Path(path_str)
    r = analyze_driver(p)
    return {
        "sha256": r.sha256,
        "file": str(p),
        "primitives": r.primitives,
        "ioctls": r.ioctls,
        "device_names": r.device_names,
        "errors": r.errors,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("driver", nargs="?", help="Single .sys path")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--batch", metavar="CSV", help="corpus/index.csv")
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out-dir", default="corpus/wu_catalog/analysis")
    args = ap.parse_args()

    if args.batch:
        import csv
        out = pathlib.Path(args.out_dir)
        out.mkdir(parents=True, exist_ok=True)
        rows = []
        with open(args.batch, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                rows.append(row["path"])

        def process(p):
            result = _run_one(p)
            sha8 = result["sha256"][:8]
            (out / f"{sha8}.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
            return result

        with ThreadPoolExecutor(max_workers=args.workers) as ex:
            done = 0
            for _ in ex.map(process, rows):
                done += 1
                if done % 100 == 0:
                    print(f"[static_analysis] {done}/{len(rows)}", end="\r", flush=True)
        print(f"\n[static_analysis] Done: {done}/{len(rows)} -> {out}")

    elif args.driver:
        result = _run_one(args.driver)
        if args.json:
            print(json.dumps(result, indent=2))
        else:
            print(f"SHA256: {result['sha256']}")
            print(f"IOCTLs: {result['ioctls']}")
            print(f"Devices: {result['device_names']}")
            for prim, v in result["primitives"].items():
                print(f"  {prim:12s}: {v['verdict']:8s}  {v['evidence'][:3]}")
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
