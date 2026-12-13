"""
index.py — P1: Build corpus/index.csv from all .sys files under corpus/.
Columns: path, sha256, size_bytes, machine_type, imports (semicolon-separated).

Usage:
    python pipeline/index.py [--corpus-dir corpus/sdi_pack] [--out corpus/index.csv]
"""

import argparse
import csv
import hashlib
import pathlib
import struct
import sys

CORPUS_ROOT = pathlib.Path(__file__).parent.parent / "corpus"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_pe(path: pathlib.Path) -> dict | None:
    """
    Minimal PE parser: returns machine_type and import dll list.
    Returns None if the file is not a valid PE or is 32-bit.
    """
    try:
        data = path.read_bytes()
    except OSError:
        return None

    if len(data) < 64:
        return None

    # DOS header
    if data[0:2] != b"MZ":
        return None
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 4 > len(data):
        return None

    # NT signature
    if data[pe_off : pe_off + 4] != b"PE\x00\x00":
        return None

    # COFF header
    machine = struct.unpack_from("<H", data, pe_off + 4)[0]
    if machine != 0x8664:  # IMAGE_FILE_MACHINE_AMD64 only
        return None

    num_sections = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    magic = struct.unpack_from("<H", data, pe_off + 24)[0]
    if magic != 0x20B:  # PE32+ only
        return None

    # Optional header
    opt_off = pe_off + 24
    num_dirs = struct.unpack_from("<I", data, opt_off + 108)[0]
    # Import directory is entry [1]
    if num_dirs < 2:
        return {"machine": "AMD64", "imports": []}

    import_rva = struct.unpack_from("<I", data, opt_off + 120)[0]
    section_off = pe_off + 24 + opt_hdr_size

    def rva_to_offset(rva: int) -> int | None:
        for i in range(num_sections):
            s = section_off + i * 40
            virt_addr = struct.unpack_from("<I", data, s + 12)[0]
            virt_size = struct.unpack_from("<I", data, s + 8)[0]
            raw_off   = struct.unpack_from("<I", data, s + 20)[0]
            raw_size  = struct.unpack_from("<I", data, s + 16)[0]
            if virt_addr <= rva < virt_addr + max(virt_size, raw_size):
                return raw_off + (rva - virt_addr)
        return None

    imports: list[str] = []
    if import_rva:
        ioff = rva_to_offset(import_rva)
        if ioff is not None:
            pos = ioff
            while pos + 20 <= len(data):
                name_rva = struct.unpack_from("<I", data, pos + 12)[0]
                if name_rva == 0:
                    break
                noff = rva_to_offset(name_rva)
                if noff is None:
                    break
                end = data.find(b"\x00", noff)
                dll = data[noff:end].decode("ascii", errors="replace").lower()
                imports.append(dll)
                pos += 20

    return {"machine": "AMD64", "imports": imports}


def index_corpus(corpus_dir: pathlib.Path, out_path: pathlib.Path) -> int:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    count = ok = 0

    with open(out_path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["path", "sha256", "size_bytes", "machine_type", "imports"])

        sys_files = sorted(corpus_dir.rglob("*.sys"))
        total = len(sys_files)
        print(f"[index] Found {total} .sys files in {corpus_dir}")

        for path in sys_files:
            count += 1
            if count % 500 == 0:
                print(f"[index] {count}/{total}…", end="\r", flush=True)

            pe = parse_pe(path)
            if pe is None:
                continue  # skip 32-bit / invalid

            sha = sha256_file(path)
            writer.writerow([
                str(path.relative_to(corpus_dir.parent)),
                sha,
                path.stat().st_size,
                pe["machine"],
                ";".join(pe["imports"]),
            ])
            ok += 1

    print(f"\n[index] Done: {ok}/{total} AMD64 samples indexed -> {out_path}")
    return ok


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus-dir", default=str(CORPUS_ROOT / "sdi_pack"))
    ap.add_argument("--out",        default=str(CORPUS_ROOT / "index.csv"))
    args = ap.parse_args()

    corpus_dir = pathlib.Path(args.corpus_dir)
    if not corpus_dir.exists():
        print(f"[index] Corpus directory not found: {corpus_dir}", file=sys.stderr)
        print("[index] Fetch it first: python pipeline/fetch_corpus.py --sdi-url <URL>")
        sys.exit(1)

    n = index_corpus(corpus_dir, pathlib.Path(args.out))
    if n < 5000:
        print(f"[index] WARNING: Only {n} samples. P1 gate requires >= 5000.")
    sys.exit(0 if n > 0 else 1)


if __name__ == "__main__":
    main()
