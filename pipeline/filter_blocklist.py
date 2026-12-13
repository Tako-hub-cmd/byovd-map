"""
filter_blocklist.py
Removes drivers already present in known BYOVD/LOLDrivers/Microsoft blocklists.
Input:  corpus/wu_catalog/manifest.json
Output: corpus/wu_catalog/candidates.json  (surviving entries)

Usage:
    python pipeline/filter_blocklist.py [--loldrivers-json <path>] [--msft-blocklist <path>]
"""

import argparse
import json
import pathlib
import sys

CORPUS_ROOT = pathlib.Path(__file__).parent.parent / "corpus"
WU_DIR = CORPUS_ROOT / "wu_catalog"
MANIFEST = WU_DIR / "manifest.json"
CANDIDATES = WU_DIR / "candidates.json"


def load_loldrivers_hashes(path: str) -> set[str]:
    """Parse a loldrivers-style JSON (list of objects with KnownVulnerableSamples)."""
    hashes: set[str] = set()
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    for entry in data:
        for sample in entry.get("KnownVulnerableSamples", []):
            for field in ("SHA256", "SHA1", "MD5"):
                val = sample.get(field, "")
                if val:
                    hashes.add(val.lower())
    return hashes


def load_msft_blocklist_hashes(path: str) -> set[str]:
    """Parse a flat-text SHA256 list (one hash per line, '#' comments)."""
    hashes: set[str] = set()
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                hashes.add(line.lower())
    return hashes


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--loldrivers-json", default="")
    ap.add_argument("--msft-blocklist", default="")
    args = ap.parse_args()

    if not MANIFEST.exists():
        print(f"[filter] manifest not found: {MANIFEST}", file=sys.stderr)
        sys.exit(1)

    manifest = json.loads(MANIFEST.read_bytes())
    drivers = manifest.get("drivers", [])

    blocklist: set[str] = set()
    if args.loldrivers_json:
        blocklist |= load_loldrivers_hashes(args.loldrivers_json)
        print(f"[filter] LOLDrivers hashes loaded: {len(blocklist)}")
    if args.msft_blocklist:
        msft = load_msft_blocklist_hashes(args.msft_blocklist)
        blocklist |= msft
        print(f"[filter] MSFT blocklist hashes loaded: {len(msft)}")

    before = len(drivers)
    survivors = [
        d for d in drivers
        if d.get("sha256", "").lower() not in blocklist
        and d.get("sha1", "").lower() not in blocklist
    ]
    print(f"[filter] {before} -> {len(survivors)} drivers after blocklist filter")

    CANDIDATES.write_text(json.dumps({"drivers": survivors}, indent=2))
    print(f"[filter] Candidates written: {CANDIDATES}")


if __name__ == "__main__":
    main()
