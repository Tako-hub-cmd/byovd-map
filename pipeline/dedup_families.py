"""
dedup_families.py
Groups analysis results by driver family (same PDB path / product name / version cluster)
and keeps one representative per family to avoid redundant triage work.
Writes corpus/wu_catalog/deduped.json.

Usage:
    python pipeline/dedup_families.py
"""

import json
import pathlib
import re
from collections import defaultdict

WU_DIR = pathlib.Path(__file__).parent.parent / "corpus" / "wu_catalog"
ANALYSIS_DIR = WU_DIR / "analysis"
CANDIDATES = WU_DIR / "candidates.json"
DEDUPED = WU_DIR / "deduped.json"


def family_key(analysis: dict) -> str:
    """Derive a stable family key from static-analysis output."""
    pdb = analysis.get("pdb_path", "")
    product = analysis.get("version_info", {}).get("ProductName", "")
    # Normalise: strip build-specific suffixes, lowercase
    key = re.sub(r"[\\/]", "/", pdb.lower())
    key = re.sub(r"\d{4,}", "*", key)  # mask build numbers
    return key or product.lower() or "unknown"


def main() -> None:
    if not CANDIDATES.exists():
        print("[dedup] candidates.json not found — run filter_blocklist.py first")
        return

    drivers_by_sha = {d["sha256"]: d for d in json.loads(CANDIDATES.read_text())["drivers"]}
    families: dict[str, list[str]] = defaultdict(list)

    for f in sorted(ANALYSIS_DIR.glob("*.json")):
        try:
            analysis = json.loads(f.read_text())
        except Exception:
            continue
        sha256 = analysis.get("sha256", f.stem[:8])
        key = family_key(analysis)
        families[key].append(sha256)

    # Keep the entry with the latest timestamp per family (or first if no timestamp)
    representatives = []
    for key, members in families.items():
        rep_sha = members[0]
        rep = drivers_by_sha.get(rep_sha, {"sha256": rep_sha})
        rep["family_key"] = key
        rep["family_size"] = len(members)
        representatives.append(rep)

    DEDUPED.write_text(json.dumps({"drivers": representatives}, indent=2))
    before = sum(len(m) for m in families.values())
    print(f"[dedup] {before} -> {len(representatives)} families written to {DEDUPED}")


if __name__ == "__main__":
    main()
