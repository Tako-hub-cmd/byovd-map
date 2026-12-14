"""
run_deepzero.py — Static analysis runner for candidate drivers.

Formerly called "run_deepzero"; now delegates to static_analysis.py which
uses pefile + capstone (no external binary required).

Reads  corpus/wu_catalog/candidates.json
Writes corpus/wu_catalog/analysis/<sha8>.json per driver

Usage:
    python pipeline/run_deepzero.py [--workers 4]

P3 gate: at least one driver with >= 2 primitive classes PRESENT.
"""

import json
import pathlib
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

# Import static_analysis from same package directory
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from static_analysis import analyze_driver

CORPUS_ROOT = pathlib.Path(__file__).parent.parent / "corpus"
WU_DIR = CORPUS_ROOT / "wu_catalog"
SDI_DIR = CORPUS_ROOT / "sdi_pack"
CANDIDATES = WU_DIR / "candidates.json"
ANALYSIS_DIR = WU_DIR / "analysis"


def _process(driver: dict) -> dict:
    sha256 = driver.get("sha256", "")
    filename = driver.get("filename", driver.get("path", ""))
    path = pathlib.Path(filename) if pathlib.Path(filename).is_absolute() else CORPUS_ROOT / filename
    out_file = ANALYSIS_DIR / f"{sha256[:8]}.json"

    if out_file.exists():
        # Don't serve a stale file_missing result — the file may have appeared
        cached = json.loads(out_file.read_text())
        if cached.get("error") == "file_missing":
            out_file.unlink()
        else:
            return {"sha256": sha256, "status": "cached"}

    if not path.exists():
        # Do NOT cache a file_missing result: the file may appear on a later run
        return {"sha256": sha256, "status": "missing", "path": str(path)}

    result = analyze_driver(path)
    payload = {
        "sha256": result.sha256,
        "primitives": result.primitives,
        "ioctls": result.ioctls,
        "device_names": result.device_names,
        "errors": result.errors,
    }
    out_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    n_present = sum(1 for v in result.primitives.values() if v["verdict"] == "PRESENT")
    return {"sha256": sha256, "status": "ok", "primitives_present": n_present}


def main() -> None:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()

    if not CANDIDATES.exists():
        print(f"[run_deepzero] candidates.json not found: {CANDIDATES}", file=sys.stderr)
        print("[run_deepzero] Run pipeline/filter_blocklist.py first.")
        sys.exit(1)

    ANALYSIS_DIR.mkdir(parents=True, exist_ok=True)
    drivers = json.loads(CANDIDATES.read_bytes()).get("drivers", [])
    print(f"[run_deepzero] Analysing {len(drivers)} drivers with {args.workers} workers…")

    ok = timeout_err = error = cached = viable = 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {ex.submit(_process, d): d for d in drivers}
        for fut in as_completed(futures):
            r = fut.result()
            s = r["status"]
            if s == "ok":
                ok += 1
                if r.get("primitives_present", 0) >= 2:
                    viable += 1
            elif s == "cached":
                cached += 1
            else:
                error += 1

    print(f"[run_deepzero] ok={ok} cached={cached} error={error}")
    print(f"[run_deepzero] P3 gate: {viable} drivers with >=2 primitive classes (need >=1)")
    if viable < 1:
        print("[run_deepzero] Gate NOT met — broaden corpus or lower threshold and retry.")
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
