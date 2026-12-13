"""
run_deepzero.py
Runs static analysis (DeepZero or equivalent) over candidate drivers.
Reads corpus/wu_catalog/candidates.json, writes per-driver JSON results
to corpus/wu_catalog/analysis/<sha256>.json.

Usage:
    python pipeline/run_deepzero.py --tool <path-to-deepzero-or-similar> [--workers 4]
"""

import argparse
import json
import pathlib
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

CORPUS_ROOT = pathlib.Path(__file__).parent.parent / "corpus"
WU_DIR = CORPUS_ROOT / "wu_catalog"
SDI_DIR = CORPUS_ROOT / "sdi_pack"
CANDIDATES = WU_DIR / "candidates.json"
ANALYSIS_DIR = WU_DIR / "analysis"


def analyse_driver(tool: str, driver: dict) -> dict:
    sha256 = driver.get("sha256", "")
    path = SDI_DIR / driver.get("filename", "")
    out_file = ANALYSIS_DIR / f"{sha256[:8]}.json"

    if out_file.exists():
        return {"sha256": sha256, "status": "cached", "output": out_file}

    if not path.exists():
        return {"sha256": sha256, "status": "missing", "error": str(path)}

    try:
        result = subprocess.run(
            [tool, "--json", str(path)],
            capture_output=True, text=True, timeout=120
        )
        out_file.write_text(result.stdout)
        return {"sha256": sha256, "status": "ok", "output": out_file}
    except subprocess.TimeoutExpired:
        return {"sha256": sha256, "status": "timeout"}
    except Exception as e:
        return {"sha256": sha256, "status": "error", "error": str(e)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", required=True, help="Path to analysis tool binary")
    ap.add_argument("--workers", type=int, default=4)
    args = ap.parse_args()

    if not CANDIDATES.exists():
        print(f"[run] candidates.json not found: {CANDIDATES}", file=sys.stderr)
        sys.exit(1)

    ANALYSIS_DIR.mkdir(parents=True, exist_ok=True)
    drivers = json.loads(CANDIDATES.read_text()).get("drivers", [])
    print(f"[run] Analysing {len(drivers)} drivers with {args.workers} workers…")

    ok = timeout = error = cached = 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {ex.submit(analyse_driver, args.tool, d): d for d in drivers}
        for fut in as_completed(futures):
            r = fut.result()
            match r["status"]:
                case "ok":     ok += 1
                case "cached": cached += 1
                case "timeout": timeout += 1
                case _:        error += 1

    print(f"[run] Done — ok={ok} cached={cached} timeout={timeout} error={error}")


if __name__ == "__main__":
    main()
