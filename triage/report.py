"""
report.py
Generates a Markdown finding report and inserts a row into db/drivers.sqlite.

Usage:
    python triage/report.py --sha8 <first8> --name <driver_name> \
        --assessment <path.json> --review <path.json>
"""

import argparse
import json
import pathlib
import sqlite3
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).parent.parent
DB = ROOT / "db" / "drivers.sqlite"
FINDINGS = ROOT / "findings"

SCHEMA = """
CREATE TABLE IF NOT EXISTS drivers (
    sha8        TEXT PRIMARY KEY,
    sha256      TEXT,
    name        TEXT,
    verdict     TEXT,
    confidence  TEXT,
    primitives  TEXT,   -- JSON
    reviewed_at TEXT
);
"""

README_TEMPLATE = """\
# {name} ({sha8})

**Verdict**: {verdict}  **Confidence**: {confidence}
**Reviewed**: {reviewed_at}

## Primitives

| Primitive | Status | Evidence |
|-----------|--------|----------|
{primitive_rows}

## Blockers
{blockers}

## Methodology
See `METHODOLOGY.md` for reproduction steps and tool commands.

## Evidence
See `evidence/` for static-analysis JSON, disassembly excerpts, and VM screenshots.
"""


def primitive_rows(primitives: dict) -> str:
    rows = []
    for name, info in primitives.items():
        rows.append(f"| {name} | {info['status']} | {info.get('evidence', '')} |")
    return "\n".join(rows)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sha8", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--sha256", default="")
    ap.add_argument("--assessment", required=True)
    ap.add_argument("--review", required=True)
    args = ap.parse_args()

    assessment = json.loads(pathlib.Path(args.assessment).read_text())
    review = json.loads(pathlib.Path(args.review).read_text())

    verdict = review.get("revised_verdict", assessment.get("verdict", "UNKNOWN"))
    if verdict == "UNCHANGED":
        verdict = assessment.get("verdict", "UNKNOWN")
    confidence = review.get("confidence", "LOW")
    primitives = assessment.get("primitives", {})
    blockers = review.get("blockers_summary", "None")
    reviewed_at = datetime.now(timezone.utc).isoformat()

    # Write finding directory
    slug = f"{args.sha8}-{args.name.lower().replace(' ', '_')}"
    finding_dir = FINDINGS / slug
    (finding_dir / "poc").mkdir(parents=True, exist_ok=True)
    (finding_dir / "evidence").mkdir(parents=True, exist_ok=True)

    readme = README_TEMPLATE.format(
        name=args.name,
        sha8=args.sha8,
        verdict=verdict,
        confidence=confidence,
        reviewed_at=reviewed_at,
        primitive_rows=primitive_rows(primitives),
        blockers=blockers,
    )
    (finding_dir / "README.md").write_text(readme)
    (finding_dir / "METHODOLOGY.md").write_text(
        "# Methodology\n\n<!-- Fill in: tool versions, commands run, IOCTL codes tested -->\n"
    )

    # DB insert
    DB.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(DB)
    con.execute(SCHEMA)
    con.execute(
        "INSERT OR REPLACE INTO drivers VALUES (?,?,?,?,?,?,?)",
        (args.sha8, args.sha256, args.name, verdict, confidence,
         json.dumps(primitives), reviewed_at),
    )
    con.commit()
    con.close()

    print(f"[report] Finding written: {finding_dir / 'README.md'}")
    print(f"[report] DB updated: {DB}")


if __name__ == "__main__":
    main()
