"""Load P3 static-analysis results into db/drivers.sqlite."""
import json
import pathlib
import sqlite3
import sys

ANALYSIS_DIR = pathlib.Path("corpus/wu_catalog/analysis")
CANDIDATES = pathlib.Path("corpus/wu_catalog/candidates.json")
DB = pathlib.Path("db/drivers.sqlite")


def primitive_summary(primitives: dict) -> tuple[str, int]:
    present = [k for k, v in primitives.items() if v.get("verdict") == "PRESENT"]
    # DB primitive column expects JSON
    return json.dumps(sorted(present)), len(present)


def main() -> None:
    conn = sqlite3.connect(DB)
    cur = conn.cursor()

    cands = json.loads(CANDIDATES.read_bytes()).get("drivers", [])
    cand_map = {d["sha256"].lower(): d for d in cands}

    inserted = updated = skipped = 0
    for f in sorted(ANALYSIS_DIR.glob("*.json")):
        data = json.loads(f.read_bytes())
        sha256 = data.get("sha256", "").lower()
        if not sha256:
            continue

        prims, prim_count = primitive_summary(data.get("primitives", {}))
        ioctls = data.get("ioctls", [])
        devices = data.get("device_names", [])
        filename = cand_map.get(sha256, {}).get("path", "")
        family = pathlib.Path(filename).stem if filename else sha256[:8]

        cur.execute("SELECT id FROM driver WHERE sha256=?", (sha256,))
        row = cur.fetchone()
        if row:
            cur.execute("""
                UPDATE driver SET primitive=?, ioctl_count=?, device_name=?, updated=CURRENT_TIMESTAMP
                WHERE sha256=?
            """, (prims, len(ioctls), json.dumps(devices), sha256))
            updated += 1
        else:
            cur.execute("""
                INSERT INTO driver (sha256, family, filename, primitive, ioctl_count, device_name)
                VALUES (?,?,?,?,?,?)
            """, (sha256, family, filename, prims, len(ioctls), json.dumps(devices)))
            inserted += 1

    conn.commit()
    conn.close()
    print(f"[db] inserted={inserted} updated={updated} skipped={skipped}")

    # Summary query
    conn2 = sqlite3.connect(DB)
    cur2 = conn2.cursor()
    cur2.execute("SELECT COUNT(*) FROM driver")
    total = cur2.fetchone()[0]
    cur2.execute("SELECT COUNT(*) FROM driver WHERE ioctl_count > 0")
    with_ioctl = cur2.fetchone()[0]
    cur2.execute("SELECT COUNT(*) FROM driver WHERE primitive != ''")
    with_prims = cur2.fetchone()[0]
    conn2.close()
    print(f"[db] total={total} with_ioctls={with_ioctl} with_primitives={with_prims}")


if __name__ == "__main__":
    main()
