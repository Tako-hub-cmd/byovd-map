"""
init.py — Initialize (or migrate) db/drivers.sqlite.
Run once before the pipeline. Safe to re-run (idempotent).

Fixed vs. original schema:
  - CHECK constraints on all enum/bool fields (silent wrong-data bugs)
  - cannot_load_reason TEXT to explain the gate rejection
  - primitive stored as JSON (validated by json_valid())
  - primitive_bounds TEXT for the specific IOCTL offsets / size limits
  - updated TEXT trigger so rows never go stale silently
  - Indexes on verdict, family, revoked for fast pipeline queries
  - sha256 length enforced (64 hex chars)
"""

import sqlite3
import pathlib

DB = pathlib.Path(__file__).parent / "drivers.sqlite"

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS driver (
    id                 INTEGER PRIMARY KEY,
    sha256             TEXT    UNIQUE NOT NULL
                               CHECK(length(sha256) = 64 AND
                                     sha256 GLOB '*[^0-9a-fA-F]*' = 0),
    family             TEXT    NOT NULL,
    filename           TEXT,
    signer             TEXT,
    cert_not_after     TEXT,

    -- Boolean fields: 0/1 only
    revoked            INT     NOT NULL DEFAULT 0  CHECK(revoked      IN (0,1)),
    whql               INT     NOT NULL DEFAULT 0  CHECK(whql         IN (0,1)),
    attestation        INT     NOT NULL DEFAULT 0  CHECK(attestation  IN (0,1)),
    wdac_blocklist     INT     NOT NULL DEFAULT 0  CHECK(wdac_blocklist  IN (0,1)),
    wdac_crosscert     INT     NOT NULL DEFAULT 0  CHECK(wdac_crosscert  IN (0,1)),
    hvci_ok            INT     NOT NULL DEFAULT 0  CHECK(hvci_ok      IN (0,1)),

    -- Mapper primitive data (JSON: {"arb_read":{...}, ...})
    primitive          TEXT    CHECK(primitive IS NULL OR json_valid(primitive)),
    primitive_bounds   TEXT,   -- human-readable bounds/IOCTL details
    bounded            INT     CHECK(bounded IS NULL OR bounded IN (0,1)),

    -- Device reachability
    reachability       TEXT    CHECK(reachability IS NULL OR
                                    reachability IN ('unprivileged','admin','system','unknown')),
    sddl               TEXT,
    device_name        TEXT,
    symlink            TEXT,
    ioctl_count        INT     CHECK(ioctl_count IS NULL OR ioctl_count >= 0),

    -- Verdict
    verdict            TEXT    NOT NULL DEFAULT 'untriaged'
                               CHECK(verdict IN (
                                   'untriaged',
                                   'candidate',
                                   'confirmed',
                                   'false_positive',
                                   'cannot_load',
                                   'hardware_gated',
                                   'not_mapper_capable'
                               )),
    cannot_load_reason TEXT,   -- populated when verdict = 'cannot_load'

    evidence_path      TEXT,
    created            TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated            TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Keep `updated` in sync automatically
CREATE TRIGGER IF NOT EXISTS driver_updated
    AFTER UPDATE ON driver
    FOR EACH ROW
    BEGIN
        UPDATE driver SET updated = CURRENT_TIMESTAMP WHERE id = NEW.id;
    END;

-- Pipeline query indexes
CREATE INDEX IF NOT EXISTS idx_driver_verdict  ON driver(verdict);
CREATE INDEX IF NOT EXISTS idx_driver_family   ON driver(family);
CREATE INDEX IF NOT EXISTS idx_driver_revoked  ON driver(revoked);
CREATE INDEX IF NOT EXISTS idx_driver_created  ON driver(created);
"""

def init() -> None:
    con = sqlite3.connect(DB)
    con.executescript(SCHEMA)
    con.commit()
    con.close()
    print(f"[db] Initialized: {DB}")

if __name__ == "__main__":
    init()
