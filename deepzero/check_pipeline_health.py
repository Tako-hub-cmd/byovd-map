#!/usr/bin/env python3
"""
Stage health gate for the DeepZero pipeline.

Usage:
    python deepzero/check_pipeline_health.py --work-dir <path> --stage decompile

Exits 0 if success_rate >= min_success_rate (default 0.9).
Exits 1 (hard abort) if success_rate < threshold or no samples found.

Run this after a pipeline run as a diagnostic gate:
    python deepzero/check_pipeline_health.py ^
        --work-dir deepzero/work/byovd-loldrivers/sdi_pack-* ^
        --stage decompile

Rate = completed / (completed + failed).  Skipped samples (cached hit, no
upstream output yet, or --redo not applicable) are reported separately and
do NOT affect the rate -- a run where all samples were cached reads 100 %,
not 0 %.
"""

import argparse
import json
import sys
from pathlib import Path


# Statuses that mean "not attempted this run" — do NOT count against the rate.
# Everything else except "completed" is treated as failed so that unknown
# engine error strings (e.g. "error", "timeout", "crash") are never silently
# swallowed into the skipped bucket, making the gate unfalsifiable.
_BENIGN_STATUSES = {"skipped", "cached", "pending", "queued", ""}


def check_stage_health(work_dir: Path, stage: str, min_rate: float) -> None:
    samples_dir = work_dir / "samples"
    if not samples_dir.exists():
        print(f"ERROR: samples directory not found: {samples_dir}", file=sys.stderr)
        sys.exit(1)

    corpus_total = 0
    total = 0
    succeeded = 0
    failed = 0
    skipped = 0

    for state_path in sorted(samples_dir.glob("*/state.json")):
        corpus_total += 1
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue

        history = state.get("history", {})
        stage_record = history.get(stage)
        if stage_record is None:
            # Stage never ran — filtered upstream (loldrivers_filter, sink_filter, …)
            continue

        total += 1
        status = stage_record.get("status", "")
        sample_id = state_path.parent.name
        if status == "completed":
            succeeded += 1
        elif status in _BENIGN_STATUSES:
            skipped += 1
        else:
            # Whitelist above is exhaustive for benign states; anything else is
            # a failure, even if the engine uses an unexpected string.
            failed += 1
            err = stage_record.get("error") or ""
            print(f"  FAIL {sample_id}: status={status!r} {err[:120]}")

    upstream_filtered = corpus_total - total
    attempted = succeeded + failed  # skipped samples are not attempted
    print(
        f"Corpus: {corpus_total} total, "
        f"{upstream_filtered} filtered upstream (loldrivers/sink_filter), "
        f"{total} reached '{stage}'"
    )
    print(
        f"Stage '{stage}': {succeeded} completed, {failed} failed, "
        f"{skipped} skipped (cached/not attempted this run)"
    )

    if attempted == 0:
        if skipped > 0:
            # All samples were cached or not applicable — not a failure.
            print(f"NOTE: 0 samples attempted in this run (all {skipped} skipped).")
            print(f"      Re-run without --redo to get a meaningful rate, or inspect")
            print(f"      state.json history to confirm prior completed status.")
            sys.exit(0)
        print(f"WARNING: stage '{stage}' has no recorded samples in {work_dir}")
        sys.exit(1)

    rate = succeeded / attempted
    print(f"Success rate (completed/attempted): {succeeded}/{attempted} = {rate:.1%}")

    if rate < min_rate:
        print(
            f"\nGATE FAIL: success rate {rate:.1%} < required {min_rate:.0%}.\n"
            f"Downstream stages (semgrep, rank) would run on empty results.\n"
            f"Check Ghidra path/version and rerun the failed samples.",
            file=sys.stderr,
        )
        sys.exit(1)

    print(f"GATE PASS: {rate:.1%} >= {min_rate:.0%} — safe to continue.")


def main() -> None:
    ap = argparse.ArgumentParser(description="Check DeepZero stage health gate.")
    ap.add_argument("--work-dir", required=True, type=Path, help="Run work directory (contains samples/)")
    ap.add_argument("--stage", required=True, help="Stage name to check (e.g. decompile)")
    ap.add_argument(
        "--min-success-rate",
        type=float,
        default=0.9,
        dest="min_rate",
        help="Minimum fraction of samples that must succeed (default 0.9)",
    )
    args = ap.parse_args()

    work_dir = args.work_dir
    # Allow glob-style path — pick the most recently modified match.
    # Lexicographic sort is wrong for sdi_pack-<hash> names where the hash
    # ordering is arbitrary; mtime picks the latest run reliably.
    if "*" in str(work_dir) or "?" in str(work_dir):
        matches = sorted(
            work_dir.parent.glob(work_dir.name),
            key=lambda p: p.stat().st_mtime,
        )
        if not matches:
            print(f"ERROR: no directory matches '{work_dir}'", file=sys.stderr)
            sys.exit(1)
        work_dir = matches[-1]

    if not work_dir.exists():
        print(f"ERROR: work directory not found: {work_dir}", file=sys.stderr)
        sys.exit(1)

    check_stage_health(work_dir, args.stage, args.min_rate)


if __name__ == "__main__":
    main()
