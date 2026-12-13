"""
fetch_corpus.py
Fetches the driver corpus (SDI pack + Windows Update catalog metadata).
Outputs to corpus/sdi_pack/ (binaries, gitignored) and corpus/wu_catalog/ (metadata only).

Usage:
    python pipeline/fetch_corpus.py [--sdi-url <url>] [--max-age-days 30]
"""

import argparse
import hashlib
import json
import pathlib
import sys
import urllib.request
from datetime import datetime, timezone

CORPUS_ROOT = pathlib.Path(__file__).parent.parent / "corpus"
SDI_DIR = CORPUS_ROOT / "sdi_pack"
WU_DIR = CORPUS_ROOT / "wu_catalog"


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_sdi(url: str) -> None:
    SDI_DIR.mkdir(parents=True, exist_ok=True)
    dest = SDI_DIR / "sdi.zip"
    print(f"[fetch] Downloading SDI pack: {url}")
    urllib.request.urlretrieve(url, dest)
    print(f"[fetch] SHA-256: {sha256_file(dest)}")
    # TODO: unpack and catalogue drivers to WU_DIR


def write_manifest(entries: list[dict]) -> None:
    WU_DIR.mkdir(parents=True, exist_ok=True)
    manifest = WU_DIR / "manifest.json"
    manifest.write_text(
        json.dumps({"fetched_at": datetime.now(timezone.utc).isoformat(), "drivers": entries}, indent=2)
    )
    print(f"[fetch] Manifest written: {manifest}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdi-url", default="")
    ap.add_argument("--max-age-days", type=int, default=30)
    args = ap.parse_args()

    if not args.sdi_url:
        print("[fetch] --sdi-url required. Provide the URL of the SDI pack ZIP.", file=sys.stderr)
        sys.exit(1)

    fetch_sdi(args.sdi_url)


if __name__ == "__main__":
    main()
