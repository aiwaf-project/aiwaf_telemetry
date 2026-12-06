#!/usr/bin/env python3
"""Copies shared/rules.json into each client package, or with --check fails if a copy differs.

With --bouvane PATH it also covers the receiving side in the bouvane site: its
telemetry/spec/rules.json and telemetry/spec/fixtures/sanitize.json.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "shared" / "rules.json"
COPIES = [
    ROOT / "python" / "src" / "aiwaf_telemetry" / "data" / "rules.json",
    ROOT / "node" / "data" / "rules.json",
    ROOT / "java" / "src" / "main" / "resources" / "com" / "aiwaf" / "telemetry" / "rules.json",
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if any copy differs instead of writing")
    parser.add_argument("--bouvane", type=Path, help="the bouvane site checkout, to sync its telemetry app too")
    args = parser.parse_args()
    pairs = [(SOURCE, copy) for copy in COPIES]
    if args.bouvane:
        spec = args.bouvane / "telemetry" / "spec"
        pairs += [(SOURCE, spec / "rules.json"),
                  (ROOT / "shared" / "fixtures" / "sanitize.json", spec / "fixtures" / "sanitize.json")]
    stale = []
    for source_path, copy in pairs:
        source = source_path.read_bytes()
        if copy.exists() and copy.read_bytes() == source:
            continue
        if args.check:
            stale.append(copy)
        else:
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(source)
            print(f"updated {copy}")
    if stale:
        for copy in stale:
            print(f"out of date: {copy} (run scripts/sync_shared.py)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
