#!/usr/bin/env python3
"""Generate or verify SHA256SUMS for every tracked file in the repository.

Canonical rule: hash every path from `git ls-files` except SHA256SUMS itself,
sorted by path, written in `sha256sum` format ("<hex>  <path>"). The result
can be checked anywhere with `sha256sum -c SHA256SUMS`.

    python3 tools/sha256sums.py           # rewrite SHA256SUMS
    python3 tools/sha256sums.py --check   # exit 1 if SHA256SUMS is stale
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUMS = "SHA256SUMS"


def tracked_files() -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout
    paths = [p for p in out.decode("utf-8").split("\0") if p and p != SUMS]
    return sorted(paths)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def render() -> str:
    lines = [f"{sha256(ROOT / p)}  {p}" for p in tracked_files()]
    return "\n".join(lines) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="fail if SHA256SUMS is out of date")
    args = ap.parse_args()

    want = render()
    path = ROOT / SUMS
    if args.check:
        have = path.read_text(encoding="utf-8") if path.is_file() else ""
        if have == want:
            print(f"{SUMS} is up to date ({want.count(chr(10))} files)")
            return 0
        have_set, want_set = set(have.splitlines()), set(want.splitlines())
        for line in sorted(have_set - want_set):
            print(f"- {line}")
        for line in sorted(want_set - have_set):
            print(f"+ {line}")
        print(f"{SUMS} is stale. Run 'python3 tools/sha256sums.py' and commit the result.")
        return 1
    path.write_text(want, encoding="utf-8", newline="\n")
    print(f"wrote {SUMS} ({want.count(chr(10))} files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
