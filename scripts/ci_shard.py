"""Partition the unit suite into balanced CI shards.

The Windows runner takes 10-25 minutes for the whole gate depending on the
machine it lands on, which is why the per-push job is split three ways: one
slow runner then costs a third of the wall clock instead of the whole ceiling.

Balance is by file size, not file count: a 1,400-line test module costs far
more than a 40-line one, and the greedy largest-first assignment keeps the
three shards within a few percent of each other. Assignment is deterministic,
so a failing shard is reproducible by rerunning the same job.
"""

from __future__ import annotations

import argparse
from pathlib import Path


def partition(root: Path, bins: int) -> list[list[Path]]:
    files = sorted(path for path in root.glob("test_*.py"))
    if not files:
        raise SystemExit(f"no test files under {root}")
    if bins < 1:
        raise SystemExit("--bins must be at least 1")
    sizes = {path: path.stat().st_size for path in files}
    shards: list[list[Path]] = [[] for _ in range(bins)]
    loads = [0] * bins
    for path in sorted(files, key=lambda candidate: sizes[candidate], reverse=True):
        target = min(range(bins), key=lambda index: loads[index])
        shards[target].append(path)
        loads[target] += sizes[path]
    return [sorted(shard) for shard in shards]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shard", type=int, required=True, help="1-based shard number")
    parser.add_argument("--bins", type=int, default=3, help="how many shards to split into")
    parser.add_argument("--root", type=Path, default=Path("tests/unit"))
    parser.add_argument("--output", type=Path, help="write the file list here instead of stdout")
    args = parser.parse_args()

    if not 1 <= args.shard <= args.bins:
        raise SystemExit(f"--shard must be between 1 and {args.bins}")
    selected = partition(args.root, args.bins)[args.shard - 1]
    text = "\n".join(path.as_posix() for path in selected) + "\n"
    if args.output is None:
        print(text, end="")
    else:
        args.output.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
