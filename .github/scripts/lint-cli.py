"""Run one shard of type-aware CLI lint in bounded batches."""

import os
from pathlib import Path
import subprocess
import sys


cli_dir = Path(__file__).resolve().parents[2] / "packages" / "cli"
shard, shard_count = map(int, sys.argv[1:])
if not 1 <= shard <= shard_count:
    raise SystemExit(f"Invalid lint shard {shard}/{shard_count}")

extensions = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"}
tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=cli_dir)
paths = [name for name in os.fsdecode(tracked).split("\0") if Path(name).suffix in extensions]
if not paths:
    raise SystemExit("No tracked CLI source files found")

batch_size = 400
for start in range((shard - 1) * batch_size, len(paths), shard_count * batch_size):
    batch = paths[start : start + batch_size]
    print(f"Linting CLI files {start + 1}–{start + len(batch)} of {len(paths)}", flush=True)
    subprocess.run(
        ["pnpm", "exec", "oxlint", "--threads=1", "--type-aware", "--quiet", "--", *batch],
        cwd=cli_dir,
        check=True,
    )
