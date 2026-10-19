#!/usr/bin/env python3
"""Compare builders' manifests for releases touched by a Git diff."""

import argparse
from collections import Counter
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verify import ATTESTATION, changed_files, read_manifest


def print_summaries(changes):
    affected = set()
    for _, name in changes:
        match = ATTESTATION.fullmatch(name)
        if match:
            affected.add((match[1], match[3]))
    if not affected:
        print("No release attestations changed.")
        return

    for version, filename in sorted(affected):
        builders = {
            path.parent.name: read_manifest(path)
            for path in sorted(Path(version).glob(f"*/{filename}"))
        }
        if not builders:
            continue
        artifacts = sorted({artifact for entries in builders.values() for artifact in entries})
        print(f"### `{filename}` for Litecoin Core `{version}`\n")
        print("| Artifact | " + " | ".join(builders) + " |")
        print("| --- | " + " | ".join("---" for _ in builders) + " |")
        for artifact in artifacts:
            counts = Counter(entries[artifact] for entries in builders.values() if artifact in entries)
            hashes = sorted(counts, key=lambda digest: (-counts[digest], digest))
            cells = []
            for entries in builders.values():
                if artifact not in entries:
                    cells.append("missing")
                elif len(hashes) == 1:
                    cells.append("match")
                else:
                    cells.append(f"hash {hashes.index(entries[artifact]) + 1}")
            short_name = artifact.removeprefix(f"litecoin-{version}-")
            print(f"| `{short_name}` | " + " | ".join(cells) + " |")
        print("\n`match` means all submitted hashes for that artifact agree. "
              "`hash 1`, `hash 2`, etc. mark different hashes within a row. "
              "Check `missing` entries for incomplete builds.\n")
        print("Signature validation is reported separately by the Lint workflow.\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("diff_range", help="Git diff range identifying the affected releases")
    args = parser.parse_args()
    try:
        print_summaries(changed_files(args.diff_range))
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
