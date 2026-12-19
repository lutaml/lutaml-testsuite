#!/usr/bin/env python3
"""Verify the pinned corpus against manifest.json checksums."""
import hashlib
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent


def main() -> int:
    manifest = json.loads((ROOT / "manifest.json").read_text())
    errors = []
    listed = set()
    for entry in manifest["files"]:
        path = ROOT / entry["path"]
        listed.add(entry["path"])
        if not path.is_file():
            errors.append(f"missing {entry['path']}")
            continue
        actual = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != entry["sha256"]:
            errors.append(f"checksum mismatch {entry['path']}: {actual} != {entry['sha256']}")
    on_disk = {
        str(p.relative_to(ROOT))
        for p in (ROOT / "corpus").rglob("*")
        if p.is_file()
    }
    extra = sorted(on_disk - listed)
    if extra:
        errors.append(f"unlisted corpus files: {extra}")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"OK: {len(manifest['files'])} corpus files verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
