"""Generate or check source hashes from the Git index. Never discover local data."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    names = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT).decode().split("\0")
    manifest = ROOT / "SHA256SUMS"
    lines = []
    for name in sorted(n for n in names if n and n != "SHA256SUMS"):
        file = ROOT / name
        if file.is_symlink() or not file.is_file() or "\n" in name:
            raise SystemExit("Unsafe or missing tracked file")
        lines.append(f"{hashlib.sha256(file.read_bytes()).hexdigest()}  {name}\n")
    content = "".join(lines)
    if not content:
        raise SystemExit("No tracked files")
    if args.write:
        manifest.write_text(content)
    elif manifest.read_text() != content:
        raise SystemExit("Source manifest mismatch")
    else:
        print(f"{len(lines)} tracked source entries verified")


if __name__ == "__main__":
    main()
