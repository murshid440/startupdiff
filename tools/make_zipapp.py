#!/usr/bin/env python3
"""Build dist/startupdiff.pyz, a single-file build with no install step.

    python3 tools/make_zipapp.py
    python3 dist/startupdiff.pyz scan

Pure Python, zero dependencies, so the .pyz is just the package plus a
two-line entry point. Attach it and SHA256SUMS to each GitHub release.
"""

import hashlib
import shutil
import tempfile
import zipapp
from pathlib import Path

ROOT = Path(__file__).parent.parent


def main():
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory() as temp:
        staging = Path(temp)
        shutil.copytree(ROOT / "startupdiff", staging / "startupdiff",
                        ignore=shutil.ignore_patterns("__pycache__"))
        # No dist-info in a zipapp, so embed the release version.
        import re
        version = re.search(r'^version = "([^"]+)"',
                            (ROOT / "pyproject.toml").read_text(), re.M).group(1)
        (staging / "startupdiff" / "_version.py").write_text(
            "VERSION = " + repr(version) + "\n")
        (staging / "__main__.py").write_text(
            "from startupdiff.__main__ import main\n"
            "raise SystemExit(main())\n")
        target = dist / "startupdiff.pyz"
        zipapp.create_archive(staging, target, interpreter="/usr/bin/env python3")
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    sums = dist / "SHA256SUMS"
    lines = [line for line in sums.read_text().splitlines()
             if not line.endswith("startupdiff.pyz")] if sums.exists() else []
    lines.append(digest + "  startupdiff.pyz")
    sums.write_text("\n".join(lines) + "\n")
    print(target, target.stat().st_size, "bytes")
    print(digest)


if __name__ == "__main__":
    main()
