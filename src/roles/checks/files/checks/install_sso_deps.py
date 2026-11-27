#!/usr/bin/env python3
"""Prepare the pinned Python Playwright runtime on the installation node."""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import subprocess
import sys
import venv


HERE = Path(__file__).resolve().parent


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--image", metavar="TAG", help="build the pinned browser container image")
    mode.add_argument("--destination", type=Path, default=HERE.parents[1] / ".tmp" / "ai-stand-sso-python")
    args = parser.parse_args()
    if args.image:
        return subprocess.run(["docker", "build", "-f", str(HERE / "Dockerfile.playwright"),
                               "-t", args.image, str(HERE)], check=False).returncode

    destination = args.destination.resolve()
    if ".tmp" not in destination.parts:
        parser.error("--destination must be inside a .tmp directory")
    venv.create(destination, with_pip=True)
    python = destination / "bin" / "python"
    subprocess.run([str(python), "-m", "pip", "install", "-r", str(HERE / "requirements.txt")], check=True)
    if not os.environ.get("AI_STAND_BROWSER"):
        subprocess.run([str(python), "-m", "playwright", "install", "chromium"],
                       env=dict(os.environ, PLAYWRIGHT_BROWSERS_PATH=str(destination / "browsers")), check=True)
    print(f"AI_STAND_SSO_PYTHON={python}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, subprocess.CalledProcessError):
        print("Python Playwright preparation failed", file=sys.stderr)
        sys.exit(1)
