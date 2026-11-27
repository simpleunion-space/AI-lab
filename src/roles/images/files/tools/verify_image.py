#!/usr/bin/env python3
"""Check the immutable Docker image ID behind a local release tag."""
import argparse
import re
import subprocess


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference")
    parser.add_argument("image_id")
    args = parser.parse_args()
    if (not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]+", args.reference)
            or not re.fullmatch(r"sha256:[a-f0-9]{64}", args.image_id)):
        return 1
    result = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", args.reference],
                            capture_output=True, text=True, timeout=20)
    return int(result.returncode != 0 or result.stdout.strip() != args.image_id)


if __name__ == "__main__":
    raise SystemExit(main())
