"""Stream an image between verified SSH sessions without staging private keys."""

import argparse
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools" / "scripts"))
from run_ansible import ssh_options


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--runtime", required=True, type=PurePosixPath)
    parser.add_argument("ref")
    parser.add_argument("image_id")
    args = parser.parse_args()
    for location in (args.source, args.destination):
        if not re.fullmatch(r"[a-z_][a-z0-9_-]*@[A-Za-z0-9][A-Za-z0-9.:-]*", location):
            parser.error("invalid SSH image-transfer endpoint")
    if not args.runtime.is_absolute() or ".." in args.runtime.parts:
        parser.error("image transfer requires a canonical absolute release path")
    if args.source == args.destination:
        parser.error("source and destination must be distinct")

    try:
        command = ["ssh", "-T", "-o", "BatchMode=yes", *shlex.split(ssh_options(os.environ, forward_agent=False))]
        helper = str(args.runtime / "tools" / "image_artifact.py")
        prefix = ["sudo", "-n", "python3", "-B", helper]
        sender_command = [*command, args.source, shlex.join([*prefix, "send", args.ref, args.image_id])]
        receiver_command = [*command, args.destination, shlex.join([*prefix, "receive", args.ref, args.image_id])]
        with subprocess.Popen(sender_command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE) as sender:
            assert sender.stdout is not None
            try:
                with subprocess.Popen(receiver_command, stdin=sender.stdout) as receiver:
                    sender.stdout.close()
                    try:
                        receiver_code = receiver.wait(timeout=3700)
                    except BaseException:
                        if receiver.poll() is None:
                            receiver.kill()
                        raise
                sender_code = sender.wait(timeout=30)
            except BaseException:
                if sender.poll() is None:
                    sender.kill()
                raise
            if sender_code or receiver_code:
                raise ValueError("SSH image stream did not finish successfully")
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"image transfer: {error}", file=sys.stderr)
        return 1
    print(f"IMAGE {args.ref} {args.image_id} {args.destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
