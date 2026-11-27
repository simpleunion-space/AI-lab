#!/usr/bin/python3
"""Keep the runtime's published liveness and inference-readiness contract."""
import os
import sys


if __name__ == "__main__":
    flags = sys.argv[1:]
    if not flags:
        mode = "health"
    elif flags in (["--ready"], ["--verify-loaded"]):
        mode = "ready"
    else:
        raise SystemExit(2)
    os.execv("/usr/bin/python3", ["python3", "/usr/local/lib/llamacpp/runtime.py", mode])
