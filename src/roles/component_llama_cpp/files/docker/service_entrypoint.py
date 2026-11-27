#!/usr/bin/python3
"""Start the native model supervisor under its existing init process."""
import os
import sys


if __name__ == "__main__":
    os.execv("/usr/bin/tini", ["tini", "--", "/usr/bin/python3", "/usr/local/lib/llamacpp/runtime.py",
                              *(sys.argv[1:] or ["serve"])])
