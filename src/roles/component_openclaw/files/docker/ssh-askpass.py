#!/usr/bin/env python3
"""Return the owner-specific OpenSSH passphrase to the SSH agent on stdout."""
import os
import sys

path = "/run/ai-stand/ssh/passphrase"
if not os.access(path, os.R_OK):
    sys.exit(1)
os.execv("/usr/bin/cat", ["/usr/bin/cat", path])
