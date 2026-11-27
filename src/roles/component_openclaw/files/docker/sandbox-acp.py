#!/usr/bin/env python3
"""Connect a supported ACP agent to its own sandbox with a minimal environment."""
import os
import re
import sys

agent = sys.argv[1] if len(sys.argv) > 1 else ""
target = os.environ.get("OPENCLAW_SANDBOX_TARGET", "")
if agent not in {"codex", "claude", "kimi"}:
    print("[openclaw] refusing an unsupported ACP sandbox agent", file=sys.stderr)
    sys.exit(64)
if not re.fullmatch(r"sandbox@sandbox-[0-9a-f]{24}", target):
    print("[openclaw] refusing an invalid owner sandbox target", file=sys.stderr)
    sys.exit(64)

environment = {"PATH": "/usr/bin:/bin", "HOME": "/home/ai"}
if socket := os.environ.get("SSH_AUTH_SOCK"):
    environment["SSH_AUTH_SOCK"] = socket
os.execve("/usr/bin/ssh", ["/usr/bin/ssh", "-T", "-F", "/run/ai-stand/sandbox_ssh_config",
                          target, f"/usr/local/bin/ai-stand-sandbox-acp {agent}"], environment)
