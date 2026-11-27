#!/usr/bin/env python3
"""Start Kimi Code's native device flow in the tenant's credential directory."""
import os
from pathlib import Path
import sys


os.umask(0o077)
if os.geteuid() != 10000:
    print("[ai-stand] Kimi Code OAuth login must run as the sandbox owner", file=sys.stderr)
    sys.exit(77)
native_home = Path("/home/sandbox/.kimi-code")
if native_home.is_symlink() or not native_home.is_dir():
    sys.exit("[ai-stand] the owner-specific Kimi Code home is unavailable")
environment = dict(os.environ, HOME="/home/sandbox", KIMI_CODE_HOME=str(native_home))
for name in ("MOONSHOT_API_KEY", "KIMI_API_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY",
             "OPENROUTER_API_KEY", "AGENTGATEWAY_TOKEN"):
    environment.pop(name, None)
os.execve("/usr/local/bin/kimi", ["/usr/local/bin/kimi", "login"], environment)
