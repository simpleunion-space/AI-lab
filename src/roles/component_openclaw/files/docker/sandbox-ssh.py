#!/usr/bin/env python3
"""Keep the standard SSH executable contract with the tenant's pinned config."""
import os
import sys

os.execv("/usr/bin/ssh", ["/usr/bin/ssh", "-F", "/run/ai-stand/sandbox_ssh_config", *sys.argv[1:]])
