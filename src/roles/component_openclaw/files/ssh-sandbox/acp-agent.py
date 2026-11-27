#!/usr/bin/env python3
"""Run the selected native ACP program in its owner-specific workspace."""
import os
from pathlib import Path
import sys


AGENTS = {
    "codex": (".codex", "CODEX_HOME", {}, ["codex-acp"]),
    "claude": (".claude", "CLAUDE_CONFIG_DIR", {"DISABLE_AUTOUPDATER": "1"}, ["claude-agent-acp"]),
    "kimi": (".kimi-code", "KIMI_CODE_HOME", {"KIMI_CODE_NO_AUTO_UPDATE": "1"}, ["kimi", "acp"]),
}

os.umask(0o077)
agent = sys.argv[1] if len(sys.argv) > 1 else ""
if agent not in AGENTS:
    print("[ai-stand] unsupported ACP agent", file=sys.stderr)
    sys.exit(64)

home, variable, settings, command = AGENTS[agent]
native_home = Path("/home/sandbox") / home
workspace = Path("/home/sandbox/workspaces") / agent
if any(path.is_symlink() or not path.is_dir() for path in (native_home, workspace)):
    sys.exit("[ai-stand] owner sandbox path is unavailable or unsafe")
environment = dict(os.environ, **settings)
environment[variable] = str(native_home)
for name in ("OPENAI_API_KEY", "OPENAI_BASE_URL", "OPENAI_ORG_ID", "OPENAI_PROJECT_ID",
             "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL",
             "OPENROUTER_API_KEY", "AGENTGATEWAY_TOKEN"):
    environment.pop(name, None)
os.chdir(workspace)
os.execvpe(command[0], command, environment)
