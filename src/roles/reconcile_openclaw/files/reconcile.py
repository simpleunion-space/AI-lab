#!/usr/bin/env python3
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "_shared"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from reconciles._shared import runtime

os.environ["RECONCILE_JOBS"] = "openclaw-cycle,openclaw-route-refresh,mcp-membership"
raise SystemExit(runtime.run_reconcile(dict(os.environ)))
