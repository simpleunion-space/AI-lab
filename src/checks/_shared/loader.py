"""Load the selected check from its component directory."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re


def load_check(component: str, filename: str = "check"):
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", component) or filename not in {"check", "reconcile"}:
        raise ValueError("invalid component check")
    path = Path(__file__).resolve().parents[1] / component / (filename + ".py")
    spec = spec_from_file_location(f"check_{component}_{filename}", path)
    if spec is None or spec.loader is None:
        raise ValueError("component check is missing")
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
