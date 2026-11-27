#!/usr/bin/env python3
"""Validate the atomic applied configuration and live-ready inventory bundle."""
from __future__ import annotations

from pathlib import Path
import re
import sys

from desired import instance_generation, plan, read_protected_json

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from local_model_ready import validate_ready


def validate_bundle(bundle, profile, catalog, pins, budgets=None, now=None):
    if (not isinstance(bundle, dict) or set(bundle) != {"version", "applied", "ready"}
            or type(bundle.get("version")) is not int or bundle["version"] != 1
            or not isinstance(profile, dict) or set(profile) != {"version", "instances"}
            or type(profile.get("version")) is not int or profile["version"] != 1
            or not isinstance(pins, dict) or set(pins) != {"version", "probeImageId", "instances"}
            or type(pins.get("version")) is not int or pins["version"] != 1
            or not isinstance(pins.get("instances"), dict)):
        raise ValueError("invalid active local model bundle inputs")
    budgets = {"instances": {}} if budgets is None else budgets
    if not isinstance(budgets, dict) or not isinstance(budgets.get("instances"), dict):
        raise ValueError("invalid protected instance budgets")
    applied = plan(bundle["applied"], profile["instances"], catalog)
    ready = validate_ready(bundle["ready"], profile, applied["generation"], now)
    models = {entry["instance"]: entry for entry in applied["inference"]}
    if len(models) != len(ready) or {entry["instance"] for entry in ready} != set(models):
        raise ValueError("active readiness does not cover the exact applied models")
    for entry in ready:
        name = entry["instance"]
        model = models[name]
        image = pins["instances"].get(name)
        if (not isinstance(image, str) or not re.fullmatch(r"sha256:[a-f0-9]{64}", image)
                or entry["imageId"] != image or entry["id"] != model["id"]
                or entry["upstreamId"] != model["artifact"] or entry["contextWindow"] != model["context"]
                or entry["instanceGeneration"] != instance_generation(
                    model, profile["instances"][name], image, budgets["instances"].get(name))):
            raise ValueError("active readiness differs from applied model or immutable image pin")
    return applied, ready


def read_bundle(path, profile, catalog, pins, budgets=None, now=None):
    bundle = read_protected_json(path)
    applied, ready = validate_bundle(bundle, profile, catalog, pins, budgets, now)
    return bundle, applied, ready
