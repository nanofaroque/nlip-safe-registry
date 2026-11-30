"""Packaged regression evidence and fingerprints of the measured local detector."""

from __future__ import annotations

import hashlib
import json
from importlib.resources import files
from typing import Any


def detector_fingerprints() -> dict[str, str]:
    package = files("safereg")
    return {name: hashlib.sha256(package.joinpath(name).read_bytes()).hexdigest()
            for name in ("xpia.py", "intent.py", "models.py")}


def load_results() -> dict[str, Any]:
    result = json.loads(files("safereg").joinpath("data/benchmark_results.json").read_text(encoding="utf-8"))
    recorded = result.get("metadata", {}).get("detector_sha256")
    result["detector_matches"] = recorded == detector_fingerprints() if recorded else None
    return result
