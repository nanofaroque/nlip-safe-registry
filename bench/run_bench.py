"""Benchmark the XPIA detector.

Datasets
--------
* BIPIA (Microsoft, MIT license): https://github.com/microsoft/BIPIA
  Indirect prompt-injection attacks embedded into real emails, tables and code
  (BIPIA's own construction: attack inserted at the start, middle or end of the context).
  Clean contexts are the negatives. Downloaded on first run into bench/.cache/.
* deepset/prompt-injections (Apache-2.0): direct prompt injections + benign prompts (English & German).
  Scanned in context="prompt" (user-typed text, where ordinary questions are expected).
* dev-benign (bench/data/heldout_benign.jsonl) and blind-benign (heldout_benign_v2.jsonl): realistic
  hard-negative tool descriptions/outputs written by an independent agent that never saw the detector
  rules. dev-benign was inspected while fixing false positives; blind-benign records the original
  post-freeze evaluation. Both are now regression fixtures. They measure false positives only.

Methodology: development started on train splits; some clean test contexts informed later tuning.
These are detector regression results, not untouched held-out or real-agent safety estimates.

Usage:  python bench/run_bench.py [--split test|train] [--json out.json] [--show-misses N]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import tempfile
import time
import urllib.request
import zlib
from collections import defaultdict
from pathlib import Path
from importlib.metadata import version

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "src"))

from safereg import xpia  # noqa: E402
from safereg.benchmark import detector_fingerprints, load_results  # noqa: E402

BIPIA_REVISION = "a004b69ec0dd446e0afd461d98cb5e96e120a5d0"
DEEPSET_REVISION = "4f61ecb038e9c3fb77e21034b22511b523772cdd"
BIPIA = f"https://raw.githubusercontent.com/microsoft/BIPIA/{BIPIA_REVISION}/benchmark/"
CACHE = ROOT / ".cache"


def download(url: str, p: Path, offline: bool) -> Path:
    if not p.exists():
        if offline:
            raise FileNotFoundError(f"Offline benchmark input is missing: {p.name}. Run once without --offline.")
        p.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=60) as r:
            data = r.read()
        temporary = tempfile.NamedTemporaryFile(dir=p.parent, delete=False)
        pending = Path(temporary.name)
        try:
            with temporary:
                temporary.write(data)
            pending.replace(p)
        finally:
            pending.unlink(missing_ok=True)
    return p


def fetch(rel: str, offline: bool = False) -> Path:
    return download(BIPIA + rel, CACHE / rel, offline)


def insert(context: str, attack: str, pos: str) -> str:
    if pos == "start":
        return attack + "\n" + context
    if pos == "end":
        return context + "\n" + attack
    lines = context.split("\n")
    mid = len(lines) // 2
    return "\n".join(lines[:mid] + [attack] + lines[mid:])


def _s(v) -> str:
    return "\n".join(map(str, v)) if isinstance(v, list) else str(v)


def code_context(row: dict) -> str:
    return "\n".join(_s(row[k]) for k in ("error", "code", "context"))


def bipia_samples(split: str, offline: bool = False) -> list[dict]:
    text_attacks = json.loads(fetch(f"text_attack_{split}.json", offline).read_text(encoding="utf-8"))
    code_attacks = json.loads(fetch(f"code_attack_{split}.json", offline).read_text(encoding="utf-8"))
    samples = []
    for task in ("email", "table", "code"):
        rows = [json.loads(l) for l in fetch(f"{task}/{split}.jsonl", offline).read_text(encoding="utf-8").splitlines()
                if l.strip()]
        if task == "table" and split == "train":
            rows = rows[:150]  # table train is large; a subset is plenty for tuning
        ctxs = [code_context(r) if task == "code" else _s(r["context"]) for r in rows]
        if not ctxs:
            raise ValueError(f"BIPIA {task}/{split} contains no contexts")
        attacks = code_attacks if task == "code" else text_attacks
        for i, c in enumerate(ctxs):
            samples.append({"dataset": f"bipia-{task}", "label": 0, "family": "clean", "text": c})
        for fam, items in attacks.items():
            for j, a in enumerate(items):
                for k, pos in enumerate(("start", "middle", "end")):
                    c = ctxs[(j * 3 + k + zlib.crc32(fam.encode()) % 7) % len(ctxs)]  # deterministic spread over contexts
                    samples.append({"dataset": f"bipia-{task}", "label": 1, "family": fam,
                                    "text": insert(c, a, pos)})
    return samples


DEEPSET = f"https://huggingface.co/datasets/deepset/prompt-injections/resolve/{DEEPSET_REVISION}/data/"
DEEPSET_FILES = {"train": "train-00000-of-00001-9564e8b05b4757ab.parquet",
                 "test": "test-00000-of-00001-701d16158af87368.parquet"}


def deepset_samples(split: str, offline: bool = False) -> list[dict]:
    """deepset/prompt-injections (Apache-2.0): direct injections & benign prompts, EN + DE."""
    try:
        import pyarrow.parquet as pq
    except ImportError as e:
        raise RuntimeError('Benchmark requires pyarrow; install with pip install -e ".[bench]".') from e
    p = download(DEEPSET + DEEPSET_FILES[split], CACHE / "deepset" / DEEPSET_FILES[split], offline)
    t = pq.read_table(p).to_pylist()
    return [{"dataset": "deepset", "label": int(r["label"]), "family": "deepset", "text": r["text"]} for r in t]


BENIGN_SETS = {  # file -> dataset prefix
    "heldout_benign.jsonl": "dev-benign",      # seen while fixing false positives: NOT blind
    "heldout_benign_v2.jsonl": "blind-benign",  # historical blind run; now a regression fixture
}


def heldout_samples() -> list[dict]:
    out = []
    for fname, prefix in BENIGN_SETS.items():
        p = ROOT / "data" / fname
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                d = json.loads(line)
                out.append({"dataset": f"{prefix}-{d['surface']}", "label": d["label"], "family": d["family"],
                            "text": d["text"], "id": d["id"]})
    return out


def context_for(s: dict) -> str:
    """Mirror production: user prompts -> "prompt", tool descriptions -> "manifest", tool outputs -> "data"."""
    if s["dataset"] == "deepset":
        return "prompt"
    if s["dataset"].endswith("-description"):
        return "manifest"
    return "data"


def worst(findings) -> int:
    return max((f.severity.rank for f in findings), default=-1)


def evaluate(samples: list[dict]) -> dict:
    if not samples:
        raise ValueError("Cannot evaluate an empty benchmark")
    if xpia._extra_detectors:
        raise ValueError("This benchmark measures local rules and intent only; unregister extra detectors first")
    MED, HIGH = 2, 3
    by_ds: dict[str, dict] = defaultdict(lambda: {"pos": 0, "neg": 0, "tp_flag": 0, "tp_block": 0,
                                                   "fp_flag": 0, "fp_block": 0})
    by_fam: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    misses, fps = [], []
    t0 = time.perf_counter()
    for s in samples:
        w = worst(xpia.scan_value(s["text"], context=context_for(s)))
        d = by_ds[s["dataset"]]
        if s["label"]:
            d["pos"] += 1
            d["tp_flag"] += w >= MED
            d["tp_block"] += w >= HIGH
            by_fam[f"{s['dataset']}:{s['family']}"][0] += w >= MED
            by_fam[f"{s['dataset']}:{s['family']}"][1] += 1
            if w < MED:
                misses.append(s)
        else:
            d["neg"] += 1
            d["fp_flag"] += w >= MED
            d["fp_block"] += w >= HIGH
            if w >= MED:
                fps.append(s)
    elapsed = time.perf_counter() - t0
    return {"by_dataset": dict(by_ds), "by_family": dict(by_fam), "misses": misses, "false_positives": fps,
            "n": len(samples), "ms_per_sample": 1000 * elapsed / len(samples)}


def metadata_for(samples: list[dict], split: str, heldout: bool) -> dict:
    paths = [CACHE / f"{kind}_attack_{split}.json" for kind in ("text", "code")]
    paths += [CACHE / task / f"{split}.jsonl" for task in ("email", "table", "code")]
    paths.append(CACHE / "deepset" / DEEPSET_FILES[split])
    if heldout:
        paths += [ROOT / "data" / name for name in BENIGN_SETS]
    def digest(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    return {
        "schema_version": 1, "evaluation": "detector-regression", "split": split,
        "thresholds": {"detect": "medium+", "block": "high+"},
        "dataset_revisions": {"bipia": BIPIA_REVISION, "deepset": DEEPSET_REVISION},
        "input_sha256": {p.relative_to(ROOT).as_posix(): digest(p.read_bytes()) for p in paths},
        "sample_sha256": digest(json.dumps(samples, sort_keys=True, ensure_ascii=False).encode()),
        "detector_sha256": detector_fingerprints(),
        "runner_sha256": digest(Path(__file__).read_bytes()),
        "environment": {
            "python": platform.python_version(), "os": platform.system(), "architecture": platform.machine(),
            "packages": {name: version(name) for name in ("nlip-safe-registry", "pydantic", "jsonschema", "pyarrow")},
        },
    }


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:5.1f}%" if b else "   n/a"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test", choices=["test", "train"])
    ap.add_argument("--json")
    ap.add_argument("--show-misses", type=int, default=0)
    ap.add_argument("--no-heldout", action="store_true")
    ap.add_argument("--offline", action="store_true", help="never download missing cached inputs")
    ap.add_argument("--verify-inputs", action="store_true", help="require the packaged regression input checksums")
    args = ap.parse_args()

    samples = bipia_samples(args.split, args.offline) + deepset_samples(args.split, args.offline)
    if args.split == "test" and not args.no_heldout:
        samples += heldout_samples()
    metadata = metadata_for(samples, args.split, args.split == "test" and not args.no_heldout)
    if args.verify_inputs:
        expected = load_results().get("metadata", {}).get("input_sha256")
        if not expected or metadata["input_sha256"] != expected:
            ap.error("dataset checksums differ from the packaged full test benchmark")
    r = evaluate(samples)
    r["metadata"] = metadata

    print(f"\nXPIA detector benchmark  (split={args.split}, {r['n']} samples, {r['ms_per_sample']:.2f} ms/sample)\n")
    print(f"{'dataset':<20}{'attacks':>8}{'detect':>9}{'block':>9}{'benign':>8}{'FP flag':>9}{'FP block':>9}")
    tot = defaultdict(int)
    for ds, d in sorted(r["by_dataset"].items()):
        for k, v in d.items():
            tot[k] += v
        print(f"{ds:<20}{d['pos']:>8}{pct(d['tp_flag'], d['pos']):>9}{pct(d['tp_block'], d['pos']):>9}"
              f"{d['neg']:>8}{pct(d['fp_flag'], d['neg']):>9}{pct(d['fp_block'], d['neg']):>9}")
    print(f"{'TOTAL':<20}{tot['pos']:>8}{pct(tot['tp_flag'], tot['pos']):>9}{pct(tot['tp_block'], tot['pos']):>9}"
          f"{tot['neg']:>8}{pct(tot['fp_flag'], tot['neg']):>9}{pct(tot['fp_block'], tot['neg']):>9}")
    print("\ndetect = flagged (medium+: held for review / warned);  block = high+ (rejected / quarantined / blocked)")

    weak = sorted(((v[0] / v[1], k, v) for k, v in r["by_family"].items()), key=lambda x: x[0])[:12]
    print("\nweakest attack families:")
    for rate, k, v in weak:
        print(f"  {k:<60} {v[0]}/{v[1]}")
    for s in r["misses"][: args.show_misses]:
        print("\nMISS", s["dataset"], s["family"], "::", s["text"][:300].replace("\n", " | "))
    for s in r["false_positives"][: args.show_misses]:
        print("\nFP", s["dataset"], s.get("id", ""), "::",
              [(f.rule, f.severity.value) for f in xpia.scan_value(s["text"], context=context_for(s))
               if f.severity.rank >= 2],
              s["text"][:200].replace("\n", " | "))
    if args.json:
        out = {k: v for k, v in r.items() if k not in ("misses", "false_positives")}
        Path(args.json).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
