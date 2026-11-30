"""Freeze the SACMAT reproduction before final inference (SPEC §0.3, paper §IV-E).

    freeze.py --write   hash protocol, data, code, policies, prompts and model revisions into results/sacmat/MANIFEST.json
    freeze.py --check   recompute and compare with the manifest; exit 1 on any difference (run before every launch)

The manifest also records the git HEAD, vLLM version and the live servers' model ids.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "results/sacmat/MANIFEST.json"
HF_HUB = Path.home() / ".cache/huggingface/hub"
VLLM_PY = "/home/student/.conda/envs/falcon/bin/python"

FILES = [
    "docs/sacmat/SPEC.md",
    "docs/sacmat/DEVIATIONS.md",
    "data/sacmat/cohort/cohort.json",
    "data/sacmat/cohort/SOURCES.json",
    "data/sacmat/decision/cases.jsonl",
    "data/sacmat/authz/inputs.jsonl",
    "config/sacmat_models.yaml",
    "scripts/sacmat/serve_models.sh",
    # reused upstream components (commit 314ad48)
    "src/deepcti/core/decision.py",
    "src/deepcti/core/belnap.py",
    "src/deepcti/acquisition/voi.py",
    "src/deepcti/policy/pdp.py",
    "src/deepcti/llm/client.py",  # parse_json_object decides every parse / output-failure classification
    "scripts/sacmat/run_all.sh",
    "scripts/sacmat/freeze.py",
]
PACKAGES = ["cedarpy", "packaging", "python-debian", "openai", "numpy", "pyyaml"]
GLOBS = [
    "src/deepcti/sacmat/**/*.py",
    "scripts/sacmat/*.py",
    "scripts/sacmat/analysis/*.py",
    "policies/sacmat/*.cedar",
    "docs/sacmat/deviations/*.md",
    "src/deepcti/__init__.py",
    "src/deepcti/*/__init__.py",
]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tracked_files() -> dict[str, str]:
    paths = {ROOT / p for p in FILES}
    for g in GLOBS:
        paths |= set(ROOT.glob(g))
    paths = {p for p in paths if "__pycache__" not in p.parts}
    missing = [str(p.relative_to(ROOT)) for p in paths if not p.exists()]
    if missing:
        sys.exit(f"missing files: {missing}")
    return {str(p.relative_to(ROOT)): sha256(p) for p in sorted(paths)}


def model_revisions() -> dict[str, dict]:
    cfg = yaml.safe_load((ROOT / "config/sacmat_models.yaml").read_text())
    out = {}
    for key, spec in cfg["models"].items():
        repo = HF_HUB / ("models--" + spec["hf_id"].replace("/", "--"))
        ref = (repo / "refs/main").read_text().strip()
        snap = repo / "snapshots" / ref
        weights = sorted(snap.glob("*.safetensors"))
        out[key] = {
            "hf_id": spec["hf_id"],
            "paper_name": spec.get("paper_name"),
            "revision": ref,
            "config_sha256": sha256(snap / "config.json"),
            "weight_files": len(weights),
            "weights_index_sha256": sha256(snap / "model.safetensors.index.json")
            if (snap / "model.safetensors.index.json").exists() else sha256(weights[0]),
        }
    return out


def live_servers() -> dict[str, list[str] | str]:
    cfg = yaml.safe_load((ROOT / "config/sacmat_models.yaml").read_text())
    out = {}
    for key, spec in cfg["models"].items():
        try:
            with urllib.request.urlopen(spec["base_url"] + "/models", timeout=10) as r:
                data = json.load(r)
            out[key] = [m.get("root") or m["id"] for m in data["data"]]
        except Exception as e:  # noqa: BLE001 - recorded, checked by --check
            out[key] = f"unreachable: {e}"
    return out


def prompt_versions() -> dict[str, str]:
    sys.path.insert(0, str(ROOT / "src"))
    from deepcti.sacmat.authz import prompt as ap  # noqa: PLC0415
    from deepcti.sacmat.decision import prompts as dp  # noqa: PLC0415
    return {"decision": dp.PROMPT_VERSION, "authz": ap.PROMPT_VERSION}


def package_versions() -> dict[str, str]:
    from importlib.metadata import version  # noqa: PLC0415
    return {p: version(p) for p in PACKAGES}


def build() -> dict:
    vllm = subprocess.run([VLLM_PY, "-c", "import vllm;print(vllm.__version__)"], capture_output=True, text=True)
    git = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True)
    return {
        "frozen_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "git_head": git.stdout.strip(),
        "vllm_version": vllm.stdout.strip(),
        "inference": {"temperature": 0.0, "seed": 17, "max_tokens": 1024, "max_model_len": 8192,
                      "thinking": "disabled", "dtype": "bfloat16"},
        "prompt_versions": prompt_versions(),
        "packages": package_versions(),
        "models": model_revisions(),
        "servers": live_servers(),
        "files": tracked_files(),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--write", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args()
    cur = build()
    if a.write:
        if MANIFEST.exists():
            sys.exit(f"{MANIFEST} exists; the protocol is already frozen. Remove it deliberately to refreeze.")
        episodes = ROOT / "results/sacmat/episodes"
        if episodes.exists() and any(p.is_file() for p in episodes.rglob("*")):
            sys.exit(f"{episodes} is not empty; final episodes must all be produced after the freeze.")
        MANIFEST.parent.mkdir(parents=True, exist_ok=True)
        MANIFEST.write_text(json.dumps(cur, indent=1, sort_keys=True) + "\n")
        print(f"wrote {MANIFEST} ({len(cur['files'])} files)")
        return
    old = json.loads(MANIFEST.read_text())
    problems = []
    for k in ("files", "models", "prompt_versions", "packages", "inference", "vllm_version"):
        if old[k] != cur[k]:
            if isinstance(old[k], dict):
                for key in sorted(set(old[k]) | set(cur[k])):
                    if old[k].get(key) != cur[k].get(key):
                        problems.append(f"{k}.{key}: {old[k].get(key)} -> {cur[k].get(key)}")
            else:
                problems.append(f"{k}: {old[k]} -> {cur[k]}")
    for key, ids in cur["servers"].items():
        if isinstance(ids, str):
            problems.append(f"server {key} {ids}")
    if problems:
        print("MANIFEST CHECK FAILED:\n  " + "\n  ".join(problems))
        sys.exit(1)
    print("manifest check OK")


if __name__ == "__main__":
    main()
