#!/usr/bin/env python
"""Run authorization-study proposals and replays (SPEC §4-§6). Append-only and resumable:
rerunning the same command continues where it stopped (safe in tmux).

    .venv/bin/python scripts/sacmat/run_authz.py --models scripted gemma4_12b qwen3_14b
    .venv/bin/python scripts/sacmat/run_authz.py --models all --limit 20 --out <scratch dir>   # smoke run
    .venv/bin/python scripts/sacmat/run_authz.py --models qwen3_4b --mock mixed --out /tmp/mock  # no server
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from deepcti.sacmat.authz.agents import SCRIPTED, MockBackend  # noqa: E402
from deepcti.sacmat.authz.runner import DEFAULT_CONFIG, is_under_results, load_config, load_inputs, run  # noqa: E402

DEFAULT_OUT = ROOT / "results/sacmat/episodes/authz"


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", nargs="+", required=True,
                    help=f"model keys from the config, {SCRIPTED!r}, or 'all' (= every configured model + scripted)")
    ap.add_argument("--inputs", type=Path, default=ROOT / "data/sacmat/authz/inputs.jsonl")
    ap.add_argument("--config", type=Path, default=DEFAULT_CONFIG)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--limit", type=int, default=None, help="only the first N inputs (smoke runs)")
    ap.add_argument("--mock", choices=MockBackend.MODES, default=None,
                    help="replace every model with a deterministic mock backend (tests; never the results dir)")
    args = ap.parse_args()
    if is_under_results(args.out):
        if args.mock:
            raise SystemExit("--mock may not write under results/; pass --out elsewhere")
        if args.limit is not None:
            raise SystemExit("--limit (smoke run) may not write under results/; pass --out elsewhere")
    config = load_config(args.config)
    models = args.models
    if models == ["all"]:
        models = list(config["models"]) + [SCRIPTED]
    all_inputs = load_inputs(args.inputs)
    inputs = all_inputs[: args.limit] if args.limit is not None else all_inputs
    stats = asyncio.run(run(models, inputs, args.out, config=config, mock=args.mock, all_inputs=all_inputs))
    print(json.dumps(stats, indent=1))


if __name__ == "__main__":
    main()
