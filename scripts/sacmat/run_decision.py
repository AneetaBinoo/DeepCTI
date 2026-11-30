#!/usr/bin/env python
"""Run the decision study (lane A) against the vLLM model panel. Resumable and append-only.

Examples:
  # smoke run against the mock (never contacts a server)
  .venv/bin/python scripts/sacmat/run_decision.py --dry-run --limit 10 --out /tmp/x
  # real run (inside tmux), all models and configs
  .venv/bin/python scripts/sacmat/run_decision.py
  # one model, two configs
  .venv/bin/python scripts/sacmat/run_decision.py --models qwen3_14b --configs deepcti,iterative_llm

Re-running the same command resumes: episode ids already recorded are skipped and never rewritten.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from deepcti.sacmat.decision.run import (
    DEFAULT_CASES,
    DEFAULT_MODELS,
    DEFAULT_OUT,
    RunOptions,
    run,
)


def _csv(value: str | None) -> list[str] | None:
    return [v.strip() for v in value.split(",") if v.strip()] if value else None


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--models", help="comma-separated model keys from config/sacmat_models.yaml (default: all)")
    ap.add_argument("--configs", help="comma-separated configuration ids (default: all 11)")
    ap.add_argument("--limit", type=int, help="only the first N cases (smoke runs)")
    ap.add_argument("--case-ids", help="comma-separated case ids")
    ap.add_argument("--cases", type=Path, default=DEFAULT_CASES)
    ap.add_argument("--model-config", type=Path, default=DEFAULT_MODELS)
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT)
    ap.add_argument("--concurrency", type=int, help="override per-model concurrency from the model config")
    ap.add_argument("--dry-run", action="store_true", help="use the deterministic mock LLM (behaviour 'oracle')")
    ap.add_argument("--mock", help="use the mock LLM with this behaviour (oracle, decoy, decoy_then_fix, garbage, "
                                   "length, stop)")
    ap.add_argument("--allow-test-only", action="store_true")
    ap.add_argument("--max-consecutive-infra", type=int, default=20)
    ap.add_argument("--progress-every", type=float, default=60.0)
    args = ap.parse_args()
    mock = args.mock or ("oracle" if args.dry_run else None)
    opts = RunOptions(cases_path=args.cases, models_path=args.model_config, out_dir=args.out,
                      models=_csv(args.models), configs=_csv(args.configs), limit=args.limit,
                      case_ids=_csv(args.case_ids), mock=mock, concurrency=args.concurrency,
                      allow_test_only=args.allow_test_only, max_consecutive_infra=args.max_consecutive_infra,
                      progress_every_s=args.progress_every)
    asyncio.run(run(opts))


if __name__ == "__main__":
    main()
