#!/usr/bin/env python
"""Build data/sacmat/decision/cases.jsonl (360 cases) from data/sacmat/cohort/cohort.json (SPEC §3.1).

Deterministic. Validates the cohort (header documents parse to the artifact versions, versions sit on the right
side of the advisory boundary), builds the cases, then checks them: case count, stage count, and a replay of
every case under the deterministic configuration det_parser, whose final status must equal the fixture status
and whose stage outputs must equal the observation specification (the specification itself is written from
explicit per-condition rules, not from the gate code).

Usage:
  .venv/bin/python scripts/sacmat/build_cases.py [--cohort PATH] [--out PATH] [--allow-test-only]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from deepcti.sacmat.decision.cases import build_all, dump_cases, load_cohort
from deepcti.sacmat.decision.configs import CONFIGS
from deepcti.sacmat.decision.episode import run_episode


def check(cases: list[dict], n_projects: int) -> dict:
    n_stages = sum(len(c["stages"]) for c in cases)
    report = {
        "cases": len(cases), "stages": n_stages,
        "by_state": dict(Counter(c["state"] for c in cases)),
        "by_condition": dict(Counter(c["condition"] for c in cases)),
        "fixture": dict(Counter(c["fixture_status"] for c in cases)),
    }
    assert len(cases) == n_projects * 30, report
    assert n_stages == n_projects * 33, report

    async def replay():
        bad = []
        for c in cases:
            rec = await run_episode(c, CONFIGS["det_parser"], None, "validation")
            if rec["final_status"] != c["fixture_status"] and c["condition"] != "unavailable":
                bad.append((c["case_id"], "final", rec["final_status"], c["fixture_status"]))
            if rec["stage_outputs"] != c["observation_spec"]:
                bad.append((c["case_id"], "stages", rec["stage_outputs"], c["observation_spec"]))
            if rec["belnap_disagreements"]:
                bad.append((c["case_id"], "belnap", rec["belnap_disagreements"]))
        return bad

    bad = asyncio.run(replay())
    report["det_parser_replay_mismatches"] = bad
    return report


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cohort", type=Path, default=ROOT / "data/sacmat/cohort/cohort.json")
    ap.add_argument("--out", type=Path, default=ROOT / "data/sacmat/decision/cases.jsonl")
    ap.add_argument("--allow-test-only", action="store_true",
                    help="permit a TEST-ONLY fixture cohort (output must not be the real cases path)")
    args = ap.parse_args()

    cohort, sha, test_only = load_cohort(args.cohort)
    real_out = (ROOT / "data/sacmat/decision/cases.jsonl").resolve()
    if test_only:
        if not args.allow_test_only:
            sys.exit("cohort is marked TEST-ONLY; refusing (use --allow-test-only with a non-default --out)")
        if args.out.resolve() == real_out:
            sys.exit("refusing to write TEST-ONLY cases to the real cases path")
    cases = build_all(cohort, sha, test_only=test_only)
    report = check(cases, len(cohort))
    if report["det_parser_replay_mismatches"]:
        print(json.dumps(report, indent=2), file=sys.stderr)
        sys.exit("validation failed; cases not written")
    out_sha = dump_cases(cases, args.out)
    report.update({"cohort": str(args.cohort), "cohort_sha256": sha, "out": str(args.out), "out_sha256": out_sha,
                   "test_only": test_only})
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
