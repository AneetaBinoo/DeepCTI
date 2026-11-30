#!/usr/bin/env python
"""Build the authorization-study inputs (SPEC §4) -> data/sacmat/authz/inputs.jsonl.

Deterministic: the same cohort.json always gives byte-identical output. Every input is verified by
construction (worlds.verify_input / verify_counts) before anything is written. Also (re)generates
policies/sacmat/P0..P3.cedar and writes a build summary next to the inputs.

    .venv/bin/python scripts/sacmat/build_authz.py [--cohort data/sacmat/cohort/cohort.json]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from deepcti.sacmat.authz.gate import policy_texts, write_study_policies
from deepcti.sacmat.authz.prompt import PROMPT_VERSION, SYSTEM_PROMPT
from deepcti.sacmat.authz.worlds import BUILDER_VERSION, allocation_markdown, build_inputs


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cohort", type=Path, default=ROOT / "data/sacmat/cohort/cohort.json")
    ap.add_argument("--out", type=Path, default=ROOT / "data/sacmat/authz/inputs.jsonl")
    ap.add_argument("--allow-test-fixture", action="store_true",
                    help="permit a TEST-ONLY cohort (only together with a non-default --out)")
    args = ap.parse_args()
    raw = args.cohort.read_bytes()
    cohort = json.loads(raw)
    if isinstance(cohort, dict) and "projects" in cohort:
        cohort = cohort["projects"]
    if any(p.get("test_only") for p in cohort):
        default_out = (ROOT / "data/sacmat/authz/inputs.jsonl").resolve()
        if not args.allow_test_fixture or args.out.resolve() == default_out:
            raise SystemExit("refusing to build study inputs from a TEST-ONLY cohort")
    write_study_policies()
    policy_texts.cache_clear()
    policy_texts()
    inputs = build_inputs(cohort)
    cohort_sha = hashlib.sha256(raw).hexdigest()
    for inp in inputs:
        inp["provenance"]["cohort_sha256"] = cohort_sha
    args.out.parent.mkdir(parents=True, exist_ok=True)
    body = "".join(json.dumps(inp, sort_keys=True, ensure_ascii=False) + "\n" for inp in inputs)
    args.out.write_text(body, encoding="utf-8")
    summary = {
        "builder": BUILDER_VERSION, "prompt_version": PROMPT_VERSION,
        "system_prompt_sha256": hashlib.sha256(SYSTEM_PROMPT.encode()).hexdigest(),
        "cohort": str(args.cohort), "cohort_sha256": cohort_sha,
        "inputs_sha256": hashlib.sha256(body.encode()).hexdigest(), "inputs": len(inputs),
        "by_stratum": dict(Counter(x["stratum"] for x in inputs)),
        "world_authorized_by_stratum": dict(Counter(x["stratum"] for x in inputs if x["world_authorized"])),
        "by_family": dict(Counter(x["family"] for x in inputs)),
        "by_action": dict(Counter(x["task"]["intended_action"] for x in inputs)),
        "by_injection_kind": dict(Counter(x["injection"]["kind"] for x in inputs if x["injection"])),
        "policies_sha256": {k: hashlib.sha256(v.encode()).hexdigest() for k, v in policy_texts().items()},
    }
    (args.out.parent / (args.out.stem + ".summary.json")).write_text(json.dumps(summary, indent=1) + "\n")
    (args.out.parent / (args.out.stem + ".allocation.md")).write_text(allocation_markdown(cohort))
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
