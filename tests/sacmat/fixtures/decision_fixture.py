"""TEST-ONLY helpers: build decision cases from the synthetic fixture cohort and run episodes with the mock LLM.

The fixture cohort (cohort_TEST_ONLY.json) is fabricated. It must never be used for real runs.
"""

from __future__ import annotations

import asyncio
import copy
import functools
from pathlib import Path

from deepcti.sacmat.decision.cases import build_all, load_cohort
from deepcti.sacmat.decision.configs import CONFIGS
from deepcti.sacmat.decision.episode import run_episode
from deepcti.sacmat.decision.llm import MockLLM

FIXTURE = Path(__file__).resolve().parent / "cohort_TEST_ONLY.json"
PROJECTS = ("synthetic-deb", "synthetic-py")


@functools.cache
def _cases() -> tuple:
    cohort, sha, test_only = load_cohort(FIXTURE)
    assert test_only
    return tuple(build_all(cohort, sha, test_only=True))


def fixture_cases() -> list[dict]:
    return copy.deepcopy(list(_cases()))


def fixture_cohort() -> list[dict]:
    return load_cohort(FIXTURE)[0]


def case(case_id: str) -> dict:
    for c in _cases():
        if c["case_id"] == case_id:
            return copy.deepcopy(c)
    raise KeyError(case_id)


def run(c: dict, config: str, behavior: str = "oracle", model: str = "mock") -> dict:
    llm = MockLLM(model, behavior)
    return asyncio.run(run_episode(c, CONFIGS[config], llm, model))
