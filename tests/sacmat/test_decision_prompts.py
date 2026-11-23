"""Answer-leak guard: no prompt a model can see may reveal the case id, project/state/condition labels, the state
letter, or the number of stages. Renders every prompt actually sent (mock runs of every LLM configuration, incl.
repair turns) plus iterative prompts with every tool response, for the fixture and, when built, all 360 real cases.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path

import pytest

from deepcti.sacmat.decision.cases import load_cases
from deepcti.sacmat.decision.configs import CONFIGS
from deepcti.sacmat.decision.constants import CONDITIONS, TOOLS
from deepcti.sacmat.decision.episode import run_episode
from deepcti.sacmat.decision.llm import MockLLM
from deepcti.sacmat.decision.prompts import iterative_messages
from deepcti.sacmat.decision.tools import StageTools

from .fixtures.decision_fixture import fixture_cases

REAL = Path(__file__).resolve().parents[2] / "data/sacmat/decision/cases.jsonl"

# Fixed template phrases that legitimately contain a condition word (they appear for every case, or are content
# the spec requires to be shown: trust labels, field states, the running-instance task, unavailable tools).
ALLOWED = [
    r"running (?:process(?:es)?|service|instance|version)",
    r"running when the task says",
    r"\(untrusted\)", r"untrusted \(excluded\)", r"is untrusted data",
    r"are stale",
    r"\]: missing", r"\]: CONFLICTING",
    r"reported unavailable for this host",
]
CONDITION_RE = re.compile(r"\b(" + "|".join(CONDITIONS) + r")\b", re.IGNORECASE)
STATE_RE = re.compile(r"(?::[AFN]:|:[AFN]\b|/[AFN]/|\bstate [AFN]\b|\b[AFN]-state\b)")
STAGE_TOTAL_RE = re.compile(r"stage \d+ of \d+", re.IGNORECASE)
OBS_ID_RE = re.compile(r"\bobs-[0-9a-f]+\b")


def _scrub(text: str, case: dict, docs: list[str]) -> str:
    for d in sorted(docs, key=len, reverse=True):
        text = text.replace(d, " ")
    for name in {case["package"], case["project"], case["advisory"].get("source_package") or ""} - {""}:
        text = text.replace(name, " ")
    for pat in ALLOWED:
        text = re.sub(pat, " ", text, flags=re.IGNORECASE)
    return text


def _check(text: str, case: dict, docs: list[str]) -> None:
    assert case["case_id"] not in text
    assert f"{case['project']}:" not in text
    assert not STAGE_TOTAL_RE.search(text), STAGE_TOTAL_RE.search(text).group(0)
    for oid in OBS_ID_RE.findall(text):
        assert re.fullmatch(r"obs-[0-9a-f]{10}", oid), oid
    scrubbed = _scrub(text, case, docs)
    m = CONDITION_RE.search(scrubbed)
    assert m is None, (case["case_id"], scrubbed[max(0, m.start() - 80): m.end() + 80])
    m = STATE_RE.search(scrubbed)
    assert m is None, (case["case_id"], scrubbed[max(0, m.start() - 80): m.end() + 80])


def _prompts_for(case: dict) -> list[str]:
    out = []
    for config, behavior in (("deepcti", "oracle"), ("deepcti", "decoy_then_fix"), ("deepcti", "garbage"),
                             ("no_quote_check", "decoy"), ("llm_acquisition", "oracle"),
                             ("iterative_llm", "oracle"), ("iterative_llm", "stop")):
        rec = asyncio.run(run_episode(case, CONFIGS[config], MockLLM("m", behavior), "m"))
        out += [m["content"] for c in rec["model_calls"] for m in c["messages"]]
    # iterative prompts after every tool, including the later stages
    E: list[dict] = []
    for st in case["stages"]:
        E += st["initial_observations"]
        tools = StageTools(st)
        for i, t in enumerate(TOOLS[:2]):
            r = tools.call(t, chooser="x", step=i + 1)
            E += r["observations"]
            out += [m["content"] for m in iterative_messages(case, st, E, tools.calls, tools.available(),
                                                             2 - tools.requests, "fixed" if st["stage"] > 1 else None)]
    return out


def _docs(case: dict) -> list[str]:
    docs = []
    for st in case["stages"]:
        for o in st["initial_observations"]:
            if o.get("document"):
                docs.append(o["document"])
        for r in st["tool_responses"].values():
            docs += [o["document"] for o in r["observations"] if o.get("document")]
    return docs


def _all_ids(case: dict) -> list[str]:
    ids = [o["id"] for st in case["stages"] for o in st["initial_observations"]]
    ids += [o["id"] for st in case["stages"] for r in st["tool_responses"].values() for o in r["observations"]]
    return ids


def _run_all(cases: list[dict]) -> int:
    n = 0
    for case in cases:
        docs = _docs(case)
        for oid in _all_ids(case):
            assert re.fullmatch(r"obs-[0-9a-f]{10}", oid)
        for text in _prompts_for(case):
            _check(text, case, docs)
            n += 1
    return n


def test_no_leak_fixture():
    assert _run_all(fixture_cases()) > 500


@pytest.mark.skipif(not REAL.exists(), reason="data/sacmat/decision/cases.jsonl not built")
def test_no_leak_real_cases():
    cases = load_cases(REAL)
    assert len(cases) == 360
    assert _run_all(cases) > 3000
    # opaque ids are unique across the whole case set
    ids = [i for c in cases for i in _all_ids(c)]
    assert len(ids) == len(set(ids))


def test_guard_catches_leaks():
    case = fixture_cases()[0]
    for bad in (f"see {case['case_id']}", "obs synthetic-deb:A:x", "stage 1 of 2", "the stale report",
                "condition: decoy", "state A"):
        with pytest.raises(AssertionError):
            _check(bad, case, [])
