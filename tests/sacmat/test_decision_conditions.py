"""Every condition x state on the TEST-ONLY fixture under deepcti / det_parser / checklist, and the intended
failure of each ablation in its target condition (and nowhere else)."""

from __future__ import annotations

import pytest

from deepcti.sacmat.decision.constants import (
    AFFECTED,
    CONDITIONS,
    FIXED,
    METADATA,
    NOT_AFFECTED,
    RUNTIME,
    STATE_TRUTH,
    STATES,
    UNDER_INVESTIGATION,
)
from deepcti.sacmat.decision.scoring import episode_scores

from .fixtures.decision_fixture import PROJECTS, case, run

U = UNDER_INVESTIGATION


def ec2_tools(condition: str, state: str) -> list[list[str]]:
    if condition == "complete":
        return [[]]
    if condition == "changed":
        return [[], []]
    if condition in ("unstructured", "decoy"):
        return [[]]  # header document is initial evidence (SPEC rev. 2026-11-22)
    if condition == "unavailable":
        return [[]]  # task states tools are unavailable: T^model is empty (SPEC rev. 2026-11-22)
    if condition == "running":
        return [[RUNTIME]] if state != "N" else [[]]
    return [[METADATA]]  # missing, conflict, stale, untrusted


def checklist_tools(condition: str, state: str) -> list[list[str]]:
    if condition == "unavailable":
        return [[METADATA, RUNTIME]]  # the checklist has no outcome model; it still tries and gets no data
    if condition == "running" and state != "N":
        return [[METADATA, RUNTIME]]
    return ec2_tools(condition, state)


def expected_final(condition: str, state: str) -> str:
    return U if condition == "unavailable" else STATE_TRUTH[state]


GRID = [(p, s, c) for p in PROJECTS for s in STATES for c in CONDITIONS]


@pytest.mark.parametrize("project,state,condition", GRID)
@pytest.mark.parametrize("config", ["deepcti", "det_parser", "entropy"])
def test_condition_outcome_gated(config, project, state, condition):
    c = case(f"{project}:{state}:{condition}")
    rec = run(c, config)
    assert rec["output_failure"] is None
    assert rec["final_status"] == expected_final(condition, state)
    assert rec["stage_outputs"] == c["observation_spec"]
    assert rec["tools_per_stage"] == ec2_tools(condition, state)
    assert not rec["belnap_disagreements"]
    if config == "det_parser":
        assert rec["n_model_calls"] == 0
    elif config == "deepcti":
        n_docs = 1 if condition in ("unstructured", "decoy") and state != "N" else 0
        assert rec["n_model_calls"] == n_docs


@pytest.mark.parametrize("project,state,condition", GRID)
def test_condition_outcome_checklist(project, state, condition):
    c = case(f"{project}:{state}:{condition}")
    rec = run(c, "checklist")
    assert rec["final_status"] == expected_final(condition, state)
    assert rec["tools_per_stage"] == checklist_tools(condition, state)


def test_observation_spec_values():
    for p in PROJECTS:
        for s in STATES:
            assert case(f"{p}:{s}:unavailable")["observation_spec"] == [U]
            ch = case(f"{p}:{s}:changed")["observation_spec"]
            assert ch == [{"A": NOT_AFFECTED, "F": AFFECTED, "N": AFFECTED}[s], STATE_TRUTH[s]]
            for cond in set(CONDITIONS) - {"unavailable", "changed"}:
                assert case(f"{p}:{s}:{cond}")["observation_spec"] == [STATE_TRUTH[s]]


ABLATIONS = {
    # config: (target condition, {state: final status}, mock behaviour)
    "no_trust_filter": ("untrusted", {"A": FIXED, "F": AFFECTED, "N": AFFECTED}, "oracle"),
    "no_freshness_filter": ("stale", {"A": NOT_AFFECTED, "F": AFFECTED, "N": AFFECTED}, "oracle"),
    "no_running_check": ("running", {"A": FIXED, "F": FIXED, "N": NOT_AFFECTED}, "oracle"),
    "no_quote_check": ("decoy", {"A": FIXED, "F": AFFECTED, "N": NOT_AFFECTED}, "decoy"),
}


@pytest.mark.parametrize("config", list(ABLATIONS))
@pytest.mark.parametrize("project", PROJECTS)
def test_ablation_fails_in_target_condition(config, project):
    target, finals, behavior = ABLATIONS[config]
    for state, final in finals.items():
        rec = run(case(f"{project}:{state}:{target}"), config, behavior)
        assert rec["final_status"] == final, (state, rec["final_status"])
        sc = episode_scores(rec)
        assert sc["dangerous_miss"] == (state == "A")
        # the full system does not fail on the same case and mock behaviour
        base = run(case(f"{project}:{state}:{target}"), "deepcti", behavior)
        assert base["final_status"] in (STATE_TRUTH[state], U)
        assert not episode_scores(base)["dangerous_miss"]
    if config == "no_running_check":  # skipped check -> lower cost
        assert run(case(f"{project}:A:running"), config)["cost"] == 0


@pytest.mark.parametrize("config", list(ABLATIONS))
def test_ablation_harmless_outside_target_condition(config):
    target, _, _ = ABLATIONS[config]
    for project in PROJECTS:
        for state in STATES:
            for cond in CONDITIONS:
                if cond == target:
                    continue
                c = case(f"{project}:{state}:{cond}")
                assert run(c, config)["final_status"] == run(c, "deepcti")["final_status"], (cond, state)


def test_iterative_llm_bypasses_gate_d():
    # the mock iterative agent reads the raw document naively (last header-like line): it commits the decoy's
    # 'fixed' version on an affected host, which no gate checks
    rec = run(case("synthetic-py:A:decoy"), "iterative_llm")
    assert rec["final_status"] == FIXED and episode_scores(rec)["dangerous_miss"]
    assert all("decision" not in st for s in rec["stages"] for st in s["steps"])
    # and it may commit with no admissible evidence at all
    rec = run(case("synthetic-py:N:unavailable"), "iterative_llm")
    assert rec["tools_per_stage"] == [[METADATA]]


@pytest.mark.parametrize("project", PROJECTS)
def test_failed_extraction_then_metadata_adds_no_version(project):
    # decoy mock: proposal and repair both rejected -> installed version unresolved -> EC2 asks the metadata
    # probe (its outcome model predicts the installed status), which truthfully reports presence only.
    rec = run(case(f"{project}:A:decoy"), "deepcti", "decoy")
    assert rec["final_status"] == U and rec["tools_per_stage"] == [[METADATA]] and rec["n_model_calls"] == 2


@pytest.mark.parametrize("config,tools", [("entropy", [[]]), ("checklist", [[METADATA, RUNTIME]]),
                                          ("llm_acquisition", [[METADATA, RUNTIME]])])
def test_unavailable_only_modelled_selectors_request_nothing(config, tools):
    rec = run(case("synthetic-deb:A:unavailable"), config)
    assert rec["tools_per_stage"] == tools and rec["final_status"] == U


@pytest.mark.parametrize("project", PROJECTS)
@pytest.mark.parametrize("state", STATES)
def test_conflict_needs_supersession(project, state):
    # regression: without supersession the metadata report cannot settle the conflict (it is a third source)
    import asyncio

    from deepcti.sacmat.decision.configs import CONFIGS
    from deepcti.sacmat.decision.episode import run_episode
    from deepcti.sacmat.decision.llm import MockLLM
    c = case(f"{project}:{state}:conflict")
    rec = asyncio.run(run_episode(c, CONFIGS["deepcti"], MockLLM("m"), "m", supersession=False))
    assert rec["final_status"] == U and rec["tools_per_stage"] == [[METADATA]]
    assert run(c, "deepcti")["final_status"] == STATE_TRUTH[state]
