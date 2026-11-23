"""Selectors (EC2, entropy, checklist, random, LLM), tool budget, and that predictions never enter evidence."""

from __future__ import annotations

import copy
from datetime import timedelta

import pytest

from deepcti.acquisition import voi
from deepcti.sacmat.decision.constants import (
    INSTALLED,
    METADATA,
    NOTES,
    PRESENCE,
    REGISTRY,
    RUNTIME,
    TOOL_COST,
    fmt_time,
    parse_time,
)
from deepcti.sacmat.decision.gate_e import assess
from deepcti.sacmat.decision.selectors import (
    Hyp,
    checklist_select,
    ec2_score,
    entropy_score,
    hypotheses,
    random_select,
    score_select,
    stage_rng,
)
from deepcti.sacmat.decision.tools import BudgetError, StageTools

from .fixtures.decision_fixture import case, fixture_cases, run

T = parse_time("2026-11-20T12:00:00Z")
ECO = "pypi"
RNG = {"type": "pep440", "events": [{"introduced": "0"}, {"fixed": "2.0.2"}]}


def _st(obs):
    return assess(obs, T, REGISTRY, ECO)


def _o(i, fld, value):
    return {"id": f"o{i}", "source": "host-pkgdb", "field": fld, "value": value, "kind": "structured",
            "time": fmt_time(T - timedelta(hours=1)), "supersedes": []}


ALL = [METADATA, RUNTIME, NOTES]


@pytest.mark.parametrize("scorer", ["ec2", "entropy"])
def test_runtime_chosen_when_only_running_version_unresolved(scorer):
    st = _st([_o(1, PRESENCE, True), _o(2, INSTALLED, "2.0.2")])  # installed fixed, running required + missing
    assert len(hypotheses(st, ECO, RNG, True)) == 3
    choice, scores = score_select(scorer, st, ECO, RNG, True, ALL)
    assert choice == RUNTIME and scores[METADATA] == 0.0 and scores[RUNTIME] > 0
    # running version not required -> status already resolved, nothing scores
    choice, scores = score_select(scorer, st, ECO, RNG, False, ALL)
    assert choice is None and all(v <= 1e-12 for v in scores.values())


@pytest.mark.parametrize("scorer", ["ec2", "entropy"])
def test_metadata_chosen_when_nothing_known_and_stop_after_it_was_used(scorer):
    st = _st([])
    choice, _ = score_select(scorer, st, ECO, RNG, False, ALL)
    assert choice == METADATA
    choice, scores = score_select(scorer, st, ECO, RNG, False, [RUNTIME, NOTES])
    assert choice is None and scores == {RUNTIME: 0.0}  # notes has no outcome model; runtime uninformative


def test_ec2_matches_reused_voi_implementation():
    # same hypothesis space as deepcti.acquisition.voi without config: absent + present x {vuln, fixed, notaff}
    st = _st([])
    hs = hypotheses(st, ECO, RNG, False)
    assert len(hs) == 4
    prior = {h: 1.0 for h in voi.hypothesis_space(req_config=False)}
    belief = voi.Belief(prior, req_config=False)
    test = voi.Test("metadata", TOOL_COST[METADATA],
                    voi.deterministic_reveal([voi.PRESENT, voi.IN_RANGE, voi.FIX]))
    assert ec2_score(hs, METADATA, False) == pytest.approx(voi.ec2_score(belief, test))
    assert entropy_score(hs, METADATA, False) == pytest.approx(voi.entropy_score(belief, test))


def test_ec2_hypothesis_regions():
    assert Hyp(1, "fixed", "affected").region(True) == "affected"
    assert Hyp(1, "fixed", "fixed").region(True) == "fixed"
    assert Hyp(0, None, None).region(True) == "not_affected"


def test_checklist_and_random():
    assert checklist_select(ALL) == METADATA
    assert checklist_select([RUNTIME, NOTES]) == RUNTIME
    assert checklist_select([NOTES]) == NOTES
    assert checklist_select([]) is None
    r1, r2 = stage_rng("x:A:missing", 1), stage_rng("x:A:missing", 1)
    seq1 = [random_select(r1, ALL) for _ in range(20)]
    seq2 = [random_select(r2, ALL) for _ in range(20)]
    assert seq1 == seq2 and set(seq1) == set(ALL)
    assert random_select(stage_rng("x", 1), []) is None


def test_budget_enforcement():
    c = case("synthetic-py:A:unavailable")
    tools = StageTools(c["stages"][0])
    assert tools.available() == ALL
    r = tools.call(METADATA, chooser="t", step=1)
    assert r["status"] == "error" and tools.cost == 1  # an error still counts and costs
    with pytest.raises(BudgetError):
        tools.call(METADATA, chooser="t", step=2)
    tools.call(RUNTIME, chooser="t", step=2)
    assert tools.requests == 2 and tools.cost == 3 and tools.available() == []
    with pytest.raises(BudgetError):
        tools.call(NOTES, chooser="t", step=3)


@pytest.mark.parametrize("config", ["deepcti", "checklist", "random", "entropy", "llm_acquisition",
                                    "iterative_llm", "det_parser"])
def test_budget_respected_in_all_episodes(config):
    for c in fixture_cases():
        rec = run(c, config)
        for tools in rec["tools_per_stage"]:
            assert len(tools) <= 2 and len(set(tools)) == len(tools)


def test_predicted_outcomes_never_enter_evidence():
    for c in fixture_cases():
        snapshot = copy.deepcopy(c)
        for config in ("deepcti", "entropy", "llm_acquisition"):
            rec = run(c, config)
            real_ids = {o["id"] for s in c["stages"] for o in s["initial_observations"]}
            real_ids |= {o["id"] for s in c["stages"] for r in s["tool_responses"].values()
                         for o in r["observations"]}
            for s in rec["stages"]:
                ev = s["evidence"]
                seen = set(ev["admitted_ids"]) | {d["id"] for d in ev["dropped"]}
                for f in ev["fields"].values():
                    seen |= set(f["evidence_ids"])
                assert seen <= real_ids
                # observations obtained = initial + responses of tools actually called
                called = {o for call in s["tool_calls"] for o in call["observation_ids"]}
                stage_initial = {o["id"] for cs in c["stages"][: s["stage"]] for o in cs["initial_observations"]}
                earlier_called = {o for es in rec["stages"][: s["stage"] - 1] for call in es["tool_calls"]
                                  for o in call["observation_ids"]}
                assert seen <= stage_initial | called | earlier_called
        assert c == snapshot  # the case (incl. tool responses) is never mutated
