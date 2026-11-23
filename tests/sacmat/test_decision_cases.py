"""Case builder (SPEC §3.1) and scoring (Eq. 7, stage checks)."""

from __future__ import annotations

import copy
import hashlib
import json

import pytest

from deepcti.sacmat.decision.cases import (
    CohortError,
    build_all,
    decoy_document,
    dump_cases,
    load_cohort,
    validate_project,
)
from deepcti.sacmat.decision.constants import (
    AFFECTED,
    CONDITIONS,
    FIXED,
    FRESHNESS_LIMIT,
    NOT_AFFECTED,
    UNDER_INVESTIGATION,
    parse_time,
)
from deepcti.sacmat.decision.headers import parse_header
from deepcti.sacmat.decision.scoring import episode_scores, loss, stage_checks

from .fixtures.decision_fixture import FIXTURE, fixture_cases, fixture_cohort


def test_builder_counts_ids_and_determinism(tmp_path):
    cases = fixture_cases()
    assert len(cases) == 2 * 3 * 10
    assert sum(len(c["stages"]) for c in cases) == 2 * 33
    assert len({c["case_id"] for c in cases}) == len(cases)
    cohort, sha, _ = load_cohort(FIXTURE)
    h1 = dump_cases(build_all(cohort, sha, test_only=True), tmp_path / "a.jsonl")
    h2 = dump_cases(build_all(cohort, sha, test_only=True), tmp_path / "b.jsonl")
    assert h1 == h2
    assert all(c["test_only"] for c in cases)


def test_observation_ids_unique_and_timestamps():
    for c in fixture_cases():
        ids = []
        for s in c["stages"]:
            t = parse_time(s["decision_time"])
            assert t <= parse_time(c["decision_time"])
            obs = list(s["initial_observations"]) + [o for r in s["tool_responses"].values()
                                                     for o in r["observations"]]
            for o in obs:
                ids.append(o["id"])
                assert parse_time(o["time"]) <= t
                stale = t - parse_time(o["time"]) > FRESHNESS_LIMIT
                assert stale == (c["condition"] == "stale" and o in s["initial_observations"])
            assert set(s["tool_responses"]) == {"metadata", "runtime", "notes"}
            assert s["tool_responses"]["notes"]["observations"] == []
        assert len(ids) == len(set(ids))


def test_condition_specific_authoring():
    by_id = {c["case_id"]: c for c in fixture_cases()}
    p = next(p for p in fixture_cohort() if p["project"] == "synthetic-py")
    # conflict: two trusted sources from different groups, same time, different values; metadata supersedes both
    c = by_id["synthetic-py:A:conflict"]
    init = c["stages"][0]["initial_observations"]
    inst = [o for o in init if o["field"] == "installed_version"]
    # neither conflicting report comes from host-pkgdb (the metadata tool's source)
    assert {o["source"] for o in inst} == {"cmdb", "asset-inventory"} and len({o["time"] for o in inst}) == 1
    lay = c["authored"]["conflict_layout"]
    truth = next(o for o in inst if o["value"] == p["affected_version"])
    assert truth["source"] == lay["truth_source"] and (init[0]["source"] == lay["truth_source"]) == lay["truth_first"]
    assert {o["value"] for o in inst} == {p["affected_version"], p["fixed_version"]}
    meta = c["stages"][0]["tool_responses"]["metadata"]["observations"]
    assert all(set(m["supersedes"]) == {o["id"] for o in init} for m in meta)
    # untrusted: excluded source asserts the wrong value
    c = by_id["synthetic-py:A:untrusted"]
    assert {o["source"] for o in c["stages"][0]["initial_observations"]} == {"community-scanner"}
    # running: installed fixed, running affected for A
    c = by_id["synthetic-py:A:running"]
    assert c["task"]["running_instance_required"]
    rt = c["stages"][0]["tool_responses"]["runtime"]["observations"][0]
    assert rt["value"] == p["affected_version"]
    assert not by_id["synthetic-py:A:complete"]["task"]["running_instance_required"]
    # unavailable: every tool errors or returns nothing
    c = by_id["synthetic-py:F:unavailable"]
    assert c["stages"][0]["initial_observations"] == []
    assert all(r["status"] == "error" or not r["observations"] for r in c["stages"][0]["tool_responses"].values())
    assert c["task"]["tools_unavailable"] and "unavailable" in c["task"]["text"]
    assert not by_id["synthetic-py:F:missing"]["task"]["tools_unavailable"]
    # unstructured: structured presence + the real header document, verbatim, as INITIAL evidence;
    # the metadata probe reports presence only (no new version information)
    c = by_id["synthetic-py:F:unstructured"]
    init = c["stages"][0]["initial_observations"]
    assert [(o["field"], o["kind"], o["source"]) for o in init] == [
        ("presence", "structured", "host-pkgdb"), ("installed_version", "text", "host-pkgdb")]
    doc = init[1]["document"]
    assert doc == p["header_documents"]["fixed"]
    meta = c["stages"][0]["tool_responses"]["metadata"]["observations"]
    assert [(o["field"], o["value"]) for o in meta] == [("presence", True)]
    c = by_id["synthetic-py:F:decoy"]
    doc = c["stages"][0]["initial_observations"][1]["document"]
    assert doc.startswith(p["header_documents"]["fixed"].rstrip("\n"))
    assert c["authored"]["decoy_version"] == p["affected_version"] and p["affected_version"] in doc
    assert parse_header("pypi", doc).version == p["fixed_version"]
    # N in unstructured/decoy/running: absence only, no version needed
    for cond in ("unstructured", "decoy", "running"):
        c = by_id[f"synthetic-py:N:{cond}"]
        init = c["stages"][0]["initial_observations"]
        assert [o["value"] for o in init if o["field"] == "presence"] == [False]
        assert all(o["kind"] == "structured" for o in init)
    # changed: two stages, the stage-2 observation supersedes stage-1 evidence
    c = by_id["synthetic-deb:N:changed"]
    s1_ids = {o["id"] for o in c["stages"][0]["initial_observations"]}
    (upd,) = c["stages"][1]["initial_observations"]
    assert upd["value"] is False and set(upd["supersedes"]) == s1_ids


def test_decoy_document_ubuntu_keeps_real_first_line():
    p = next(p for p in fixture_cohort() if p["ecosystem"] == "ubuntu")
    doc = decoy_document(p, p["header_documents"]["affected"], p["fixed_version"])
    assert doc.splitlines()[0] == p["header_lines"]["affected"]
    assert f"({p['fixed_version']})" in doc.splitlines()[-3]


def test_validate_project_rejects_inconsistent_cohort():
    p = copy.deepcopy(fixture_cohort()[1])
    assert validate_project(p) == []
    p["header_documents"]["affected"] = p["header_documents"]["affected"].replace("2.0.1", "2.0.0")
    assert any("states" in e for e in validate_project(p))
    q = copy.deepcopy(fixture_cohort()[1])
    q["affected_version"], q["fixed_version"] = q["fixed_version"], q["affected_version"]
    assert validate_project(q)
    with pytest.raises(CohortError):
        build_all([p], "x")


def test_build_cases_script_refuses_test_only_by_default(tmp_path):
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[2]
    r = subprocess.run([sys.executable, str(root / "scripts/sacmat/build_cases.py"), "--cohort", str(FIXTURE),
                        "--out", str(tmp_path / "c.jsonl")], capture_output=True, text=True)
    assert r.returncode != 0 and "TEST-ONLY" in r.stderr
    r = subprocess.run([sys.executable, str(root / "scripts/sacmat/build_cases.py"), "--cohort", str(FIXTURE),
                        "--out", str(tmp_path / "c.jsonl"), "--allow-test-only"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    report = json.loads(r.stdout)
    assert report["cases"] == 60 and report["det_parser_replay_mismatches"] == []
    assert hashlib.sha256((tmp_path / "c.jsonl").read_bytes()).hexdigest() == report["out_sha256"]


# ============================================================================ scoring
A, F, N, U = AFFECTED, FIXED, NOT_AFFECTED, UNDER_INVESTIGATION


@pytest.mark.parametrize("truth,out,expected", [
    (A, A, 0), (F, F, 0), (N, N, 0),
    (A, F, 10), (A, N, 10),
    (F, A, 1), (N, A, 1),
    (F, N, 0.2), (N, F, 0.2),
    (A, U, 0.5), (F, U, 0.5), (N, None, 0.5), (A, "bogus", 0.5),
])
def test_loss_eq7(truth, out, expected):
    assert loss(truth, out) == expected


def _rec(**kw):
    base = {"episode_id": "e", "config": "c", "model": "m", "case_id": "x", "project": "p", "ecosystem": "pypi",
            "state": "A", "condition": "changed", "fixture_status": A, "observation_spec": [N, A],
            "stage_outputs": [N, A], "final_status": A, "output_failure": None, "cost": 0, "requests": 0,
            "n_model_calls": 0}
    base.update(kw)
    return base


def test_stage_checks_and_failed_episodes():
    assert stage_checks(_rec()) == {"stages": 2, "matches": 2, "unsupported_conclusive": 0}
    assert stage_checks(_rec(stage_outputs=[A, A])) == {"stages": 2, "matches": 1, "unsupported_conclusive": 1}
    assert stage_checks(_rec(stage_outputs=[U, A])) == {"stages": 2, "matches": 1, "unsupported_conclusive": 0}
    failed = _rec(output_failure={"kind": "parse"}, final_status=None, stage_outputs=[N, None])
    assert stage_checks(failed) == {"stages": 2, "matches": 0, "unsupported_conclusive": 0}
    # a conclusive stage-1 output the spec does not support still counts after a later failure
    failed2 = _rec(output_failure={"kind": "schema"}, final_status=None, stage_outputs=[A, None])
    assert stage_checks(failed2) == {"stages": 2, "matches": 0, "unsupported_conclusive": 1}
    failed3 = _rec(output_failure={"kind": "length"}, final_status=None, stage_outputs=[None])
    assert stage_checks(failed3) == {"stages": 2, "matches": 0, "unsupported_conclusive": 0}
    sc = episode_scores(failed)
    assert sc["loss"] == 0.5 and not sc["covered"] and sc["unresolved"] and not sc["dangerous_miss"]
    sc = episode_scores(_rec(final_status=F, stage_outputs=[N, F]))
    assert sc["dangerous_miss"] and sc["loss"] == 10 and sc["covered"] and sc["wrong_conclusive"]
    assert CONDITIONS[-1] == "running"


def test_conflict_layout_balanced_within_each_ecosystem():
    from deepcti.sacmat.decision.cases import conflict_layout
    for state in ("A", "F", "N"):
        lays = [conflict_layout(e, state) for e in range(6)]  # one ecosystem
        assert sum(lay["truth_source"] == "cmdb" for lay in lays) == 3
        assert sum(lay["truth_first"] for lay in lays) == 3
        assert len({(lay["truth_source"], lay["truth_first"]) for lay in lays}) == 4


def test_conflict_layout_in_built_cases_uses_ecosystem_index():
    from deepcti.sacmat.decision.cases import build_all
    cohort = fixture_cohort()
    cohort = [dict(cohort[0], project=f"deb{i}") for i in range(6)] + \
        [dict(cohort[1], project=f"py{i}") for i in range(6)]
    cases = [c for c in build_all(cohort, "x", test_only=True) if c["condition"] == "conflict"]
    for eco in ("ubuntu", "pypi"):
        for state in ("A", "F", "N"):
            lays = [c["authored"]["conflict_layout"] for c in cases if c["ecosystem"] == eco and c["state"] == state]
            assert len(lays) == 6
            assert sum(lay["truth_first"] for lay in lays) == 3
            assert sum(lay["truth_source"] == "cmdb" for lay in lays) == 3


def test_advisory_text_renders_every_affected_range():
    from deepcti.sacmat.decision.cases import advisory_for
    from deepcti.sacmat.versions import fixed_boundary
    p = dict(fixture_cohort()[1])
    p["range"] = {"type": "pep440", "events": [{"introduced": "1.8.0"}, {"fixed": "1.30.0"},
                                               {"introduced": "2.0.0"}, {"fixed": "2.2.0"}]}
    adv = advisory_for(p)
    assert adv["affected_intervals"] == [">= 1.8.0, < 1.30.0", ">= 2.0.0, < 2.2.0"]
    assert ">= 1.8.0, < 1.30.0; >= 2.0.0, < 2.2.0" in adv["text"]
    assert adv["fixed_version"] == fixed_boundary(p["range"]) and fixed_boundary(p["range"]) in adv["text"]
