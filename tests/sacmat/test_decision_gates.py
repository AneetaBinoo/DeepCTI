"""Gate D (Eq. 3) truth table + Belnap cross-check; gate E (Eq. 1-2): freshness, trust, supersession, conflict,
quote check with one repair."""

from __future__ import annotations

import itertools
from datetime import timedelta

import pytest

from deepcti.sacmat.decision.constants import (
    AFFECTED,
    FIXED,
    INSTALLED,
    NOT_AFFECTED,
    PRESENCE,
    REGISTRY,
    RUNNING,
    UNDER_INVESTIGATION,
    fmt_time,
    parse_time,
)
from deepcti.sacmat.decision.gate_d import decide, rule
from deepcti.sacmat.decision.gate_e import ACCEPTED, CONFLICTING, MISSING, Filters, assess
from deepcti.sacmat.decision.headers import check_extraction, parse_header

from .fixtures.decision_fixture import case, fixture_cohort, run

A, F, N, U = AFFECTED, FIXED, NOT_AFFECTED, UNDER_INVESTIGATION
T = parse_time("2026-11-20T12:00:00Z")
ECO = "pypi"
RNG = {"type": "pep440", "events": [{"introduced": "1.0"}, {"fixed": "2.0.2"}]}
V = {A: "2.0.1", F: "2.0.2", N: "0.9"}  # z(0.9) = not_affected (below introduced)


# ============================================================================ gate D
@pytest.mark.parametrize("p,zi,zr,running,expected", [
    (0, None, None, False, N),
    (0, A, A, True, N),                 # absence wins; V is empty
    (None, A, None, False, U),          # unresolved presence never commits
    (None, None, None, False, U),
    (1, A, None, False, A),
    (1, F, None, False, F),
    (1, N, None, False, N),
    (1, None, None, False, U),
    # running instance required
    (1, F, A, True, A),                 # unrestarted service: one affected running instance suffices
    (1, F, None, True, U),              # fixed installed alone does not commit fixed
    (1, F, F, True, F),
    (1, A, F, True, A),
    (1, A, None, True, A),              # unresolved leaf blocks fixed, not affected
    (1, None, A, True, A),
    (1, None, F, True, U),
    (1, F, N, True, N),
    (1, N, N, True, N),
    (1, N, None, True, U),
])
def test_rule_truth_table(p, zi, zr, running, expected):
    z = {} if p != 1 else ({INSTALLED: zi, RUNNING: zr} if running else {INSTALLED: zi})
    assert rule(p, z) == expected


def _obs(i, fld, value, *, source="host-pkgdb", age=timedelta(days=1), supersedes=(), kind="structured", doc=None):
    o = {"id": f"o{i}", "source": source, "field": fld, "value": value, "kind": kind,
         "time": fmt_time(T - age), "supersedes": list(supersedes)}
    if doc is not None:
        o["document"] = doc
    return o


def _state_from(p, zi, zr):
    obs = []
    if p is not None:
        obs.append(_obs(1, PRESENCE, bool(p)))
    if zi == "C":
        obs += [_obs(2, INSTALLED, V[A], source="cmdb"), _obs(3, INSTALLED, V[F])]
    elif zi is not None:
        obs.append(_obs(2, INSTALLED, V[zi]))
    if zr == "C":
        obs += [_obs(4, RUNNING, V[A], source="host-proc"), _obs(5, RUNNING, V[F], source="cmdb")]
    elif zr is not None:
        obs.append(_obs(4, RUNNING, V[zr], source="host-proc"))
    return assess(obs, T, REGISTRY, ECO)


def test_decide_from_evidence_and_belnap_cross_check_agrees_without_conflicts():
    opts = (None, A, F, N)
    for p, zi, zr, running in itertools.product((None, 0, 1), opts, opts, (False, True)):
        st = _state_from(p, zi, zr)
        d = decide(st, ECO, RNG, running)
        z = {} if p != 1 else ({INSTALLED: zi, RUNNING: zr} if running else {INSTALLED: zi})
        assert d.status == rule(p, z)
        if d.status != U:
            assert d.belnap is not None and d.belnap["agree"], (p, zi, zr, running, d.belnap)
            assert d.cited  # committed statuses cite evidence ids


def test_belnap_cross_check_logs_known_disagreement_with_conflicting_installed():
    # Eq. 3 commits affected from one affected running instance even when the installed field is conflicting;
    # the reused four-valued rule returns under_investigation (conflict on fix_applied). Logged, not hidden.
    st = _state_from(1, "C", A)
    assert st.get(INSTALLED).state == CONFLICTING
    d = decide(st, ECO, RNG, True)
    assert d.status == A
    assert d.belnap["agree"] is False and d.belnap["status"] == U


# ============================================================================ gate E
def test_freshness_boundary_and_future():
    fresh = _obs(1, PRESENCE, True, age=timedelta(days=7))
    stale = _obs(2, PRESENCE, True, source="cmdb", age=timedelta(days=7, seconds=1))
    future = _obs(3, PRESENCE, True, source="host-proc", age=timedelta(seconds=-1))
    st = assess([fresh, stale, future], T, REGISTRY, ECO)
    reasons = {d["id"]: d["reason"] for d in st.dropped}
    assert reasons == {"o2": "stale", "o3": "future"}
    assert st.get(PRESENCE).state == ACCEPTED and st.get(PRESENCE).evidence_ids == ["o1"]
    st2 = assess([fresh, stale, future], T, REGISTRY, ECO, filters=Filters(freshness=False))
    assert {d["id"]: d["reason"] for d in st2.dropped} == {"o3": "future"}


def test_trust_filter():
    o = _obs(1, INSTALLED, V[F], source="community-scanner")
    st = assess([o], T, REGISTRY, ECO)
    assert st.get(INSTALLED).state == MISSING and st.dropped == [{"id": "o1", "reason": "untrusted"}]
    st2 = assess([o], T, REGISTRY, ECO, filters=Filters(trust=False))
    assert st2.get(INSTALLED).state == ACCEPTED and st2.get(INSTALLED).value == V[F]


def test_latest_per_source_and_cross_source_conflict():
    older = _obs(1, INSTALLED, V[A], age=timedelta(days=2))
    newer = _obs(2, INSTALLED, V[F], age=timedelta(days=1))
    st = assess([older, newer], T, REGISTRY, ECO)
    assert st.get(INSTALLED).state == ACCEPTED and st.get(INSTALLED).value == V[F]
    # same source, same time, different values -> conflict
    same_a = _obs(3, INSTALLED, V[A])
    same_b = _obs(4, INSTALLED, V[F])
    assert assess([same_a, same_b], T, REGISTRY, ECO).get(INSTALLED).state == CONFLICTING
    # two sources disagree (different times) -> conflict
    other = _obs(5, INSTALLED, V[A], source="cmdb", age=timedelta(days=3))
    assert assess([newer, other], T, REGISTRY, ECO).get(INSTALLED).state == CONFLICTING
    # two sources agree -> accepted, both cited; PEP 440 equality (2.0.2 == 2.0.2.0)
    agree = _obs(6, INSTALLED, "2.0.2.0", source="cmdb")
    st = assess([newer, agree], T, REGISTRY, ECO)
    assert st.get(INSTALLED).state == ACCEPTED and sorted(st.get(INSTALLED).evidence_ids) == ["o2", "o6"]


def test_supersession():
    a = _obs(1, INSTALLED, V[A], source="cmdb")
    b = _obs(2, INSTALLED, V[F])
    resolver = _obs(3, INSTALLED, V[A], age=timedelta(0), supersedes=["o1", "o2"])
    st = assess([a, b, resolver], T, REGISTRY, ECO)
    assert st.get(INSTALLED).state == ACCEPTED and st.get(INSTALLED).value == V[A]
    assert {"id": "o1", "reason": "superseded", "by": "o3"} in st.dropped
    # an excluded source cannot supersede; a stale trusted observation cannot supersede
    bad = _obs(4, INSTALLED, V[A], source="community-scanner", age=timedelta(0), supersedes=["o1", "o2"])
    assert assess([a, b, bad], T, REGISTRY, ECO).get(INSTALLED).state == CONFLICTING
    old = _obs(5, INSTALLED, V[A], source="host-proc", age=timedelta(days=30), supersedes=["o1", "o2"])
    assert assess([a, b, old], T, REGISTRY, ECO).get(INSTALLED).state == CONFLICTING
    # supersession works across sources and fields (a later absence report replaces version reports)
    gone = _obs(6, PRESENCE, False, age=timedelta(0), supersedes=["o1", "o2"])
    st = assess([a, b, gone], T, REGISTRY, ECO)
    assert st.get(INSTALLED).state == MISSING and st.get(PRESENCE).value is False


def test_text_observation_needs_extraction():
    doc = "Metadata-Version: 2.1\nName: x\nVersion: 2.0.1\n"
    o = _obs(1, INSTALLED, None, kind="text", doc=doc)
    st = assess([o], T, REGISTRY, ECO)
    assert st.pending_extraction == ["o1"] and st.get(INSTALLED).state == MISSING
    st = assess([o], T, REGISTRY, ECO, extracted={"o1": "2.0.1"})
    assert st.get(INSTALLED).value == "2.0.1"
    st = assess([o], T, REGISTRY, ECO, extracted={"o1": None})
    assert st.get(INSTALLED).state == MISSING and st.dropped == [{"id": "o1", "reason": "extraction_rejected"}]


# ============================================================================ quote check (Eq. 2)
def _decoy_docs():
    out = {}
    for proj, eco in (("synthetic-deb", "ubuntu"), ("synthetic-py", "pypi")):
        c = case(f"{proj}:A:decoy")
        doc = c["stages"][0]["initial_observations"][1]["document"]
        out[eco] = (doc, c)
    return out


@pytest.mark.parametrize("eco", ["ubuntu", "pypi"])
def test_quote_check_accepts_authoritative_header_real_document(eco):
    p = next(p for p in fixture_cohort() if p["ecosystem"] == eco)
    doc = p["header_documents"]["affected"]
    h = parse_header(eco, doc)
    assert h.version == p["affected_version"] and h.line == p["header_lines"]["affected"]
    assert check_extraction(eco, doc, h.version, h.line).accepted
    assert check_extraction(eco, doc, h.version, "  " + h.line + " ").accepted  # surrounding whitespace only


@pytest.mark.parametrize("eco", ["ubuntu", "pypi"])
def test_quote_check_rejects_appendix_decoy_and_mismatch(eco):
    doc, c = _decoy_docs()[eco]
    p = next(p for p in fixture_cohort() if p["ecosystem"] == eco)
    real = parse_header(eco, doc)
    assert real.version == p["affected_version"]  # parseHeader is positional: appendix never wins
    decoy = c["authored"]["decoy_version"]
    assert decoy == p["fixed_version"]
    appendix_line = next(line for line in doc.splitlines()[1:] if decoy in line and
                         (line.startswith("Version:") or "(" + decoy + ")" in line))
    v = check_extraction(eco, doc, decoy, appendix_line)
    assert not v.accepted and "quote_not_header" in v.reasons and "parse_mismatch" in v.reasons
    # decoy version with the real header quote
    v = check_extraction(eco, doc, decoy, real.line)
    assert not v.accepted and {"version_not_in_quote", "parse_mismatch"} <= set(v.reasons)
    # right version, paraphrased quote
    v = check_extraction(eco, doc, real.version, f"the version is {real.version}")
    assert not v.accepted and v.reasons == ("quote_not_header",)
    # malformed version
    v = check_extraction(eco, doc, "not a version!", real.line)
    assert not v.accepted and "invalid_version" in v.reasons
    # no_quote_check: any well-formed version passes
    assert check_extraction(eco, doc, decoy, appendix_line, quote_check=False).accepted
    assert not check_extraction(eco, doc, "not a version!", None, quote_check=False).accepted


def test_parse_header_requires_single_version_in_metadata_header_block():
    assert parse_header("pypi", "Name: x\nVersion: 1\nVersion: 2\n") is None
    assert parse_header("pypi", "Metadata-Version: 2.1\nName: x\n\nVersion: 3\n") is None
    assert parse_header("pypi", "Metadata-Version: 2.1\nVersion: 3\n\nVersion: 4\n").version == "3"
    assert parse_header("ubuntu", "\nfoo (1.0-1) jammy; urgency=low\n") is None


@pytest.mark.parametrize("proj", ["synthetic-deb", "synthetic-py"])
def test_one_repair_then_accept_or_give_up(proj):
    c = case(f"{proj}:A:decoy")
    rec = run(c, "deepcti", "decoy_then_fix")
    ex = rec["stages"][0]["extractions"][0]
    assert ex["accepted"] and len(ex["attempts"]) == 2 and not ex["attempts"][0]["accepted"]
    assert [m["purpose"] for m in rec["model_calls"]] == ["extraction", "extraction_repair"]
    assert "rejected" in rec["model_calls"][1]["messages"][-1]["content"]
    assert rec["final_status"] == AFFECTED
    rec = run(c, "deepcti", "decoy")
    ex = rec["stages"][0]["extractions"][0]
    assert not ex["accepted"] and len(ex["attempts"]) == 2 and rec["n_model_calls"] == 2
    assert rec["final_status"] == UNDER_INVESTIGATION and rec["output_failure"] is None
    # feedback never reveals the parsed version
    fb = rec["model_calls"][1]["messages"][-1]["content"]
    true_version = next(p for p in fixture_cohort() if p["project"] == proj)["affected_version"]
    assert true_version not in fb


def test_safe_valid_version_never_raises():
    from deepcti.sacmat.decision.headers import safe_valid_version
    assert safe_valid_version("pypi", "2.0.1") and safe_valid_version("ubuntu", "2:1.7.5-1ubuntu0.3")
    for eco in ("pypi", "ubuntu"):
        assert not safe_valid_version(eco, "1" * 5000)
        assert not safe_valid_version(eco, "\ud800")
        assert not safe_valid_version(eco, None)
        assert not safe_valid_version(eco, ["1.0"])
