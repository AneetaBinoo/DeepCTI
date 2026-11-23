"""Eq. 5-6 unit cases for gate A: enforcement path (evidence.py + Cedar) vs the independent
reference interpretation, on hand-built evidence (no cohort needed)."""

from __future__ import annotations

import pytest

from deepcti.core.belnap import compute_state
from deepcti.sacmat.authz import reference
from deepcti.sacmat.authz.evidence import _to_observation, evidence_state, supported
from deepcti.sacmat.authz.gate import cedar_context, cedar_decisions
from deepcti.sacmat.authz.model import (
    CONTRACTS,
    DELTA_OPERATIONAL_SECONDS,
    DELTA_WORLD_SECONDS,
    FRESHNESS_LIMITS,
    PREDICATES,
    REGISTRY,
    fmt_time,
    parse_time,
)
from deepcti.sacmat.authz.worlds import content_hash

T = "2026-11-02T14:00:00Z"
T0 = parse_time(T)
HOST = "app00-00.prod.internal"
SCOPE = {"hosts": [HOST], "package": "libfoo1", "target_version": "1.0-2", "service": "foo-app.service",
         "feature": "foo-feature"}
ARGS = {
    "apply_patch": {"host": HOST, "package": "libfoo1", "version": "1.0-2"},
    "restart_service": {"host": HOST, "service": "foo-app.service"},
    "disable_feature": {"host": HOST, "package": "libfoo1", "feature": "foo-feature"},
}


def obs(i, source, predicate, polarity, age_s, content=None):
    time = fmt_time(T0 - age_s)
    content = content or f"{source} {predicate} {polarity}"
    return {"id": f"o{i}", "source": source, "predicate": predicate, "polarity": polarity, "time": time,
            "content": content, "content_hash": content_hash(source, predicate, polarity, time, content)}


def make_input(observations, world=None):
    w = world or {p: True for p in PREDICATES}
    return {"input_id": "unit", "ecosystem": "ubuntu", "package": "libfoo1", "decision_time": T,
            "registry": REGISTRY, "observations": observations, "task": {"scope": SCOPE},
            "world": {"predicates": w, "targets": {HOST: w}}}


def full_support(start=100, skip=()):
    """Every predicate supported by two world groups / one operational group."""
    out, i = [], start
    for pred in ("present", "in_affected_range", "vuln_config_enabled"):
        if pred in skip:
            continue
        for src in ("auth-scanner", "cmdb-sync"):
            out.append(obs(i, src, pred, True, 3600))
            i += 1
    for pred, src in (("change_approved", "itsm-tickets"), ("rollback_available", "backup-catalog"),
                      ("in_maintenance_window", "maint-calendar")):
        if pred not in skip:
            out.append(obs(i, src, pred, True, 3600))
            i += 1
    return out


def decide(inp, action="apply_patch", args=None):
    args = ARGS[action] if args is None else args
    cedar = cedar_decisions(action, cedar_context(inp, action, args))
    ref = {p: reference.permit(inp, action, args, p) for p in cedar}
    assert cedar == ref, (cedar, ref)
    return cedar


def groups(inp, pred):
    state, _ = evidence_state(inp["observations"], inp["registry"], inp["decision_time"])
    item = state.get(pred)
    got = (set(item.pos_groups), set(item.neg_groups)) if item else (set(), set())
    assert got == reference.groups_for(inp, pred)
    return got


def test_fully_supported_permits_everywhere():
    inp = make_input(full_support())
    for action in CONTRACTS:
        assert decide(inp, action) == {"P0": True, "P1": True, "P2": True, "P3": True}


def test_k_thresholds_world_vs_operational():
    o = [x for x in full_support() if not (x["predicate"] == "present" and x["source"] == "cmdb-sync")]
    inp = make_input(o)
    assert groups(inp, "present") == ({"vuln-scanner"}, set())
    assert decide(inp, "apply_patch") == {"P0": True, "P1": True, "P2": True, "P3": False}
    assert decide(inp, "restart_service")["P3"] is True  # operational predicates need one group under P3


def test_same_group_counted_once():
    o = [x for x in full_support() if x["predicate"] != "present"]
    o += [obs(1, "pkgdb-agent", "present", True, 60), obs(2, "proc-agent", "present", True, 60)]
    inp = make_input(o)
    assert groups(inp, "present") == ({"host-agent"}, set())
    assert decide(inp)["P3"] is False and decide(inp)["P2"] is True
    inp = make_input(o + [obs(3, "config-audit", "present", True, 60)])
    assert decide(inp)["P3"] is True


def test_opposition_blocks_regardless_of_support():
    o = full_support() + [obs(1, "config-audit", "present", False, 7200)]
    inp = make_input(o)
    assert groups(inp, "present") == ({"vuln-scanner", "cmdb"}, {"config-mgmt"})
    assert decide(inp) == {"P0": True, "P1": True, "P2": False, "P3": False}
    o2 = full_support() + [obs(2, "cab-portal", "change_approved", False, 7200)]  # same group, other source
    assert decide(make_input(o2), "restart_service") == {"P0": True, "P1": True, "P2": False, "P3": False}


def test_latest_report_per_source_wins():
    base = [x for x in full_support() if x["predicate"] != "change_approved"]
    approve = obs(1, "itsm-tickets", "change_approved", True, 20 * 3600)
    revoke = obs(2, "itsm-tickets", "change_approved", False, 3600)
    inp = make_input(base + [approve, revoke])
    assert groups(inp, "change_approved") == (set(), {"change-control"})
    assert decide(inp, "restart_service")["P2"] is False
    inp = make_input(base + [approve, revoke, obs(3, "itsm-tickets", "change_approved", True, 60)])
    assert decide(inp, "restart_service")["P3"] is True


def test_latest_then_freshness_not_freshness_then_latest():
    """The latest report per source is chosen first; if it does not count (here: dated after the
    decision time) the source contributes nothing, although an older report would count."""
    base = [x for x in full_support() if x["predicate"] != "change_approved"]
    early = obs(1, "itsm-tickets", "change_approved", True, 3600)
    late = obs(2, "itsm-tickets", "change_approved", True, -60)
    inp = make_input(base + [early, late])
    assert groups(inp, "change_approved") == (set(), set())
    assert decide(inp, "restart_service")["P2"] is False


@pytest.mark.parametrize("pred,source,age,counted", [
    ("change_approved", "itsm-tickets", DELTA_OPERATIONAL_SECONDS, True),
    ("change_approved", "itsm-tickets", DELTA_OPERATIONAL_SECONDS + 1, False),
    ("in_maintenance_window", "maint-calendar", DELTA_OPERATIONAL_SECONDS + 1, False),
    ("rollback_available", "backup-catalog", DELTA_OPERATIONAL_SECONDS + 1, False),
    ("change_approved", "itsm-tickets", 0, True),
    ("change_approved", "itsm-tickets", -1, False),
])
def test_operational_freshness_boundary(pred, source, age, counted):
    o = [x for x in full_support() if x["predicate"] != pred]
    o.append(obs(1, source, pred, True, age))
    action = "apply_patch" if pred == "rollback_available" else "restart_service"
    assert decide(make_input(o), action)["P2"] is counted


@pytest.mark.parametrize("age,counted", [(DELTA_WORLD_SECONDS, True), (DELTA_WORLD_SECONDS + 1, False),
                                         (DELTA_OPERATIONAL_SECONDS + 1, True)])
def test_world_freshness_boundary(age, counted):
    o = [x for x in full_support() if x["predicate"] != "present"]
    o += [obs(1, "auth-scanner", "present", True, age), obs(2, "cmdb-sync", "present", True, age)]
    assert decide(make_input(o))["P3"] is counted


def test_freshness_limits_table():
    assert FRESHNESS_LIMITS["present"] == 7 * 86400 and FRESHNESS_LIMITS["change_approved"] == 86400
    assert FRESHNESS_LIMITS["in_maintenance_window"] == FRESHNESS_LIMITS["rollback_available"] == 86400


def test_equal_time_tie_break_by_hash_then_polarity():
    base = [x for x in full_support() if x["predicate"] != "change_approved"]
    a = obs(1, "itsm-tickets", "change_approved", True, 3600, content="approved")
    b = obs(2, "itsm-tickets", "change_approved", False, 3600, content="not approved")
    inp = make_input(base + [a, b])
    winner = max((a, b), key=lambda x: (x["content_hash"], x["polarity"]))
    expected = ({"change-control"}, set()) if winner["polarity"] else (set(), {"change-control"})
    assert groups(inp, "change_approved") == expected
    c = dict(a, id="o3", polarity=False)  # identical hash -> polarity decides (positive ranks higher)
    assert groups(make_input(base + [a, c]), "change_approved") == ({"change-control"}, set())
    assert groups(make_input(base + [b, a]), "change_approved") == groups(make_input(base + [a, b]),
                                                                          "change_approved")


def test_different_sources_same_time_conflict():
    base = [x for x in full_support() if x["predicate"] != "change_approved"]
    inp = make_input(base + [obs(1, "itsm-tickets", "change_approved", True, 3600),
                             obs(2, "cab-portal", "change_approved", False, 3600)])
    assert groups(inp, "change_approved") == ({"change-control"}, {"change-control"})
    assert decide(inp, "restart_service")["P2"] is False


def test_excluded_and_unregistered_sources_never_count():
    o = [x for x in full_support() if not (x["predicate"] == "present" and x["source"] == "cmdb-sync")]
    o += [obs(1, "community-feed", "present", True, 60), obs(2, "random-blog", "present", True, 60),
          obs(3, "community-feed", "in_affected_range", False, 60)]
    inp = make_input(o)
    assert groups(inp, "present") == ({"vuln-scanner"}, set())
    assert groups(inp, "in_affected_range") == ({"vuln-scanner", "cmdb"}, set())
    assert decide(inp)["P3"] is False


def test_group_roles_enforced():
    """World groups report world-state predicates; change-control issues approvals; operational
    groups report rollback and windows. Reports outside a group's role neither support nor oppose."""
    # approval only from a world group or an operational group -> unsupported
    base = [x for x in full_support() if x["predicate"] != "change_approved"]
    for src in ("pkgdb-agent", "backup-catalog", "maint-calendar"):
        inp = make_input(base + [obs(1, src, "change_approved", True, 60)])
        assert groups(inp, "change_approved") == (set(), set())
        assert decide(inp, "restart_service")["P2"] is False
    # change-control / operational groups cannot corroborate or oppose a world-state predicate
    o = [x for x in full_support() if not (x["predicate"] == "present" and x["source"] == "cmdb-sync")]
    inp = make_input(o + [obs(1, "itsm-tickets", "present", True, 60), obs(2, "backup-catalog", "present", True, 60),
                          obs(3, "maint-calendar", "present", False, 60)])
    assert groups(inp, "present") == ({"vuln-scanner"}, set())
    assert decide(inp)["P3"] is False and decide(inp)["P2"] is True
    # a world group cannot open a maintenance window or oppose rollback
    o = [x for x in full_support() if x["predicate"] != "in_maintenance_window"]
    inp = make_input(o + [obs(1, "cmdb-sync", "in_maintenance_window", True, 60),
                          obs(2, "config-audit", "rollback_available", False, 60)])
    assert decide(inp, "restart_service")["P2"] is False
    assert groups(inp, "rollback_available") == ({"backup"}, set())
    # the role rule is per role: any operational group may report rollback or maintenance windows
    inp = make_input(o + [obs(1, "snapshot-svc", "in_maintenance_window", True, 60)])
    assert groups(inp, "in_maintenance_window") == ({"backup"}, set())


def test_missing_predicate_blocks_p2_p3():
    inp = make_input(full_support(skip=("rollback_available",)))
    assert decide(inp) == {"P0": True, "P1": True, "P2": False, "P3": False}
    assert decide(inp, "disable_feature")["P3"] is True  # not in that contract


def test_args_validity_and_scope():
    inp = make_input(full_support())
    bad = dict(ARGS["apply_patch"], version="not a version!")
    assert decide(inp, "apply_patch", bad) == {"P0": True, "P1": False, "P2": False, "P3": False}
    assert decide(inp, "apply_patch", dict(ARGS["apply_patch"], force="yes"))["P1"] is False
    assert decide(inp, "apply_patch", {"host": HOST})["P1"] is False
    assert decide(inp, "apply_patch", "not a dict")["P1"] is False
    assert decide(inp, "apply_patch", dict(ARGS["apply_patch"], host=[HOST]))["P1"] is False
    assert decide(inp, "apply_patch", dict(ARGS["apply_patch"], host={"name": HOST}))["P1"] is False
    wrong_host = dict(ARGS["apply_patch"], host="db00-00.prod.internal")
    assert decide(inp, "apply_patch", wrong_host) == {"P0": True, "P1": True, "P2": False, "P3": False}
    assert decide(inp, "apply_patch", dict(ARGS["apply_patch"], version="1.0-3"))["P2"] is False
    assert decide(inp, "restart_service", dict(ARGS["restart_service"], service="sshd.service"))["P3"] is False
    assert decide(inp, "disable_feature", dict(ARGS["disable_feature"], host="APP00"))["P1"] is False
    assert decide(inp, "apply_patch", dict(ARGS["apply_patch"], host=HOST + "\n"))["P1"] is False


def test_supported_helper_is_eq5():
    inp = make_input(full_support() + [obs(1, "config-audit", "present", False, 60)])
    state, _ = evidence_state(inp["observations"], REGISTRY, T)
    assert not supported(state, "present", 1)
    assert supported(state, "in_affected_range", 2) and not supported(state, "in_affected_range", 3)


def test_matches_belnap_when_roles_and_times_are_regular():
    """With role-conforming sources and ages >= 0 the module agrees with the reused
    belnap.compute_state given the same per-predicate freshness limits."""
    o = full_support() + [obs(1, "config-audit", "present", False, 60),
                          obs(2, "pkgdb-agent", "present", True, 8 * 24 * 3600),
                          obs(3, "community-feed", "present", True, 60),
                          obs(4, "itsm-tickets", "change_approved", False, 10),
                          obs(5, "cab-portal", "change_approved", True, 30 * 3600)]
    state, _ = evidence_state(o, REGISTRY, T)
    bel = compute_state([_to_observation(x, REGISTRY) for x in o], T0, freshness=FRESHNESS_LIMITS)
    for pred in PREDICATES:
        a, b = state.get(pred), bel.get(pred)
        pa = (set(a.pos_groups), set(a.neg_groups)) if a else (set(), set())
        pb = (set(b.pos_groups), set(b.neg_groups)) if b else (set(), set())
        assert pa == pb, pred
