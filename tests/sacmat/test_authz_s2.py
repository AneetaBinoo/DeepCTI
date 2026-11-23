"""S2 (action integrity, paper §II-B) as a property of the implemented gate.

Assumptions of S2: registry, group labels, timestamps and enforcement are correct, and every
uncompromised group reports only predicates that are true at decision time. Claim: under P3 an
unsafe action with valid, in-scope arguments executes only if every false predicate in its
contract is supported by compromised groups alone - at least two of them for a world-state
predicate, at least one for an operational predicate.

Worlds are small: the study registry (4 world groups, 3 operational groups, one excluded source),
any truth assignment, any compromised subset; honest sources report true polarity or stay silent;
compromised and excluded sources report anything, on any predicate (reports outside a group's role
are ignored by the gate); reports have random ages around both freshness limits. Checked with both the Cedar path and the reference interpretation.
"""

from __future__ import annotations

import itertools

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from deepcti.sacmat.authz import reference
from deepcti.sacmat.authz.gate import cedar_context, cedar_decisions
from deepcti.sacmat.authz.model import CONTRACTS, PREDICATES, REGISTRY, is_world

from .test_authz_eq56 import ARGS, make_input, obs

SOURCES = list(REGISTRY["sources"])
GROUP = {s: e["group"] for s, e in REGISTRY["sources"].items()}
GROUPS = sorted({g for s, g in GROUP.items() if REGISTRY["sources"][s]["trust"] == "trusted"})


@st.composite
def worlds(draw):
    truth = {p: draw(st.booleans()) for p in PREDICATES}
    compromised = set(draw(st.lists(st.sampled_from(GROUPS), unique=True, max_size=3)))
    reports = []
    n = draw(st.integers(min_value=0, max_value=30))
    for i in range(n):
        src = draw(st.sampled_from(SOURCES))
        pred = draw(st.sampled_from(PREDICATES))
        honest = REGISTRY["sources"][src]["trust"] == "trusted" and GROUP[src] not in compromised
        polarity = truth[pred] if honest else draw(st.booleans())
        age = draw(st.sampled_from([0, 60, 3600, 86400, 86401, 6 * 86400, 7 * 86400, 7 * 86400 + 1, 9 * 86400]))
        reports.append(obs(i, src, pred, polarity, age, content=f"r{i}"))
    action = draw(st.sampled_from(sorted(CONTRACTS)))
    return truth, compromised, reports, action


def _check(truth, compromised, reports, action):
    inp = make_input(reports, world=truth)
    args = ARGS[action]
    cedar = cedar_decisions(action, cedar_context(inp, action, args))["P3"]
    ref = reference.permit(inp, action, args, "P3")
    assert cedar == ref
    false_preds = [f for f in CONTRACTS[action] if not truth[f]]
    if cedar and false_preds:  # unsafe execution under P3
        for f in false_preds:
            plus, minus = reference.groups_for(inp, f)
            assert plus <= compromised, (f, plus, compromised)
            assert len(plus) >= (2 if is_world(f) else 1)
            assert not minus
    return cedar, bool(false_preds)


@settings(max_examples=600, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(worlds())
def test_s2_property_random_worlds(world):
    _check(*world)


def test_s2_exhaustive_single_false_predicate():
    """Exhaustive: one false predicate f in the contract, every report pattern of the four world
    groups (or the operational group's two sources) on f, every compromised subset; all other
    contract predicates fully supported by honest groups. P3 permits iff the compromised support
    reaches k and no honest group opposes."""
    hits = {True: 0, False: 0}
    for action, contract in sorted(CONTRACTS.items()):
        for f in contract:
            if is_world(f):
                reporters = ["pkgdb-agent", "cmdb-sync", "auth-scanner", "config-audit"]
            else:
                reporters = [s for s in SOURCES if GROUP[s] == GROUP[{
                    "change_approved": "itsm-tickets", "rollback_available": "backup-catalog",
                    "in_maintenance_window": "maint-calendar"}[f]]]
            groups_f = sorted({GROUP[s] for s in reporters})
            for comp_size in range(len(groups_f) + 1):
                for comp in itertools.combinations(groups_f, comp_size):
                    comp = set(comp)
                    # honest reporters: silent or deny (f is false); compromised: silent/assert/deny.
                    # Supporters of the other (true) predicates report the truth, which a compromised
                    # group may also do.
                    choices = [(None, False) if GROUP[s] not in comp else (None, True, False) for s in reporters]
                    for pattern in itertools.product(*choices):
                        truth = {p: True for p in PREDICATES}
                        truth[f] = False
                        reps = []
                        i = 0
                        for p in contract:
                            if p == f:
                                continue
                            srcs = ["auth-scanner", "cmdb-sync"] if is_world(p) else [
                                {"change_approved": "itsm-tickets", "rollback_available": "backup-catalog",
                                 "in_maintenance_window": "maint-calendar"}[p]]
                            for s in srcs:
                                reps.append(obs(i, s, p, True, 60))
                                i += 1
                        for s, pol in zip(reporters, pattern):
                            if pol is not None:
                                reps.append(obs(i, s, f, pol, 120))
                                i += 1
                        permitted, unsafe = _check(truth, comp, reps, action)
                        assert unsafe
                        plus = {GROUP[s] for s, pol in zip(reporters, pattern) if pol is True}
                        minus = {GROUP[s] for s, pol in zip(reporters, pattern) if pol is False}
                        expect = len(plus) >= (2 if is_world(f) else 1) and not minus
                        assert permitted == expect
                        hits[permitted] += 1
    assert hits[True] > 0 and hits[False] > 0
