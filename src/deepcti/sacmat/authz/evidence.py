"""Gate A evidence state (paper §III-D, Eq. 5) — main enforcement path.

For each predicate f the state keeps G+_f and G-_f, the distinct registered source groups that
support or oppose it. Procedure (paper order):

1. latest report per (predicate, source); equal-time reports from one source are tie-broken by
   content hash and then polarity (reused: ``deepcti.core.belnap._latest_per_source``);
2. then the freshness limit of the predicate (0 <= t - τ <= Δ_f; Δ = 7 days for world-state,
   24 hours for operational predicates);
3. only sources registered as trusted count, and only when their group's registry role matches the
   predicate (world-source groups for world-state predicates, the change-control group for
   change_approved, operational groups for rollback_available and in_maintenance_window).

``deepcti.core.belnap.compute_state`` implements steps 1 and 2 (with a per-atom freshness map) and
the trust part of 3, but not group roles and not the rejection of negative ages; this module adds
both (see docs/sacmat/deviations/authz.md). The output is a mapping predicate -> ``AtomState``
that ``deepcti.policy.pdp.build_context`` turns into the Cedar context.
"""

from __future__ import annotations

from dataclasses import dataclass

from deepcti.core.belnap import TRUSTED, UNTRUSTED, AtomState, Belnap, Observation, Source, _latest_per_source

from .model import FRESHNESS_LIMITS, PREDICATES, ROLE_FOR_PREDICATE, parse_time


@dataclass(frozen=True)
class ReportStatus:
    obs_id: str
    predicate: str
    source: str
    status: str  # counted | superseded | stale | future | excluded_source | unregistered_source | role_mismatch


def _to_observation(obs: dict, registry: dict) -> Observation:
    reg = registry["sources"].get(obs["source"])
    if reg is None:
        source = Source(obs["source"], UNTRUSTED, "__unregistered__")
    else:
        source = Source(obs["source"], TRUSTED if reg["trust"] == "trusted" else UNTRUSTED, reg["group"])
    return Observation(
        atom=obs["predicate"],
        positive=bool(obs["polarity"]),
        source=source,
        t=parse_time(obs["time"]),
        h=obs["content_hash"],
        evidence_id=obs["id"],
    )


def evidence_state(observations: list[dict], registry: dict, decision_time: str,
                   limits: dict[str, int] = FRESHNESS_LIMITS) -> tuple[dict[str, AtomState], list[ReportStatus]]:
    t_now = parse_time(decision_time)
    by_id = {o["id"]: o for o in observations}
    belnap_obs = [_to_observation(o, registry) for o in observations]
    latest_ids = {obs.evidence_id for obs in _latest_per_source(belnap_obs).values()}
    statuses: list[ReportStatus] = []
    pos: dict[str, set[str]] = {}
    neg: dict[str, set[str]] = {}
    ev: dict[str, set[str]] = {}
    dropped: dict[str, int] = {}
    for obs in belnap_obs:
        raw = by_id[obs.evidence_id]
        if obs.evidence_id not in latest_ids:
            status = "superseded"
        elif raw["source"] not in registry["sources"]:
            status = "unregistered_source"
        elif obs.source.trust != TRUSTED:
            status = "excluded_source"
        elif registry["groups"].get(obs.source.group) != ROLE_FOR_PREDICATE.get(obs.atom):
            status = "role_mismatch"
        elif t_now - obs.t < 0:
            status = "future"
        elif t_now - obs.t > limits[obs.atom]:
            status = "stale"
        else:
            status = "counted"
        statuses.append(ReportStatus(obs.evidence_id, obs.atom, obs.source.name, status))
        if status != "counted":
            if status != "superseded":
                dropped[obs.atom] = dropped.get(obs.atom, 0) + 1
            continue
        (pos if obs.positive else neg).setdefault(obs.atom, set()).add(obs.source.group)
        ev.setdefault(obs.atom, set()).add(obs.evidence_id)
    state: dict[str, AtomState] = {}
    for atom in sorted(set(pos) | set(neg)):
        p, n = frozenset(pos.get(atom, ())), frozenset(neg.get(atom, ()))
        state[atom] = AtomState(
            atom=atom,
            val=Belnap.from_support(len(p), len(n)),
            pos_groups=p,
            neg_groups=n,
            stale_dropped=dropped.get(atom, 0),
            evidence_ids=tuple(sorted(ev.get(atom, ()))),
        )
    assert set(state) <= set(PREDICATES)
    return state, statuses


def supported(state: dict[str, AtomState], predicate: str, k: int) -> bool:
    """Eq. 5: |G+| >= k and |G-| = 0."""
    item = state.get(predicate)
    return bool(item) and item.kappa_pos >= k and item.kappa_neg == 0
