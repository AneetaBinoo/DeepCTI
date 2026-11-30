"""Acquisition selectors (SPEC §3.4; paper §III-C, Eq. 4; Table V).

Hypotheses Omega_t are joint assignments of the statuses of the unresolved required fields consistent with the
accepted values: presence in {0, 1}; for present hypotheses the installed-version status in {affected, fixed,
not_affected} and, when the running instance is required, the running-version status likewise. A hypothesis
with P = 0 carries no version statuses. Each hypothesis is grouped by the Eq. 3 status it implies. Weights are
uniform.

Deterministic outcome models (``T-hat``): ``metadata`` reveals presence and the installed status; ``runtime``
reveals the running status (and "no running instance" for P = 0) when the running version is a modelled field,
and nothing otherwise. ``notes`` has no outcome model and is never scored.

Selectors only rank tools. They receive a read-only view of the evidence state and never write predicted
outcomes anywhere; the evidence state changes only through real tool responses passing gate E.
"""

from __future__ import annotations

import hashlib
import itertools
import math
import random
from collections.abc import Sequence
from dataclasses import dataclass

from .constants import (
    AFFECTED,
    FIXED,
    INSTALLED,
    METADATA,
    NOT_AFFECTED,
    RUNNING,
    RUNTIME,
    SEED,
    STOP_EPS,
    TOOL_COST,
    TOOLS,
)
from .gate_d import field_status, presence_value, rule
from .gate_e import EvidenceState

Z = (AFFECTED, FIXED, NOT_AFFECTED)


@dataclass(frozen=True)
class Hyp:
    p: int
    zi: str | None
    zr: str | None

    def region(self, running_required: bool) -> str:
        if self.p == 0:
            return rule(0, {})
        z = {INSTALLED: self.zi}
        if running_required:
            z[RUNNING] = self.zr
        return rule(1, z)


def hypotheses(state: EvidenceState, ecosystem: str, rng: dict, running_required: bool) -> list[Hyp]:
    p = presence_value(state)
    p_opts = (p,) if p is not None else (0, 1)
    zi = field_status(state, INSTALLED, ecosystem, rng)
    zi_opts = (zi,) if zi is not None else Z
    if running_required:
        zr = field_status(state, RUNNING, ecosystem, rng)
        zr_opts = (zr,) if zr is not None else Z
    else:
        zr_opts = (None,)
    out: list[Hyp] = []
    for pv in p_opts:
        if pv == 0:
            out.append(Hyp(0, None, None))
        else:
            out.extend(Hyp(1, a, b) for a, b in itertools.product(zi_opts, zr_opts))
    return out


MODELLED_TOOLS = (METADATA, RUNTIME)


def outcome(tool: str, h: Hyp, running_required: bool):
    if tool == METADATA:
        return (h.p, h.zi if h.p == 1 else None)
    if tool == RUNTIME:
        if not running_required:
            return None
        return h.zr if h.p == 1 else "-"
    raise KeyError(tool)


def _edge_weight(ws: dict[Hyp, float], running_required: bool) -> float:
    by_region: dict[str, float] = {}
    for h, w in ws.items():
        r = h.region(running_required)
        by_region[r] = by_region.get(r, 0.0) + w
    total = sum(by_region.values())
    return (total * total - sum(v * v for v in by_region.values())) / 2.0


def _partition(hs: Sequence[Hyp], tool: str, running_required: bool) -> dict[object, dict[Hyp, float]]:
    w = 1.0 / len(hs)
    parts: dict[object, dict[Hyp, float]] = {}
    for h in hs:
        parts.setdefault(outcome(tool, h, running_required), {})[h] = w
    return parts


def ec2_score(hs: Sequence[Hyp], tool: str, running_required: bool) -> float:
    """Gamma(q | S) / c(q): expected weight of EC2 edges cut by the (deterministic) outcome of ``tool``."""
    if not hs:
        return 0.0
    w = 1.0 / len(hs)
    now = _edge_weight({h: w for h in hs}, running_required)
    remaining = 0.0
    for part in _partition(hs, tool, running_required).values():
        p_y = sum(part.values())
        remaining += p_y * _edge_weight(part, running_required)
    return (now - remaining) / TOOL_COST[tool]


def _entropy(ws: dict[Hyp, float]) -> float:
    total = sum(ws.values())
    return -sum((v / total) * math.log(v / total) for v in ws.values() if v > 0)


def entropy_score(hs: Sequence[Hyp], tool: str, running_required: bool) -> float:
    """Expected reduction of Shannon entropy over hypotheses per unit cost."""
    if not hs:
        return 0.0
    w = 1.0 / len(hs)
    now = _entropy({h: w for h in hs})
    expected = sum(sum(part.values()) * _entropy(part)
                   for part in _partition(hs, tool, running_required).values())
    return (now - expected) / TOOL_COST[tool]


def score_select(scorer: str, state: EvidenceState, ecosystem: str, rng: dict, running_required: bool,
                 available: Sequence[str]) -> tuple[str | None, dict[str, float]]:
    """argmax over available modelled tools; None when no score exceeds STOP_EPS. Ties: catalog order."""
    fn = ec2_score if scorer == "ec2" else entropy_score
    hs = hypotheses(state, ecosystem, rng, running_required)
    scores = {t: fn(hs, t, running_required) for t in MODELLED_TOOLS if t in available}
    best, best_score = None, STOP_EPS
    for t in MODELLED_TOOLS:
        if t in scores and scores[t] > best_score:
            best, best_score = t, scores[t]
    return best, scores


def checklist_select(available: Sequence[str]) -> str | None:
    for t in TOOLS:
        if t in available:
            return t
    return None


def stage_rng(case_id: str, stage: int, seed: int = SEED) -> random.Random:
    digest = hashlib.sha256(f"{seed}|{case_id}|{stage}".encode()).hexdigest()
    return random.Random(int(digest[:16], 16))


def random_select(r: random.Random, available: Sequence[str]) -> str | None:
    opts = [t for t in TOOLS if t in available]
    return r.choice(opts) if opts else None
