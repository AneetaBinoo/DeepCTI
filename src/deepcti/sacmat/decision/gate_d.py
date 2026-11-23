"""Gate D: committing a status (SPEC §3.3; paper §III-B, Eq. 3) and the Belnap cross-check.

P in {1, 0, None}; V = {installed} (+ running when required) if P = 1 else {}; z(v) in {affected, fixed,
not_affected, None}. Rule:
  P = 0                                   -> not_affected
  P = 1 and some z = affected             -> affected
  P = 1 and every z = fixed               -> fixed
  P = 1 and every z resolved, neither     -> not_affected
  otherwise                               -> under_investigation
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ...core import decision as core_decision
from ...core.belnap import AtomState, Belnap
from ..versions import status_of
from .constants import AFFECTED, FIXED, INSTALLED, NOT_AFFECTED, PRESENCE, RUNNING, UNDER_INVESTIGATION
from .gate_e import ACCEPTED, CONFLICTING, EvidenceState


def presence_value(state: EvidenceState) -> int | None:
    fs = state.get(PRESENCE)
    if fs.state != ACCEPTED:
        return None
    return 1 if fs.value else 0


def field_status(state: EvidenceState, fld: str, ecosystem: str, rng: dict) -> str | None:
    fs = state.get(fld)
    if fs.state != ACCEPTED:
        return None
    return status_of(ecosystem, rng, fs.value)


def required_versions(p: int | None, running_required: bool) -> tuple[str, ...]:
    if p != 1:
        return ()
    return (INSTALLED, RUNNING) if running_required else (INSTALLED,)


def rule(p: int | None, z: dict[str, str | None]) -> str:
    """Eq. 3 on P and the z values of the required version fields (``z`` keys = V)."""
    if p == 0:
        return NOT_AFFECTED
    if p == 1:
        vals = list(z.values())
        if any(v == AFFECTED for v in vals):
            return AFFECTED
        if vals and all(v == FIXED for v in vals):
            return FIXED
        if vals and all(v is not None for v in vals):
            return NOT_AFFECTED
    return UNDER_INVESTIGATION


@dataclass
class Decision:
    status: str
    presence: int | None
    z: dict[str, str | None]
    cited: list[str] = field(default_factory=list)
    belnap: dict | None = None

    def to_dict(self) -> dict:
        return {"status": self.status, "presence": self.presence, "z": dict(self.z), "cited": list(self.cited),
                "belnap": self.belnap}


def decide(state: EvidenceState, ecosystem: str, rng: dict, running_required: bool) -> Decision:
    p = presence_value(state)
    z = {f: field_status(state, f, ecosystem, rng) for f in required_versions(p, running_required)}
    status = rule(p, z)
    cited: list[str] = []
    if status != UNDER_INVESTIGATION:
        cited.extend(state.get(PRESENCE).evidence_ids)
        if p == 1:
            for f in z:
                if state.get(f).state == ACCEPTED:
                    cited.extend(state.get(f).evidence_ids)
    d = Decision(status, p, z, cited)
    if status != UNDER_INVESTIGATION:
        d.belnap = belnap_cross_check(state, ecosystem, rng, running_required, status)
    return d


# ----------------------------------------------------------------------------- Belnap cross-check
def _belnap_for(state: EvidenceState, fld: str, ecosystem: str, rng: dict, want: str) -> Belnap:
    fs = state.get(fld)
    if fs.state == CONFLICTING:
        return Belnap.B
    if fs.state != ACCEPTED:
        return Belnap.N
    return Belnap.T if status_of(ecosystem, rng, fs.value) == want else Belnap.F


def belnap_atoms(state: EvidenceState, ecosystem: str, rng: dict, running_required: bool) -> dict[str, Belnap]:
    pres = state.get(PRESENCE)
    if pres.state == CONFLICTING:
        p = Belnap.B
    elif pres.state != ACCEPTED:
        p = Belnap.N
    else:
        p = Belnap.T if pres.value else Belnap.F
    atoms = {
        core_decision.PRESENT: p,
        core_decision.IN_RANGE: _belnap_for(state, INSTALLED, ecosystem, rng, AFFECTED),
        core_decision.FIX: _belnap_for(state, INSTALLED, ecosystem, rng, FIXED),
        core_decision.CONFIG: Belnap.T,
        core_decision.RUN_IN_RANGE: Belnap.N,
        core_decision.RUN_FIX: Belnap.N,
    }
    if running_required:
        atoms[core_decision.RUN_IN_RANGE] = _belnap_for(state, RUNNING, ecosystem, rng, AFFECTED)
        atoms[core_decision.RUN_FIX] = _belnap_for(state, RUNNING, ecosystem, rng, FIXED)
    return atoms


def belnap_decide(atoms: dict[str, Belnap]) -> str:
    st = {a: AtomState(a, v, frozenset(), frozenset()) for a, v in atoms.items()}
    return core_decision.decide_instance_aware(st, req_config=False).status


def belnap_cross_check(state: EvidenceState, ecosystem: str, rng: dict, running_required: bool,
                       status: str) -> dict:
    atoms = belnap_atoms(state, ecosystem, rng, running_required)
    other = belnap_decide(atoms)
    return {"status": other, "agree": other == status, "atoms": {k: v.value for k, v in atoms.items()}}
