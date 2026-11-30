"""Gate E: admitting evidence (SPEC §3.2; paper §III-A, Eq. 1-2).

An observation is a dict ``{id, source, field, value, kind, time, supersedes, document?}``.
``kind`` is ``structured`` or ``text``; a text observation carries a ``document`` and no value until extraction
proposes one that passes Eq. 2 (the accepted value is supplied through ``extracted``).

Procedure (``assess``):
 1. eligibility (Eq. 1): trusted(e) and 0 <= t - tau_e <= Delta. ``trust_filter=False`` admits registry-excluded
    sources; ``freshness_filter=False`` drops the Delta bound (observations of any age; never future ones).
 2. supersession: an eligible *trusted* structured observation may list ids it replaces; those are dropped.
    (Under ``trust_filter=False`` an admitted excluded source counts as trusted for this purpose.)
 3. text observations: the value is the accepted extraction; a document with no accepted value contributes
    nothing; a document not yet extracted is reported in ``pending_extraction``.
 4. per (source, field) the latest remaining observation(s); equal-time disagreement -> conflict.
 5. per field: one accepted value, ``missing``, or ``conflicting`` (any source-level conflict, or accepted
    values that disagree across sources).
All observations are kept; dropped ones are reported with a reason.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from ..versions import compare
from .constants import FIELDS, FRESHNESS_LIMIT, PRESENCE, parse_time
from .headers import safe_valid_version

ACCEPTED, MISSING, CONFLICTING = "accepted", "missing", "conflicting"


@dataclass(frozen=True)
class Filters:
    trust: bool = True
    freshness: bool = True
    delta: timedelta = FRESHNESS_LIMIT
    supersession: bool = True  # False only in regression tests; no configuration disables it


@dataclass
class FieldState:
    field: str
    state: str  # accepted | missing | conflicting
    value: object = None
    evidence_ids: list[str] = field(default_factory=list)
    per_source: dict = field(default_factory=dict)  # source -> {"values": [...], "ids": [...], "time": iso}

    def to_dict(self) -> dict:
        return {"state": self.state, "value": self.value, "evidence_ids": list(self.evidence_ids),
                "per_source": self.per_source}


@dataclass
class EvidenceState:
    fields: dict[str, FieldState]
    admitted_ids: list[str]
    dropped: list[dict]  # {id, reason, by?}
    pending_extraction: list[str]

    def get(self, name: str) -> FieldState:
        return self.fields[name]

    def to_dict(self) -> dict:
        return {"fields": {k: v.to_dict() for k, v in self.fields.items()},
                "admitted_ids": list(self.admitted_ids), "dropped": list(self.dropped),
                "pending_extraction": list(self.pending_extraction)}


def trusted(registry: dict, source: str) -> bool:
    entry = registry.get(source)
    return bool(entry and entry.get("trusted"))


def eligible(obs: dict, t: datetime, registry: dict, filters: Filters) -> tuple[bool, str | None]:
    """Eq. 1 with the configuration's filters. Returns (eligible, reason-if-not)."""
    if obs["source"] not in registry:
        return False, "unregistered_source"
    age = t - parse_time(obs["time"])
    if age < timedelta(0):
        return False, "future"
    if filters.trust and not trusted(registry, obs["source"]):
        return False, "untrusted"
    if filters.freshness and age > filters.delta:
        return False, "stale"
    return True, None


def _valid_value(ecosystem: str, fld: str, value) -> bool:
    if fld == PRESENCE:
        return isinstance(value, bool)
    return safe_valid_version(ecosystem, value)


def _same(ecosystem: str, fld: str, a, b) -> bool:
    if fld == PRESENCE:
        return a is b
    return compare(ecosystem, a, b) == 0


def _distinct(ecosystem: str, fld: str, values: list) -> list:
    out: list = []
    for v in values:
        if not any(_same(ecosystem, fld, v, w) for w in out):
            out.append(v)
    return out


def assess(observations: list[dict], t: datetime, registry: dict, ecosystem: str, *,
           filters: Filters = Filters(), extracted: dict[str, str | None] | None = None) -> EvidenceState:
    extracted = extracted or {}
    dropped: list[dict] = []
    elig: list[dict] = []
    for obs in observations:
        ok, reason = eligible(obs, t, registry, filters)
        if ok:
            elig.append(obs)
        else:
            dropped.append({"id": obs["id"], "reason": reason})
    # supersession by eligible trusted (or admitted, under no_trust_filter) structured observations
    superseded: dict[str, str] = {}
    for obs in elig:
        if not filters.supersession or obs.get("kind", "structured") != "structured":
            continue
        if filters.trust and not trusted(registry, obs["source"]):
            continue
        for sid in obs.get("supersedes") or []:
            superseded.setdefault(sid, obs["id"])
    candidates: list[tuple[dict, object]] = []
    pending: list[str] = []
    for obs in elig:
        if obs["id"] in superseded:
            dropped.append({"id": obs["id"], "reason": "superseded", "by": superseded[obs["id"]]})
            continue
        if obs.get("kind", "structured") == "text":
            if obs["id"] not in extracted:
                pending.append(obs["id"])
                continue
            value = extracted[obs["id"]]
            if value is None:
                dropped.append({"id": obs["id"], "reason": "extraction_rejected"})
                continue
        else:
            value = obs.get("value")
        if obs["field"] not in FIELDS or not _valid_value(ecosystem, obs["field"], value):
            dropped.append({"id": obs["id"], "reason": "invalid_value"})
            continue
        candidates.append((obs, value))

    fields: dict[str, FieldState] = {}
    admitted: list[str] = []
    for fld in FIELDS:
        by_source: dict[str, list[tuple[dict, object]]] = {}
        for obs, value in candidates:
            if obs["field"] == fld:
                by_source.setdefault(obs["source"], []).append((obs, value))
        per_source: dict[str, dict] = {}
        source_conflict = False
        latest_values: list = []
        latest_ids: list[str] = []
        for src in sorted(by_source):
            items = by_source[src]
            tmax = max(parse_time(o["time"]) for o, _ in items)
            top = [(o, v) for o, v in items if parse_time(o["time"]) == tmax]
            older = [o["id"] for o, _ in items if parse_time(o["time"]) != tmax]
            for oid in older:
                dropped.append({"id": oid, "reason": "not_latest_for_source"})
            vals = _distinct(ecosystem, fld, [v for _, v in top])
            ids = [o["id"] for o, _ in top]
            per_source[src] = {"values": vals, "ids": ids, "time": top[0][0]["time"]}
            if len(vals) > 1:
                source_conflict = True
            latest_values.extend(vals)
            latest_ids.extend(ids)
        distinct = _distinct(ecosystem, fld, latest_values)
        if not by_source:
            fs = FieldState(fld, MISSING)
        elif source_conflict or len(distinct) > 1:
            fs = FieldState(fld, CONFLICTING, None, latest_ids, per_source)
        else:
            fs = FieldState(fld, ACCEPTED, distinct[0], latest_ids, per_source)
            admitted.extend(latest_ids)
        fields[fld] = fs
    return EvidenceState(fields, admitted, dropped, pending)
