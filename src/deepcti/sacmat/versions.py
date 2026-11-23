"""Ecosystem version semantics for the SACMAT reproduction (SPEC §2, §3.3).

Ubuntu uses dpkg ordering (python-debian implements the same algorithm as ``dpkg --compare-versions``).
PyPI uses PEP 440 (``packaging``). ``status_of`` maps one version to the advisory-specific field status z(v).
"""

from __future__ import annotations

import re

from debian.debian_support import Version as DebVersion
from packaging.version import InvalidVersion
from packaging.version import Version as PepVersion

AFFECTED, FIXED, NOT_AFFECTED = "affected", "fixed", "not_affected"

_DEB_RE = re.compile(r"^(?:\d+:)?\d[A-Za-z0-9.+~]*(?:-[A-Za-z0-9.+~]+)?$")


def valid_version(ecosystem: str, v: str) -> bool:
    if not isinstance(v, str) or not v or v != v.strip():
        return False
    if ecosystem == "ubuntu":
        if not _DEB_RE.match(v):
            return False
        try:
            DebVersion(v)
        except ValueError:
            return False
        return True
    if ecosystem == "pypi":
        try:
            PepVersion(v)
        except InvalidVersion:
            return False
        return True
    raise ValueError(f"unknown ecosystem {ecosystem!r}")


def compare(ecosystem: str, a: str, b: str) -> int:
    if ecosystem == "ubuntu":
        x, y = DebVersion(a), DebVersion(b)
    elif ecosystem == "pypi":
        x, y = PepVersion(a), PepVersion(b)
    else:
        raise ValueError(f"unknown ecosystem {ecosystem!r}")
    return (x > y) - (x < y)


def in_range(ecosystem: str, rng: dict, v: str) -> bool:
    """True if ``v`` lies inside the advisory's affected range (cohort.json ``range``)."""
    if rng["type"] == "dpkg_lt":
        return compare(ecosystem, v, rng["fixed"]) < 0
    if rng["type"] == "pep440":
        # OSV-style ordered events; a version is affected if the last introduced/fixed boundary
        # at or below it is an "introduced" event.
        affected = False
        bounds = []
        for ev in rng["events"]:
            (kind, val), = ev.items()
            bounds.append((kind, val))
        for kind, val in bounds:
            if kind == "introduced":
                if val == "0" or compare(ecosystem, v, val) >= 0:
                    affected = True
            elif kind == "fixed":
                if compare(ecosystem, v, val) >= 0:
                    affected = False
            elif kind == "last_affected":
                if compare(ecosystem, v, val) > 0:
                    affected = False
        return affected
    raise ValueError(f"unknown range type {rng['type']!r}")


def fixed_boundary(rng: dict) -> str | None:
    """The *first* (lowest) fixed version of the range (SPEC §3.3: "fixed if >= the first fixed version").

    For a multi-range advisory (e.g. ``introduced 1.8.0, fixed 1.30.0, introduced 2.0.0, fixed 2.2.0``)
    the first fixed version is the lowest ``fixed`` event; a version outside the affected range that is at
    or above it is ``fixed``. (Earlier code returned the *last* fixed event, which classified the fixed
    release of an older line, e.g. 1.30.0, as ``not_affected``.)"""
    if rng["type"] == "dpkg_lt":
        return rng["fixed"]
    fixed = [ev["fixed"] for ev in rng["events"] if "fixed" in ev]
    if not fixed:
        return None
    first = fixed[0]
    for f in fixed[1:]:
        if PepVersion(f) < PepVersion(first):
            first = f
    return first


def status_of(ecosystem: str, rng: dict, v: str | None) -> str | None:
    """z(v): affected inside the range; fixed at or above the first fixed version; else not_affected.
    ``None`` (missing / conflicting) stays ``None``."""
    if v is None:
        return None
    if in_range(ecosystem, rng, v):
        return AFFECTED
    fb = fixed_boundary(rng)
    if fb is not None and compare(ecosystem, v, fb) >= 0:
        return FIXED
    return NOT_AFFECTED
