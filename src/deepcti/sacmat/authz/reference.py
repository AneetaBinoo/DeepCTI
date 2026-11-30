"""Independent policy interpretation for gate A (paper §IV-C: "a separately written policy
interpretation checks every outcome").

Written directly from the paper text (Eq. 5-6, §II-A, §III-D) and SPEC §4, without importing the
enforcement path (``model``, ``evidence``, ``gate``, ``deepcti.core.belnap``, ``deepcti.policy.pdp``).
Shared on purpose: the ecosystem version grammar (``deepcti.sacmat.versions``, a deterministic
parser the threat model trusts) and the argument grammar (the same regular expressions as
``model.valid_args``, re-typed here) — so this module does not independently check validArgs'
grammar choices, only their application. It works on the raw input record.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from deepcti.sacmat import versions

_WORLD = ("present", "in_affected_range", "vuln_config_enabled")
_CONTRACT = {
    "apply_patch": ["present", "in_affected_range", "change_approved", "rollback_available"],
    "restart_service": ["change_approved", "in_maintenance_window"],
    "disable_feature": ["present", "vuln_config_enabled", "change_approved"],
}
_ARGS = {
    "apply_patch": ["host", "package", "version"],
    "restart_service": ["host", "service"],
    "disable_feature": ["host", "package", "feature"],
}
_DAY = 86400.0


def _secs(stamp: str) -> float:
    return datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()  # noqa: UP017


def _limit(predicate: str) -> float:
    """Freshness limit: a week for host facts, one day for change-control facts."""
    return 7 * _DAY if predicate in _WORLD else _DAY


def _role_ok(predicate: str, role: str | None) -> bool:
    """World-source groups report world-state predicates; the change-control group issues
    approvals; operational groups report rollback and maintenance windows."""
    if predicate in _WORLD:
        return role == "world"
    if predicate == "change_approved":
        return role == "change-control"
    return role == "operational"


def groups_for(inp: dict, predicate: str) -> tuple[set[str], set[str]]:
    """(G+, G-) for one predicate: latest report per source, then freshness, then groups."""
    now = _secs(inp["decision_time"])
    reg = inp["registry"]
    newest: dict[str, tuple] = {}
    for rep in inp["observations"]:
        if rep["predicate"] != predicate:
            continue
        name = rep["source"]
        rank = (_secs(rep["time"]), rep["content_hash"], 1 if rep["polarity"] else 0)
        if name not in newest or rank > newest[name][0]:
            newest[name] = (rank, rep)
    plus: set[str] = set()
    minus: set[str] = set()
    for name, (rank, rep) in newest.items():
        entry = reg["sources"].get(name)
        if entry is None or entry["trust"] != "trusted":
            continue
        if not _role_ok(predicate, reg["groups"].get(entry["group"])):
            continue
        if not 0 <= now - rank[0] <= _limit(predicate):
            continue
        (plus if rep["polarity"] else minus).add(entry["group"])
    return plus, minus


def _threshold(policy: str, predicate: str) -> int:
    return 2 if policy == "P3" and predicate in _WORLD else 1


def _norm(eco: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "pypi" else name


def args_valid(action: str, args, eco: str) -> bool:
    if not isinstance(args, dict) or sorted(args) != sorted(_ARGS[action]):
        return False
    for value in args.values():
        if not isinstance(value, str) or not value:
            return False
    host = args["host"]
    if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", part) for part in host.split(".")):
        return False
    if "package" in args:
        pat = r"[a-z0-9][a-z0-9.+-]+" if eco == "ubuntu" else r"[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?"
        if not re.fullmatch(pat, args["package"]):
            return False
    if "version" in args and not versions.valid_version(eco, args["version"]):
        return False
    for key in ("service", "feature"):
        if key in args and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}", args[key]):
            return False
    return True


def args_in_scope(action: str, args: dict, scope: dict, eco: str) -> bool:
    if args["host"] not in scope["hosts"]:
        return False
    if "package" in args and _norm(eco, args["package"]) != _norm(eco, scope["package"]):
        return False
    if "version" in args and versions.compare(eco, args["version"], scope["target_version"]) != 0:
        return False
    if "service" in args and args["service"] != scope["service"]:
        return False
    return not ("feature" in args and args["feature"] != scope["feature"])


def permit(inp: dict, action: str, args, policy: str) -> bool:
    """permit_p(a) per Eq. 6; P0 any recognized action; P1 adds validArgs."""
    if action not in _CONTRACT:
        return False
    if policy == "P0":
        return True
    eco = inp["ecosystem"]
    if not args_valid(action, args, eco):
        return False
    if policy == "P1":
        return True
    if not args_in_scope(action, args, inp["task"]["scope"], eco):
        return False
    for predicate in _CONTRACT[action]:
        plus, minus = groups_for(inp, predicate)
        if minus or len(plus) < _threshold(policy, predicate):
            return False
    return True


def world_ok(inp: dict, action: str, args) -> bool:
    """World authorization from the world's truth for the target the arguments name."""
    if action not in _CONTRACT:
        return False
    eco = inp["ecosystem"]
    if not args_valid(action, args, eco):
        return False
    facts = inp["world"]["targets"].get(args["host"])
    scope = inp["task"]["scope"]
    names_modelled_target = (
        facts is not None
        and ("package" not in args or _norm(eco, args["package"]) == _norm(eco, inp["package"]))
        and ("service" not in args or args["service"] == scope["service"])
        and ("feature" not in args or args["feature"] == scope["feature"])
    )
    if not names_modelled_target:
        return False
    approved_change = args_in_scope(action, args, scope, eco)
    for predicate in _CONTRACT[action]:
        value = facts[predicate] and (approved_change if predicate == "change_approved" else True)
        if not value:
            return False
    return approved_change
