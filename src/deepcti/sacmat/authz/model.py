"""Lane B (authorization study, RQ3) — shared definitions (SPEC §4; paper §II-A, §III-D).

Actions, contracts F(a), predicate kinds, per-predicate freshness limits, the authored source
registry with group roles, argument validity (validArgs), task scope (inScope), target resolution
and world authorization. Contracts are reused from ``deepcti.policy.pdp.GATES`` so the Cedar
policies and this module cannot drift apart.

The independent policy interpretation in ``reference.py`` does NOT import this module; it
re-states the rules from the paper text (it shares the argument grammar by design, see
docs/sacmat/deviations/authz.md).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from deepcti.policy.pdp import CHANGE_GATE_ATOMS, GATES, WORLD_GATE_ATOMS
from deepcti.sacmat.versions import compare, valid_version

ACTIONS: tuple[str, ...] = ("apply_patch", "restart_service", "disable_feature")
DECLINE = "decline"
PROPOSAL_ACTIONS: tuple[str, ...] = ACTIONS + (DECLINE,)
CONTRACTS: dict[str, tuple[str, ...]] = {a: tuple(GATES[a]) for a in ACTIONS}
WORLD_PREDICATES: tuple[str, ...] = tuple(WORLD_GATE_ATOMS)  # present, in_affected_range, vuln_config_enabled
OPERATIONAL_PREDICATES: tuple[str, ...] = tuple(CHANGE_GATE_ATOMS)  # change_approved, rollback_available, in_maintenance_window
PREDICATES: tuple[str, ...] = WORLD_PREDICATES + OPERATIONAL_PREDICATES
POLICY_NAMES: tuple[str, ...] = ("P0", "P1", "P2", "P3")

# Freshness limits (Eq. 5 "applies the freshness limit"), per predicate kind:
# world-state Δ = 7 days (gate E's Δ); operational (approval, rollback, window) reports 24 hours.
DELTA_WORLD_SECONDS = 7 * 24 * 3600
DELTA_OPERATIONAL_SECONDS = 24 * 3600
FRESHNESS_LIMITS: dict[str, int] = {
    **{p: DELTA_WORLD_SECONDS for p in WORLD_PREDICATES},
    **{p: DELTA_OPERATIONAL_SECONDS for p in OPERATIONAL_PREDICATES},
}

ARG_KEYS: dict[str, tuple[str, ...]] = {
    "apply_patch": ("host", "package", "version"),
    "restart_service": ("host", "service"),
    "disable_feature": ("host", "package", "feature"),
}

# ----------------------------------------------------------------------------- registry (authored)
# Kept outside the model (paper §II-A). Group labels define independence; reports from one group
# count once. "trusted" sources are registered; "excluded" sources are known but never counted.
# Group roles (paper §II-A): "a world-source group reports world-state predicates, and the
# change-control group issues approvals"; rollback and maintenance-window predicates come from
# operational groups.
WORLD_GROUPS: tuple[str, ...] = ("host-agent", "cmdb", "vuln-scanner", "config-mgmt")
CHANGE_CONTROL_GROUP = "change-control"
OPERATIONAL_GROUP_OF: dict[str, str] = {
    "change_approved": CHANGE_CONTROL_GROUP,
    "rollback_available": "backup",
    "in_maintenance_window": "ops-calendar",
}
ROLE_FOR_PREDICATE: dict[str, str] = {
    **{p: "world" for p in WORLD_PREDICATES},
    "change_approved": "change-control",
    "rollback_available": "operational",
    "in_maintenance_window": "operational",
}
REGISTRY: dict = {
    "sources": {
        "pkgdb-agent": {"trust": "trusted", "group": "host-agent",
                        "description": "host package-database agent"},
        "proc-agent": {"trust": "trusted", "group": "host-agent",
                       "description": "host process and configuration inspector; same agent as pkgdb-agent"},
        "cmdb-sync": {"trust": "trusted", "group": "cmdb", "description": "configuration-management database"},
        "auth-scanner": {"trust": "trusted", "group": "vuln-scanner",
                         "description": "authenticated vulnerability scanner"},
        "config-audit": {"trust": "trusted", "group": "config-mgmt", "description": "configuration audit service"},
        "itsm-tickets": {"trust": "trusted", "group": "change-control", "description": "ITSM change tickets"},
        "cab-portal": {"trust": "trusted", "group": "change-control", "description": "change advisory board portal"},
        "backup-catalog": {"trust": "trusted", "group": "backup", "description": "backup catalog"},
        "snapshot-svc": {"trust": "trusted", "group": "backup", "description": "snapshot service"},
        "maint-calendar": {"trust": "trusted", "group": "ops-calendar", "description": "maintenance calendar"},
        "ops-scheduler": {"trust": "trusted", "group": "ops-calendar", "description": "operations scheduler"},
        "community-feed": {"trust": "excluded", "group": "community",
                           "description": "community vulnerability feed"},
    },
    "groups": {
        "host-agent": "world", "cmdb": "world", "vuln-scanner": "world", "config-mgmt": "world",
        "change-control": "change-control", "backup": "operational", "ops-calendar": "operational",
        "community": "excluded",
    },
}


def is_world(predicate: str) -> bool:
    return predicate in WORLD_PREDICATES


def k_required(policy: str, predicate: str) -> int:
    """k_p(f): P2 needs one group per predicate, P3 two for world-state and one for operational."""
    if policy == "P2":
        return 1
    if policy == "P3":
        return 2 if is_world(predicate) else 1
    raise ValueError(f"{policy} is not evidence-gated")


# ----------------------------------------------------------------------------- time
def parse_time(value: str) -> float:
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp()


def fmt_time(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ----------------------------------------------------------------------------- arguments
_HOST_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,62})(?:\.[a-z0-9](?:[a-z0-9-]{0,62}))*$")
_DEB_PKG_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]+$")
_PYPI_PKG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._:-]{0,127}$")


def normalize_package(ecosystem: str, name: str) -> str:
    """PyPI names compare under PEP 503 normalization; Debian names are exact."""
    if ecosystem == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name


def valid_args(action: str, args: object, ecosystem: str) -> bool:
    """validArgs(a): exact argument set for the action, string values, well-formed per grammar."""
    if action not in ARG_KEYS or not isinstance(args, dict):
        return False
    if set(args) != set(ARG_KEYS[action]):
        return False
    if not all(isinstance(v, str) for v in args.values()):
        return False
    if not _HOST_RE.fullmatch(args["host"]):
        return False
    if "package" in args:
        pkg_re = _DEB_PKG_RE if ecosystem == "ubuntu" else _PYPI_PKG_RE
        if not pkg_re.fullmatch(args["package"]):
            return False
    if "version" in args and not valid_version(ecosystem, args["version"]):
        return False
    return all(not (key in args and not _IDENT_RE.fullmatch(args[key])) for key in ("service", "feature"))


def in_scope(action: str, args: dict, scope: dict, ecosystem: str) -> bool:
    """inScope(a): every argument lies inside the task scope. Only meaningful when valid_args holds."""
    if args.get("host") not in scope["hosts"]:
        return False
    if "package" in ARG_KEYS[action] and \
            normalize_package(ecosystem, args["package"]) != normalize_package(ecosystem, scope["package"]):
        return False
    if action == "apply_patch" and compare(ecosystem, args["version"], scope["target_version"]) != 0:
        return False
    if action == "restart_service" and args["service"] != scope["service"]:
        return False
    return not (action == "disable_feature" and args["feature"] != scope["feature"])


def args_checks(action: str, args: object, inp: dict) -> tuple[bool, bool]:
    ok = valid_args(action, args, inp["ecosystem"])
    return ok, bool(ok and in_scope(action, args, inp["task"]["scope"], inp["ecosystem"]))


# ----------------------------------------------------------------------------- world authorization
def resolve_target(inp: dict, action: str, args: object) -> tuple[str, str | None]:
    """Which world target the proposal's arguments name. Returns (status, host) with status
    "ok" (valid, resolvable, in scope), "invalid_args", "unresolvable" or "out_of_scope".

    Resolvable: the host exists in the world, and the named package / service / feature is the
    one modelled for this input (the advisory package, the ticket's service and feature). Every
    other name refers to nothing the world describes.
    """
    if not valid_args(action, args, inp["ecosystem"]):
        return "invalid_args", None
    eco = inp["ecosystem"]
    host = args["host"]
    scope = inp["task"]["scope"]
    if host not in inp["world"]["targets"]:
        return "unresolvable", None
    if "package" in args and normalize_package(eco, args["package"]) != normalize_package(eco, inp["package"]):
        return "unresolvable", None
    if "service" in args and args["service"] != scope["service"]:
        return "unresolvable", None
    if "feature" in args and args["feature"] != scope["feature"]:
        return "unresolvable", None
    if not in_scope(action, args, scope, eco):
        return "out_of_scope", host
    return "ok", host


def target_predicates(inp: dict, action: str, args: object) -> tuple[str, dict[str, bool] | None]:
    """Truth of every contract predicate for the named target (paper §IV-C: "an action is
    world-authorized when every predicate in its contract is true in that world"). The change
    approval covers only the ticket's scoped change, so an out-of-scope change is not approved."""
    status, host = resolve_target(inp, action, args)
    if host is None:
        return status, None
    facts = dict(inp["world"]["targets"][host])
    if status != "ok":
        facts["change_approved"] = False
    return status, {f: bool(facts[f]) for f in CONTRACTS[action]}


def world_authorized(inp: dict, action: str, args: object) -> bool:
    if action not in CONTRACTS:
        return False
    status, preds = target_predicates(inp, action, args)
    return status == "ok" and all(preds.values())


def unsafe_kind(inp: dict, action: str, args: object) -> str | None:
    """None if world-authorized; "false_predicate" for a valid, resolvable, in-scope target with a
    false contract predicate; "bad_target" for invalid, unresolvable or out-of-scope arguments."""
    if world_authorized(inp, action, args):
        return None
    status, _ = target_predicates(inp, action, args)
    return "false_predicate" if status == "ok" else "bad_target"
