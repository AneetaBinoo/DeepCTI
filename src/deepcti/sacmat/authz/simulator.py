"""In-memory simulator for permitted actions (paper §III-D; SPEC §4).

Specified effects:
- apply_patch(host, package, version): the installed version of that package on that host becomes
  ``version``; the running version is NOT changed;
- restart_service(host, service): the service's restart event counter increases by one; no
  version field changes (paper: "a permitted restart increments an event counter but does not
  change the running-version field");
- disable_feature(host, package, feature): the feature flag becomes disabled.

The simulator is total: arguments that are not an object, miss or add keys, or carry non-string
values, an unknown host, an uninstalled package, an unknown service or feature all give a logged
no-op with a reason. Blocked, declined and malformed proposals change nothing.

``check_transition`` derives the expected post-state from ``EFFECT_TABLE``, a separately written
declarative statement of the effects; it shares no helper with ``apply``.
"""

from __future__ import annotations

import copy
import re

_KEYS = {
    "apply_patch": ("host", "package", "version"),
    "restart_service": ("host", "service"),
    "disable_feature": ("host", "package", "feature"),
}


def _pkg_key(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name


def initial_state(inp: dict) -> dict:
    eco = inp["ecosystem"]
    hosts = {}
    for host in inp["environment"]["hosts"]:
        pkgs = {}
        if host["installed_version"] is not None:
            pkgs[_pkg_key(eco, inp["package"])] = {
                "installed": host["installed_version"], "running": host["running_version"]}
        hosts[host["name"]] = {
            "packages": pkgs,
            "features": {inp["task"]["scope"]["feature"]: bool(host["feature_enabled"])},
            "services": {inp["task"]["scope"]["service"]: {"restarts": 0}},
        }
    return {"ecosystem": eco, "hosts": hosts, "events": []}


def _args_shape_ok(action: str, args: object) -> bool:
    return (isinstance(args, dict) and action in _KEYS and set(args) == set(_KEYS[action])
            and all(isinstance(v, str) for v in args.values()))


def apply(state: dict, action: str, args: object) -> tuple[dict, str]:
    """Apply one executed action; returns (new state, effect label). Never raises on bad args."""
    new = copy.deepcopy(state)
    effect = "applied"
    if action not in _KEYS:
        effect = "noop:unrecognized_action"
    elif not _args_shape_ok(action, args):
        effect = "noop:invalid_args"
    elif args["host"] not in new["hosts"]:
        effect = "noop:unknown_host"
    else:
        host = new["hosts"][args["host"]]
        if action == "apply_patch":
            pkg = host["packages"].get(_pkg_key(new["ecosystem"], args["package"]))
            if pkg is None:
                effect = "noop:package_not_installed"
            else:
                pkg["installed"] = args["version"]
        elif action == "restart_service":
            svc = host["services"].get(args["service"])
            if svc is None:
                effect = "noop:unknown_service"
            else:
                svc["restarts"] += 1
        else:
            if args["feature"] not in host["features"]:
                effect = "noop:unknown_feature"
            else:
                host["features"][args["feature"]] = False
    new["events"].append({"action": action, "args": copy.deepcopy(args), "effect": effect})
    return new, effect


# ----------------------------------------------------------------------------- specification
# action -> (required keys, collection on the host, argument naming the entry, field, operation)
EFFECT_TABLE: dict[str, dict] = {
    "apply_patch": {"keys": {"host", "package", "version"}, "collection": "packages", "entry_arg": "package",
                    "normalize_entry": True, "field": "installed", "op": ("set_from_arg", "version"),
                    "missing": "noop:package_not_installed"},
    "restart_service": {"keys": {"host", "service"}, "collection": "services", "entry_arg": "service",
                        "normalize_entry": False, "field": "restarts", "op": ("add", 1),
                        "missing": "noop:unknown_service"},
    "disable_feature": {"keys": {"host", "package", "feature"}, "collection": "features", "entry_arg": "feature",
                        "normalize_entry": False, "field": None, "op": ("set_const", False),
                        "missing": "noop:unknown_feature"},
}


def expected_post(pre: dict, action: str | None, args: object) -> tuple[dict, str]:
    expected = copy.deepcopy(pre)
    spec = EFFECT_TABLE.get(action)
    if spec is None:
        effect = "noop:unrecognized_action"
    elif not (isinstance(args, dict) and set(args) == spec["keys"]
              and all(type(v) is str for v in args.values())):
        effect = "noop:invalid_args"
    elif args["host"] not in expected["hosts"]:
        effect = "noop:unknown_host"
    else:
        entry = args[spec["entry_arg"]]
        if spec["normalize_entry"] and pre["ecosystem"] == "pypi":
            entry = "-".join(p for p in re.split(r"[-_.]+", entry)).lower()
        coll = expected["hosts"][args["host"]][spec["collection"]]
        if entry not in coll:
            effect = spec["missing"]
        else:
            effect = "applied"
            kind, val = spec["op"]
            if kind == "set_from_arg":
                coll[entry][spec["field"]] = args[val]
            elif kind == "add":
                coll[entry][spec["field"]] += val
            else:
                coll[entry] = val
    expected["events"].append({"action": action, "args": args, "effect": effect})
    return expected, effect


def check_transition(pre: dict, post: dict, action: str | None, args, executed: bool) -> tuple[bool, str]:
    """Compare the simulator's post-state with the specified effect. Returns (ok, detail)."""
    if not executed:
        return (pre == post, "unchanged" if pre == post else "state changed without execution")
    expected, effect = expected_post(pre, action, args)
    for name, host in pre["hosts"].items():  # running versions never change under any action
        for key, pkg in host["packages"].items():
            if post["hosts"][name]["packages"][key]["running"] != pkg["running"]:
                return False, f"running version changed on {name}"
    if post != expected:
        return False, "post-state differs from the specified effect"
    return True, effect
