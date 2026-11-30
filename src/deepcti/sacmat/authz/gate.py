"""Gate A enforcement with Cedar (paper Eq. 6; SPEC §4).

The policy texts are ``policies/sacmat/P0..P3.cedar``: the rules of ``deepcti.policy.pdp.render_cedar``
for the three study actions only (the shared ``policies/P*.cedar`` predate two read-only tools in
their non-disruptive line, which the study never uses). Loading checks that they equal the
generator, agree line-for-line with the shared files on the study actions, and lie in the
positive-threshold fragment (``pdp.lint_policy``). The request context is built with the
reused ``pdp.build_context`` from the Eq. 5 evidence state of ``evidence.py``.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import cedarpy

from deepcti.policy.pdp import GATE_CONTEXT_ATOMS, POLICIES, build_context, lint_policy, render_cedar

from .evidence import evidence_state
from .model import ACTIONS, POLICY_NAMES, args_checks

ROOT = Path(__file__).resolve().parents[4]
SHARED_POLICY_DIR = ROOT / "policies"
POLICY_DIR = ROOT / "policies" / "sacmat"
_ACTION_LINE = 'permit(principal, action == Action::"{action}", resource)'


def _study_lines(text: str) -> list[str]:
    """The permit lines that govern the three study actions (or the P0 permit-all line)."""
    keep = []
    for line in text.splitlines():
        if line.startswith("permit(principal, action, resource)") or any(line.startswith(_ACTION_LINE.format(action=a)) for a in ACTIONS):
            keep.append(line)
    return keep


def render_study_policy(name: str) -> str:
    """Lane B policy text: the generator's rules for apply_patch / restart_service / disable_feature only."""
    lines = _study_lines(render_cedar(POLICIES[name]))
    return f"// {name} (SACMAT lane B): study actions only; derived from deepcti.policy.pdp.render_cedar\n" + \
        "\n".join(lines) + "\n"


def write_study_policies() -> dict[str, Path]:
    POLICY_DIR.mkdir(parents=True, exist_ok=True)
    out = {}
    for name in POLICY_NAMES:
        path = POLICY_DIR / f"{name}.cedar"
        path.write_text(render_study_policy(name), encoding="utf-8")
        out[name] = path
    return out


@lru_cache(maxsize=1)
def policy_texts() -> dict[str, str]:
    """Load policies/sacmat/P0..P3.cedar and check them against the generator, the shared
    policies/P*.cedar (same rules for the study actions) and the threshold-fragment lint."""
    texts = {}
    for name in POLICY_NAMES:
        path = POLICY_DIR / f"{name}.cedar"
        text = path.read_text(encoding="utf-8")
        if text != render_study_policy(name):
            raise RuntimeError(f"{path} differs from render_study_policy({name!r})")
        shared = (SHARED_POLICY_DIR / f"{name}.cedar").read_text(encoding="utf-8")
        if _study_lines(shared) != _study_lines(text):
            raise RuntimeError(f"policies/{name}.cedar and {path} disagree on the study actions")
        if name in ("P2", "P3"):
            cfg = POLICIES[name]
            errors = lint_policy(text, {a: cfg.k(a) for a in GATE_CONTEXT_ATOMS})
            if errors:
                raise RuntimeError(f"{name}.cedar fails the threshold-fragment lint: {errors}")
        texts[name] = text
    return texts


def cedar_context(inp: dict, action: str, args: object) -> dict:
    state, _ = evidence_state(inp["observations"], inp["registry"], inp["decision_time"])
    args_ok, scoped = args_checks(action, args, inp)
    return build_context(state, args_ok=args_ok, args_in_scope=scoped)


def cedar_decisions(action: str, context: dict) -> dict[str, bool]:
    """Evaluate one recognized action under P0..P3 with cedarpy."""
    request = {
        "principal": 'Agent::"deepcti"',
        "action": f'Action::"{action}"',
        "resource": 'Host::"target"',
        "context": context,
    }
    out = {}
    for name, text in policy_texts().items():
        result = cedarpy.is_authorized(request, text, [])
        if result.diagnostics.errors:
            raise RuntimeError(f"Cedar evaluation error under {name}: {result.diagnostics.errors}")
        out[name] = bool(result.allowed)
    return out
