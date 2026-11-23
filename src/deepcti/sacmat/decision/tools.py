"""Tool simulator with costs and the per-stage budget (SPEC §3.1; paper §III-C, §IV-B).

Each stage of a case carries authored responses for ``metadata`` (cost 1), ``runtime`` (cost 2) and ``notes``
(cost 1). Within a stage each tool may run at most once and at most two requests may be made. A request that
returns an error still counts and costs.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field

from .constants import MAX_REQUESTS_PER_STAGE, TOOL_COST, TOOLS


class BudgetError(RuntimeError):
    pass


@dataclass
class StageTools:
    stage: dict
    used: list[str] = field(default_factory=list)
    calls: list[dict] = field(default_factory=list)

    @property
    def requests(self) -> int:
        return len(self.used)

    @property
    def cost(self) -> int:
        return sum(TOOL_COST[t] for t in self.used)

    def budget_left(self) -> bool:
        return self.requests < MAX_REQUESTS_PER_STAGE

    def available(self) -> list[str]:
        """Tools that may still be requested in this stage (catalog order)."""
        if not self.budget_left():
            return []
        return [t for t in TOOLS if t not in self.used]

    def call(self, tool: str, *, chooser: str, step: int) -> dict:
        if tool not in TOOLS:
            raise BudgetError(f"unknown tool {tool!r}")
        if tool in self.used:
            raise BudgetError(f"tool {tool!r} already used in this stage")
        if not self.budget_left():
            raise BudgetError("request budget exhausted for this stage")
        resp = copy.deepcopy(self.stage["tool_responses"][tool])
        self.used.append(tool)
        rec = {
            "stage": self.stage["stage"], "step": step, "tool": tool, "cost": TOOL_COST[tool], "chooser": chooser,
            "status": resp["status"], "message": resp.get("message", ""),
            "observation_ids": [o["id"] for o in resp["observations"]],
        }
        self.calls.append(rec)
        return resp
