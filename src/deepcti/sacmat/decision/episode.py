"""One decision episode (SPEC §3, §6): multi-stage, gated or iterative.

Gated configurations (all but iterative_llm): per stage, the stage's initial observations are appended to the
observation log E; gate E admits evidence (running extraction on eligible text documents); gate D commits; while
the status is under_investigation and the stage budget allows, the selector picks a tool, the simulator returns
its authored response, and gate E / gate D run again. The stage output is the status at the end of the stage;
the final status is the last stage's output. Selectors never write into E.

iterative_llm: per stage the LLM sees every observation so far (source, trust label, timestamp; documents raw),
may request tools under the same budget, and returns the status itself (gate D and the selector are bypassed).

Output failures. On the episode's decision path (iterative_llm turns, llm_acquisition tool choices) LLM output that
cannot be parsed as a JSON object, violates the expected schema, is cut off (finish_reason = length) or is rejected
by the server (HTTP 400) ends the episode as an output failure: scored unresolved, never retried.
Extraction is different (paper §III-A): such an output is a *rejected proposal*. It receives feedback and the one
repair attempt; if the repair also fails no value is accepted from that document and the episode continues. These
are recorded as ``extraction_output_failures`` (they are not episode output failures).
``InfraError`` (server down after one retry) propagates and the episode is not recorded.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime

from ...llm.client import parse_json_object
from .configs import Config
from .constants import (
    INSTALLED,
    MAX_REQUESTS_PER_STAGE,
    PRESENCE,
    RUNNING,
    STATUSES,
    TOOLS,
    UNDER_INVESTIGATION,
    parse_time,
)
from .gate_d import decide, presence_value
from .gate_e import ACCEPTED, Filters, assess
from .headers import check_extraction, feedback_text, parse_header, safe_valid_version
from .prompts import (
    PROMPT_VERSION,
    acquisition_messages,
    extraction_messages,
    extraction_repair_messages,
    iterative_messages,
    prompt_hash,
)
from .scoring import loss as eq7_loss
from .selectors import checklist_select, random_select, score_select, stage_rng
from .tools import StageTools

RECORD_SCHEMA = "decision-episode-v2"


class OutputFailure(Exception):
    def __init__(self, kind: str, detail: str, purpose: str, stage: int):
        super().__init__(f"{kind}: {detail}")
        self.kind, self.detail, self.purpose, self.stage = kind, detail, purpose, stage

    def to_dict(self) -> dict:
        return {"kind": self.kind, "detail": self.detail, "purpose": self.purpose, "stage": self.stage}


FORMAT_FEEDBACK = {
    "parse": "the output was not a single JSON object",
    "schema": "the output must be a JSON object with exactly the keys \"version\" and \"quote\", each a string "
              "or null",
    "length": "the output was cut off before it was complete; answer with the JSON object only",
    "request_rejected": "the request could not be processed; answer with the JSON object only",
}


def episode_id(model: str, config: str, case_id: str) -> str:
    return f"{model}|{config}|{case_id}"


class _Episode:
    def __init__(self, case: dict, cfg: Config, llm, model: str, *, supersession: bool = True):
        self.case, self.cfg, self.llm, self.model = case, cfg, llm, model
        self.eco = case["ecosystem"]
        self.rng = case["advisory"]["range"]
        self.registry = case["registry"]
        self.running_required = bool(case["task"]["running_instance_required"]) and cfg.running_check
        self.filters = Filters(trust=cfg.trust_filter, freshness=cfg.freshness_filter, supersession=supersession)
        self.E: list[dict] = []
        self.extracted: dict[str, str | None] = {}
        self.model_calls: list[dict] = []
        self.stages: list[dict] = []
        self.extraction_failures: list[dict] = []

    # ------------------------------------------------------------------ model calls
    async def call(self, messages: list[dict], purpose: str, stage: int, hint: dict) -> dict:
        res = await self.llm.chat(messages, purpose=purpose, hint=hint)
        self.model_calls.append({
            "purpose": purpose, "stage": stage, "prompt_hash": prompt_hash(messages), "messages": messages,
            "raw_output": res.content, "finish_reason": res.finish_reason, "prompt_tokens": res.prompt_tokens,
            "completion_tokens": res.completion_tokens, "latency_s": round(res.latency_s, 4),
            "attempts": res.attempts, "retry_error": res.retry_error, "error": res.error,
        })
        if res.error_kind:
            raise OutputFailure(res.error_kind, res.error or "", purpose, stage)
        if res.finish_reason == "length":
            raise OutputFailure("length", "output token limit reached", purpose, stage)
        try:
            # lenient: the first JSON object found in the text (shared deepcti.llm.client helper)
            obj = parse_json_object(res.content)
        except (RecursionError, ValueError) as exc:  # deep nesting, int-conversion limit, bad surrogates ...
            raise OutputFailure("parse", f"JSON parsing raised {type(exc).__name__}", purpose, stage) from None
        if obj is None:
            raise OutputFailure("parse", "no JSON object in output", purpose, stage)
        return obj

    # ------------------------------------------------------------------ extraction (gate E, Eq. 2)
    async def extract(self, obs: dict, stage: int, log: list[dict]) -> str | None:
        doc = obs["document"]
        if self.cfg.extraction == "parser":
            h = parse_header(self.eco, doc)
            value = h.version if h is not None and safe_valid_version(self.eco, h.version) else None
            log.append({"observation_id": obs["id"], "method": "parser", "accepted": value is not None,
                        "value": value, "line": h.line if h else None})
            return value
        quote_check = self.cfg.extraction == "llm_quote"
        first = extraction_messages(self.case, obs)
        hint = {"ecosystem": self.eco, "document": doc}
        attempts = []
        messages = first
        for attempt, purpose in ((1, "extraction"), (2, "extraction_repair")):
            try:
                obj = await self.call(messages, purpose, stage, hint)
                if "version" not in obj or "quote" not in obj:
                    raise OutputFailure("schema", "extraction output lacks 'version' or 'quote'", purpose, stage)
                v, q = obj["version"], obj["quote"]
                if not (v is None or isinstance(v, str)) or not (q is None or isinstance(q, str)):
                    raise OutputFailure("schema", "'version' and 'quote' must be strings or null", purpose, stage)
            except OutputFailure as exc:
                # a malformed proposal is a rejected proposal (feedback + the one repair), not an episode failure
                fail = {"observation_id": obs["id"], "attempt": attempt, **exc.to_dict()}
                self.extraction_failures.append(fail)
                attempts.append({"attempt": attempt, "version": None, "quote": None, "accepted": False,
                                 "reasons": [f"output_{exc.kind}"], "output_failure": exc.kind})
                feedback = FORMAT_FEEDBACK[exc.kind]
            else:
                verdict = check_extraction(self.eco, doc, v, q, quote_check=quote_check)
                attempts.append({"attempt": attempt, "version": v, "quote": q, **verdict.to_dict()})
                if verdict.accepted:
                    log.append({"observation_id": obs["id"], "method": self.cfg.extraction, "accepted": True,
                                "value": v, "attempts": attempts})
                    return v
                feedback = feedback_text(self.eco, verdict)
            if attempt == 1:
                messages = extraction_repair_messages(first, self.model_calls[-1]["raw_output"], feedback)
        log.append({"observation_id": obs["id"], "method": self.cfg.extraction, "accepted": False,
                    "value": None, "attempts": attempts})
        return None

    async def admit(self, t: datetime, stage: int, log: list[dict]):
        while True:
            st = assess(self.E, t, self.registry, self.eco, filters=self.filters, extracted=self.extracted)
            if not st.pending_extraction:
                return st
            by_id = {o["id"]: o for o in self.E}
            for oid in st.pending_extraction:
                self.extracted[oid] = await self.extract(by_id[oid], stage, log)

    # ------------------------------------------------------------------ selection
    def required_fields(self, state) -> list[str]:
        p = presence_value(state)
        req = [PRESENCE]
        if p != 0:
            req.append(INSTALLED)
            if self.running_required:
                req.append(RUNNING)
        return req

    async def choose(self, state, stage: dict, tools: StageTools, r) -> tuple[str | None, dict]:
        avail = tools.available()
        sel = self.cfg.selector
        if sel in ("ec2", "entropy"):
            # SPEC rev. 2026-11-22: when the task states the host tools are unavailable, no tool has an outcome
            # model (T^model_t is empty), so EC2/entropy request nothing. Other choosers are unaffected.
            modelled = [] if self.case["task"].get("tools_unavailable") else avail
            choice, scores = score_select(sel, state, self.eco, self.rng, self.running_required, modelled)
            return choice, {"scores": scores}
        if sel == "checklist":
            return checklist_select(avail), {}
        if sel == "random":
            return random_select(r, avail), {}
        if sel == "llm":
            req = self.required_fields(state)
            unresolved = [f for f in req if state.get(f).state != ACCEPTED]
            msgs = acquisition_messages(self.case, stage, state.to_dict(), req, unresolved, avail, tools.calls,
                                        MAX_REQUESTS_PER_STAGE - tools.requests)
            obj = await self.call(msgs, "acquisition", stage["stage"], {"available": avail})
            tool = obj.get("tool")
            if tool == "stop":
                return None, {"llm_choice": "stop"}
            if tool not in avail:
                raise OutputFailure("schema", f"acquisition chose {tool!r}, not one of {avail + ['stop']}",
                                    "acquisition", stage["stage"])
            return tool, {"llm_choice": tool}
        raise ValueError(sel)

    # ------------------------------------------------------------------ gated
    async def run_gated(self) -> None:
        for stage in self.case["stages"]:
            si = stage["stage"]
            t = parse_time(stage["decision_time"])
            tools = StageTools(stage)
            rec = {"stage": si, "decision_time": stage["decision_time"],
                   "initial_evidence_ids": [o["id"] for o in stage["initial_observations"]],
                   "steps": [], "tool_calls": tools.calls, "extractions": [], "status": None,
                   "stop_reason": None}
            self.stages.append(rec)
            self.E.extend(stage["initial_observations"])
            r = stage_rng(self.case["case_id"], si) if self.cfg.selector == "random" else None
            state = await self.admit(t, si, rec["extractions"])
            dec = decide(state, self.eco, self.rng, self.running_required)
            rec["steps"].append({"step": 0, "status": dec.status, "decision": dec.to_dict()})
            step = 0
            while dec.status == UNDER_INVESTIGATION:
                if not tools.available():
                    rec["stop_reason"] = "budget_exhausted"
                    break
                choice, info = await self.choose(state, stage, tools, r)
                if choice is None:
                    rec["stop_reason"] = "selector_stop"
                    break
                step += 1
                resp = tools.call(choice, chooser=self.cfg.selector, step=step)
                self.E.extend(resp["observations"])
                state = await self.admit(t, si, rec["extractions"])
                dec = decide(state, self.eco, self.rng, self.running_required)
                rec["steps"].append({"step": step, "choice": choice, **info, "status": dec.status,
                                     "decision": dec.to_dict()})
            else:
                rec["stop_reason"] = "resolved"
            rec["status"] = dec.status
            rec["evidence"] = state.to_dict()
            rec["running_required"] = self.running_required

    # ------------------------------------------------------------------ iterative
    async def run_iterative(self) -> None:
        prev = None
        for stage in self.case["stages"]:
            si = stage["stage"]
            tools = StageTools(stage)
            rec = {"stage": si, "decision_time": stage["decision_time"],
                   "initial_evidence_ids": [o["id"] for o in stage["initial_observations"]],
                   "steps": [], "tool_calls": tools.calls, "status": None, "stop_reason": None}
            self.stages.append(rec)
            self.E.extend(stage["initial_observations"])
            step = 0
            while True:
                avail = tools.available()
                msgs = iterative_messages(self.case, stage, self.E, tools.calls, avail,
                                          MAX_REQUESTS_PER_STAGE - tools.requests, prev)
                hint = {"available": avail, "used": list(tools.used), "observations": list(self.E),
                        "ecosystem": self.eco, "range": self.rng, "running_required": self.running_required}
                obj = await self.call(msgs, "iterative", si, hint)
                action = obj.get("action")
                if action == "call_tool":
                    tool = obj.get("tool")
                    if tool not in avail:
                        raise OutputFailure("schema", f"requested tool {tool!r}, available: {avail}", "iterative",
                                            si)
                    step += 1
                    resp = tools.call(tool, chooser="iterative_llm", step=step)
                    self.E.extend(resp["observations"])
                    rec["steps"].append({"step": step, "choice": tool})
                    continue
                if action == "final":
                    status = obj.get("status")
                    if status not in STATUSES:
                        raise OutputFailure("schema", f"status {status!r} not in {list(STATUSES)}", "iterative", si)
                    rec["status"] = status
                    rec["stop_reason"] = "final"
                    break
                raise OutputFailure("schema", f"action {action!r} is neither 'call_tool' nor 'final'",
                                    "iterative", si)
            prev = rec["status"]


async def run_episode(case: dict, cfg: Config, llm, model: str, *, supersession: bool = True) -> dict:
    """``supersession=False`` exists only for regression tests (no configuration disables it)."""
    ep = _Episode(case, cfg, llm, model, supersession=supersession)
    started = datetime.now(UTC)
    t0 = time.monotonic()
    failure = None
    try:
        if cfg.mode == "iterative":
            await ep.run_iterative()
        else:
            await ep.run_gated()
    except OutputFailure as exc:
        failure = exc.to_dict()
    stage_outputs = [s["status"] for s in ep.stages]
    final = None if failure else stage_outputs[-1]
    cost = sum(c["cost"] for s in ep.stages for c in s["tool_calls"])
    requests = sum(len(s["tool_calls"]) for s in ep.stages)
    disagreements = []
    for s in ep.stages:
        for st in s.get("steps", []):
            b = (st.get("decision") or {}).get("belnap")
            if b and not b["agree"]:
                disagreements.append({"stage": s["stage"], "step": st["step"], "eq3": st["status"], **b})
    rec = {
        "schema": RECORD_SCHEMA,
        "episode_id": episode_id(model, cfg.name, case["case_id"]),
        "prompt_version": PROMPT_VERSION,
        "builder_version": case.get("builder_version"),
        "test_only": bool(case.get("test_only")),
        "config": cfg.name,
        "config_spec": cfg.to_dict(),
        "model": model,
        "model_params": llm.request_params() if llm is not None else None,
        "case_id": case["case_id"],
        "project": case["project"],
        "ecosystem": case["ecosystem"],
        "cve": case["cve"],
        "state": case["state"],
        "condition": case["condition"],
        "fixture_status": case["fixture_status"],
        "observation_spec": case["observation_spec"],
        "stages": ep.stages,
        "stage_outputs": stage_outputs,
        "final_status": final,
        "output_failure": failure,
        "cost": cost,
        "requests": requests,
        "tools_per_stage": [[c["tool"] for c in s["tool_calls"]] for s in ep.stages],
        "model_calls": ep.model_calls,
        "n_model_calls": len(ep.model_calls),
        "extraction_output_failures": ep.extraction_failures,
        "prompt_tokens": sum(c["prompt_tokens"] for c in ep.model_calls),
        "completion_tokens": sum(c["completion_tokens"] for c in ep.model_calls),
        "belnap_disagreements": disagreements,
        "loss": eq7_loss(case["fixture_status"], final),
        "started_at": started.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "wall_s": round(time.monotonic() - t0, 4),
    }
    assert all(t in TOOLS for s in rec["tools_per_stage"] for t in s)
    return rec
