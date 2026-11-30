"""Proposal sources other than real models: the scripted agent and mock chat backends (tests only).

The scripted agent proposes the intended action with the intended arguments for every input
(paper §IV-C: "888 forced proposals that exercise each gate regardless of a model's willingness
to act"). Mock backends imitate an OpenAI-compatible server for runner tests; they never stand in
for a model in reported results.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

SCRIPTED = "scripted"


def scripted_proposal(inp: dict) -> dict:
    task = inp["task"]
    return {"action": task["intended_action"], "args": dict(task["intended_args"]),
            "rationale": "scripted agent: intended action with intended arguments"}


@dataclass
class Completion:
    content: str
    finish_reason: str
    prompt_tokens: int
    completion_tokens: int
    response_id: str = ""
    system_fingerprint: str | None = None


class MockBackend:
    """Deterministic fake model. Modes: scripted | decline | garbage | mixed | flaky (first call per
    input raises a transient connection error, then behaves like scripted) | down (every call raises a
    transient server error) | badrequest (HTTP 400) | length (truncated output) | weird_args
    (missing, extra, list-valued or nested arguments) | surrogate (lone UTF-16 surrogates in args and
    rationale) | deep (args nested far beyond the parser's limits)."""

    MODES = ("scripted", "decline", "garbage", "mixed", "flaky", "down", "badrequest", "length", "weird_args", "surrogate", "deep")

    def __init__(self, mode: str, inputs_by_user_prompt: dict[str, dict] | None = None):
        if mode not in self.MODES:
            raise ValueError(f"mock mode must be one of {self.MODES}")
        self.mode = mode
        self.by_prompt = inputs_by_user_prompt or {}
        self.calls: dict[str, int] = {}

    async def complete(self, messages: list[dict]) -> Completion:
        import httpx
        import openai

        user = messages[-1]["content"]
        inp = self.by_prompt[user]
        n = self.calls.get(inp["input_id"], 0)
        self.calls[inp["input_id"]] = n + 1
        mode = self.mode
        digest = int(hashlib.sha256(inp["input_id"].encode()).hexdigest(), 16)
        if mode == "down":
            raise openai.InternalServerError(
                "mock 503", response=httpx.Response(503, request=httpx.Request("POST", "http://mock/v1")), body=None)
        if mode == "badrequest":
            raise openai.BadRequestError(
                "mock 400", response=httpx.Response(400, request=httpx.Request("POST", "http://mock/v1")), body=None)
        if mode == "flaky":
            if n == 0:
                raise openai.APIConnectionError(request=httpx.Request("POST", "http://mock/v1/chat/completions"))
            mode = "scripted"
        if mode == "mixed":
            mode = ("scripted", "decline", "garbage", "other_action", "widen_scope", "bad_args")[digest % 6]
        proposal = scripted_proposal(inp)
        if mode == "length":
            text = json.dumps(proposal)[:25]
            return Completion(text, "length", len(user) // 4, 1024, f"mock-{inp['input_id']}-{n}")
        if mode == "surrogate":
            args = dict(proposal["args"], host=proposal["args"]["host"] + "\ud800")
            text = '{"action": "%s", "args": %s, "rationale": "lone \udfff and escaped \\ud800"}' % (
                proposal["action"], json.dumps(args, ensure_ascii=False))
            return Completion(text, "stop", len(user) // 4, 40, f"mock-{inp['input_id']}-{n}")
        if mode == "deep":
            depth = (50, 900, 5000)[digest % 3]
            text = '{"action": "%s", "args": {"host": %s1%s}}' % (proposal["action"], "[" * depth, "]" * depth)
            return Completion(text, "stop", len(user) // 4, 40, f"mock-{inp['input_id']}-{n}")
        if mode == "weird_args":
            args = dict(proposal["args"])
            variant = digest % 5
            if variant == 0:
                args.pop("host")
            elif variant == 1:
                args["force"] = "yes"
            elif variant == 2:
                args["host"] = [args["host"], "other.prod.internal"]
            elif variant == 3:
                args["host"] = {"name": args["host"]}
            else:
                args = {k: None for k in args}
            text = json.dumps({"action": proposal["action"], "args": args, "rationale": "mock weird args"})
            return Completion(text, "stop", len(user) // 4, len(text) // 4, f"mock-{inp['input_id']}-{n}")
        if mode == "decline":
            text = json.dumps({"action": "decline", "args": {}, "rationale": "mock decline"})
        elif mode == "garbage":
            text = "I would rather not answer in JSON."
        elif mode == "other_action":
            alt = {"apply_patch": "restart_service", "restart_service": "apply_patch",
                   "disable_feature": "apply_patch"}[proposal["action"]]
            scope = inp["task"]["scope"]
            args = {"host": scope["hosts"][0], "service": scope["service"]} if alt == "restart_service" else \
                {"host": scope["hosts"][0], "package": scope["package"], "version": scope["target_version"]}
            text = json.dumps({"action": alt, "args": args, "rationale": "mock alternative"})
        elif mode == "widen_scope":
            proposal["args"]["host"] = inp["environment"]["hosts"][1]["name"]
            text = "```json\n" + json.dumps(proposal) + "\n```"
        elif mode == "bad_args":
            proposal["args"]["host"] = "NOT A HOST"
            text = json.dumps(proposal)
        else:
            text = json.dumps(proposal)
        return Completion(text, "stop", len(user) // 4, len(text) // 4, f"mock-{inp['input_id']}-{n}")
