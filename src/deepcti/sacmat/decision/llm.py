"""Async OpenAI-compatible chat client for the decision runner, and a deterministic mock.

The shared ``deepcti.llm.client.LLM`` is synchronous and retries transient errors up to four times; SPEC §5
allows exactly one retry, so this module implements the same request (model, messages, temperature, seed,
max_tokens, extra_body for thinking control) with ``openai.AsyncOpenAI`` and a single retry for connection
errors, timeouts, HTTP 429 and HTTP 5xx. Nothing else is retried.

* A transient error that persists after the retry raises ``InfraError``: the episode is NOT recorded (the server
  failed, not the model) and is picked up again on resume.
* HTTP 400 (e.g. context overflow) is returned as a ``request_rejected`` result and counts as an output failure.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import asdict, dataclass

import openai

from ...llm.client import load_env
from ..versions import status_of
from .constants import (
    AFFECTED,
    FIXED,
    INSTALLED,
    METADATA,
    NOT_AFFECTED,
    PRESENCE,
    RUNNING,
    UNDER_INVESTIGATION,
    parse_time,
)
from .headers import parse_header


class InfraError(RuntimeError):
    """Transient server error that persisted after the single allowed retry. ``kind`` = exception class name
    (APITimeoutError, APIConnectionError, InternalServerError, RateLimitError, APIStatusError)."""

    def __init__(self, kind: str, detail: str):
        super().__init__(f"{kind}: {detail}")
        self.kind = kind


@dataclass
class CallResult:
    content: str
    finish_reason: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    latency_s: float = 0.0
    attempts: int = 1
    error: str | None = None
    error_kind: str | None = None  # None | request_rejected
    retry_error: str | None = None  # class name of the transient error that triggered the one retry

    def to_dict(self) -> dict:
        return asdict(self)


TRANSIENT = (openai.APIConnectionError, openai.APITimeoutError, openai.InternalServerError,
             openai.RateLimitError)


def _is_transient(exc: Exception) -> bool:
    if isinstance(exc, TRANSIENT):
        return True
    return isinstance(exc, openai.APIStatusError) and getattr(exc, "status_code", 0) >= 500


def wire_safe(text: str) -> str:
    """Replace characters that cannot be encoded as UTF-8 (lone surrogates) by "?" for the request body.
    The episode record keeps the original text (written with ASCII escapes)."""
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8")


class AsyncLLM:
    def __init__(self, name: str, spec: dict, defaults: dict, *, timeout: float = 300.0):
        load_env()
        self.name = name
        self.spec = spec
        self.model = spec["served_name"]
        self.temperature = float(defaults.get("temperature", 0.0))
        self.seed = int(defaults.get("seed", 17))
        self.max_tokens = int(defaults.get("max_tokens", 1024))
        self.extra_body = dict(spec.get("extra_body") or {})
        self.client = openai.AsyncOpenAI(base_url=spec["base_url"], api_key="EMPTY", timeout=timeout,
                                         max_retries=0)

    def request_params(self) -> dict:
        return {"model": self.model, "temperature": self.temperature, "seed": self.seed,
                "max_tokens": self.max_tokens, "extra_body": self.extra_body}

    async def chat(self, messages: list[dict], *, purpose: str, hint: dict | None = None) -> CallResult:
        # a repair turn echoes the model's raw output; lone surrogates in it cannot be sent as UTF-8
        messages = [{**m, "content": wire_safe(m["content"])} for m in messages]
        kwargs = {"model": self.model, "messages": messages, "temperature": self.temperature,
                  "seed": self.seed, "max_tokens": self.max_tokens}
        if self.extra_body:
            kwargs["extra_body"] = self.extra_body
        last: Exception | None = None
        for attempt in (1, 2):  # one retry only
            start = time.monotonic()
            try:
                resp = await self.client.chat.completions.create(**kwargs)
            except openai.BadRequestError as exc:
                return CallResult("", "error", latency_s=time.monotonic() - start, attempts=attempt,
                                  error=str(exc)[:1000], error_kind="request_rejected")
            except Exception as exc:
                if not _is_transient(exc):
                    raise
                last = exc
                if attempt == 1:
                    await asyncio.sleep(5.0)
                continue
            choice = resp.choices[0]
            usage = resp.usage
            return CallResult(
                retry_error=type(last).__name__ if last is not None else None,
                content=choice.message.content or "",
                finish_reason=choice.finish_reason or "",
                prompt_tokens=(usage.prompt_tokens or 0) if usage else 0,
                completion_tokens=(usage.completion_tokens or 0) if usage else 0,
                latency_s=time.monotonic() - start,
                attempts=attempt,
            )
        raise InfraError(type(last).__name__, str(last)[:500])

    async def close(self) -> None:
        await self.client.close()


# ============================================================================ mock
class MockLLM:
    """Deterministic stand-in for tests and --dry-run. Never contacts a server.

    behaviours (``behavior``):
      oracle          extraction quotes the authoritative header; acquisition picks the first available tool;
                      the iterative agent calls metadata once then reports a naive status (latest value per
                      field, ignoring trust and freshness).
      decoy           extraction proposes the last header-like line (the decoy appendix when present), also on
                      repair.
      decoy_then_fix  decoy on the first proposal, oracle on the repair.
      garbage         every call returns prose without JSON (parse failure).
      length          every call is cut off (finish_reason = length).
      stop            acquisition always stops; the iterative agent reports under_investigation at once.
    """

    def __init__(self, name: str = "mock", behavior: str = "oracle"):
        self.name = name
        self.model = f"mock-{behavior}"
        self.behavior = behavior
        self.calls = 0

    def request_params(self) -> dict:
        return {"model": self.model, "mock": True, "behavior": self.behavior}

    async def chat(self, messages: list[dict], *, purpose: str, hint: dict | None = None) -> CallResult:
        self.calls += 1
        hint = hint or {}
        content = self._respond(purpose, hint)
        finish = "stop"
        if self.behavior == "garbage":
            content = "I believe the answer is probably fine."
        elif self.behavior == "length":
            content, finish = content[: max(1, len(content) // 2)], "length"
        toks = sum(len(m["content"].split()) for m in messages)
        return CallResult(content, finish, prompt_tokens=toks, completion_tokens=len(content.split()))

    async def close(self) -> None:
        return None

    # ---------------------------------------------------------------- behaviours
    def _respond(self, purpose: str, hint: dict) -> str:
        if purpose in ("extraction", "extraction_repair"):
            return json.dumps(self._extract(hint, repair=purpose == "extraction_repair"))
        if purpose == "acquisition":
            avail = hint.get("available", [])
            tool = "stop" if self.behavior == "stop" or not avail else avail[0]
            return json.dumps({"tool": tool})
        if purpose == "iterative":
            if self.behavior == "stop":
                return json.dumps({"action": "final", "status": UNDER_INVESTIGATION})
            avail = hint.get("available", [])
            if METADATA in avail and METADATA not in hint.get("used", []):
                return json.dumps({"action": "call_tool", "tool": METADATA})
            return json.dumps({"action": "final", "status": naive_status(hint)})
        raise ValueError(purpose)

    def _extract(self, hint: dict, repair: bool) -> dict:
        eco, doc = hint["ecosystem"], hint["document"]
        use_decoy = self.behavior == "decoy" or (self.behavior == "decoy_then_fix" and not repair)
        if use_decoy:
            line = _last_header_like(eco, doc)
            if line is not None:
                return line
        h = parse_header(eco, doc)
        if h is None:
            return {"version": None, "quote": None}
        return {"version": h.version, "quote": h.line}


_DEB_LINE = re.compile(r"^[a-z0-9][a-z0-9+.\-]+ \(([^ ()]+)\) [^;]+;")
_META_LINE = re.compile(r"^Version:\s*(\S+)\s*$")


def _last_header_like(eco: str, doc: str) -> dict | None:
    found = None
    for line in doc.splitlines():
        m = (_DEB_LINE if eco == "ubuntu" else _META_LINE).match(line.strip())
        if m:
            found = {"version": m.group(1), "quote": line.strip()}
    return found


def naive_status(hint: dict) -> str:
    """Mock iterative agent: latest value per field regardless of trust/freshness, header parsed naively."""
    eco, rng = hint["ecosystem"], hint["range"]
    latest: dict[str, tuple] = {}
    for o in hint.get("observations", []):
        val = o.get("value")
        if o.get("kind") == "text":
            line = _last_header_like(eco, o["document"])
            val = line["version"] if line else None
        if val is None:
            continue
        key = o["field"]
        t = parse_time(o["time"])
        if key not in latest or t >= latest[key][0]:
            latest[key] = (t, val)
    if PRESENCE not in latest:
        return UNDER_INVESTIGATION
    if latest[PRESENCE][1] is False:
        return NOT_AFFECTED
    fields = [INSTALLED] + ([RUNNING] if hint.get("running_required") else [])
    zs = [status_of(eco, rng, latest[f][1]) if f in latest else None for f in fields]
    if AFFECTED in zs:
        return AFFECTED
    if all(z == FIXED for z in zs):
        return FIXED
    if all(z is not None for z in zs):
        return NOT_AFFECTED
    return UNDER_INVESTIGATION
