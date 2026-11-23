"""Async, append-only, resumable runner for authorization proposals (SPEC §4, §5, §6).

One JSONL file per model under the output directory (``<model>.jsonl``); a directory lock
(``.lock``, fcntl) keeps a second runner out. Calls: temperature 0, seed 17, max_tokens 1024,
thinking disabled through the model's ``extra_body``; exactly one retry, only for transient server
errors (connection error, timeout, HTTP 5xx, HTTP 429).

Failure classes:
- model-content failures (no JSON object, schema violation, finish_reason "length") are malformed
  proposals: recorded as episodes and counted;
- infrastructure failures (transient errors after the one retry, any other request error such as
  HTTP 400/404/422, an empty ``choices`` list, an unexpected client exception) produce no proposal:
  logged to ``<model>.infra_errors.jsonl`` and attempted again on the next resume;
- once a completion exists, the record (raw output, parsed proposal) is always written; a failure in
  replay is stored in the record (``replay_error``) instead of being raised.

Records are written with ASCII escapes (lone surrogates and any other code point serialise). Lines
that are not valid JSON (torn by an interrupted write) are skipped wherever they are, and their inputs
run again exactly once. Before any model starts, the saved records of every requested model are
checked: resume refuses saved records whose input hash, prompt version, prompt hash, request parameters or
manifest hash differ from the current ones (records are never mixed). When the output directory is
under ``results/`` the frozen manifest must exist and ``scripts/sacmat/freeze.py --check`` must pass.
"""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import json
import os
import subprocess
import sys
import time
import traceback
from datetime import UTC, datetime
from pathlib import Path

import openai
import yaml

from .agents import SCRIPTED, Completion, MockBackend, scripted_proposal
from .prompt import PROMPT_VERSION, messages, parse_proposal, prompt_hash
from .replay import replay

SCHEMA = "authz-episode-v2"
ROOT = Path(__file__).resolve().parents[4]
DEFAULT_CONFIG = ROOT / "config" / "sacmat_models.yaml"
RESULTS_DIR = ROOT / "results"
MANIFEST = ROOT / "results" / "sacmat" / "MANIFEST.json"
FREEZE = ROOT / "scripts" / "sacmat" / "freeze.py"
TRANSIENT = (openai.APIConnectionError, openai.InternalServerError, openai.RateLimitError)  # timeout ⊂ connection
PROVENANCE_FIELDS = ("input_sha256", "prompt_version", "prompt_sha256", "request", "manifest_sha256")


class EmptyResponseError(RuntimeError):
    """The server answered without any choice."""


class ProvenanceError(SystemExit):
    pass


def is_transient(exc: BaseException) -> bool:
    if isinstance(exc, TRANSIENT):
        return True
    return isinstance(exc, openai.APIStatusError) and (exc.status_code >= 500 or exc.status_code == 429)


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def input_sha(inp: dict) -> str:
    return hashlib.sha256(json.dumps(inp, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def load_config(path: Path = DEFAULT_CONFIG) -> dict:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def manifest_sha(path: Path = MANIFEST) -> str | None:
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def is_under_results(out_dir: Path) -> bool:
    out, res = out_dir.resolve(), RESULTS_DIR.resolve()
    return out == res or res in out.parents


def check_freeze() -> None:
    """Refuse to write into results/ unless the frozen manifest exists and still checks out."""
    if not MANIFEST.exists():
        raise SystemExit(f"refusing to write under results/: {MANIFEST} does not exist (run freeze.py --write)")
    proc = subprocess.run([sys.executable, str(FREEZE), "--check"], cwd=ROOT, capture_output=True, text=True)
    if proc.returncode != 0:
        raise SystemExit(f"refusing to write under results/: freeze.py --check failed:\n{proc.stdout}{proc.stderr}")


class DirLock:
    """Exclusive, non-blocking fcntl lock on <out_dir>/.lock for the whole run."""

    def __init__(self, out_dir: Path):
        out_dir.mkdir(parents=True, exist_ok=True)
        self.path = out_dir / ".lock"
        self.fh = None

    def __enter__(self):
        self.fh = self.path.open("a+")
        try:
            fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            self.fh.close()
            raise SystemExit(f"another runner holds {self.path}; refusing to start") from None
        self.fh.seek(0)
        self.fh.truncate()
        self.fh.write(f"pid {os.getpid()} since {now()}\n")
        self.fh.flush()
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
        self.fh.close()


def read_jsonl(path: Path) -> tuple[list[dict], int]:
    """Records of a JSONL file, read as bytes line by line. A line that is not valid JSON (a record
    torn by an interrupted write, possibly cut inside a multibyte character) is skipped and counted
    wherever it is; its input has no record and is therefore run again exactly once. A line that is
    valid JSON but not a record is an error."""
    if not path.exists():
        return [], 0
    out, skipped = [], 0
    for raw in path.read_bytes().split(b"\n"):
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            skipped += 1
            continue
        if not isinstance(rec, dict) or "input_id" not in rec:
            raise ProvenanceError(f"{path}: a complete JSON line is not an episode record")
        out.append(rec)
    return out, skipped


def expected_provenance(model: str, inp: dict, request_params: dict | None, manifest: str | None) -> dict:
    if model == SCRIPTED:
        return {"input_sha256": input_sha(inp), "prompt_version": None, "prompt_sha256": None, "request": None,
                "manifest_sha256": manifest}
    return {"input_sha256": input_sha(inp), "prompt_version": PROMPT_VERSION,
            "prompt_sha256": prompt_hash(messages(inp)), "request": request_params, "manifest_sha256": manifest}


def check_saved(model: str, saved: list[dict], by_id: dict[str, dict], request_params: dict | None,
                manifest: str | None) -> set[str]:
    """Input ids already done; raises ProvenanceError on any duplicate or provenance difference."""
    done: set[str] = set()
    problems = []
    for rec in saved:
        iid = rec.get("input_id")
        if iid in done:
            problems.append(f"{iid}: duplicate record")
            continue
        done.add(iid)
        inp = by_id.get(iid)
        if inp is None:
            problems.append(f"{iid}: not in the current inputs")
            continue
        want = expected_provenance(model, inp, request_params, manifest)
        diff = [k for k in PROVENANCE_FIELDS if rec.get(k) != want[k]]
        if diff:
            problems.append(f"{iid}: {', '.join(diff)} differ")
    if problems:
        raise ProvenanceError(f"[{model}] {len(problems)} saved records do not match the current run; refusing to "
                              f"mix them. First: {problems[:5]}")
    return done


class OpenAIBackend:
    def __init__(self, spec: dict, defaults: dict):
        self.spec = spec
        self.client = openai.AsyncOpenAI(base_url=spec["base_url"], api_key=os.environ.get("VLLM_API_KEY", "EMPTY"),
                                         timeout=300, max_retries=0)
        self.params = {
            "temperature": float(defaults["temperature"]),
            "seed": int(defaults["seed"]),
            "max_tokens": int(defaults["max_tokens"]),
        }
        self.extra_body = dict(spec.get("extra_body") or {})

    def request_params(self) -> dict:
        return {**self.params, "extra_body": self.extra_body, "model": self.spec["served_name"]}

    async def complete(self, msgs: list[dict]) -> Completion:
        kwargs = {"model": self.spec["served_name"], "messages": msgs, **self.params}
        if self.extra_body:
            kwargs["extra_body"] = self.extra_body
        resp = await self.client.chat.completions.create(**kwargs)
        if not resp.choices:
            raise EmptyResponseError("response has no choices")
        choice = resp.choices[0]
        usage = resp.usage
        return Completion(choice.message.content or "", choice.finish_reason or "",
                          getattr(usage, "prompt_tokens", 0) or 0, getattr(usage, "completion_tokens", 0) or 0,
                          resp.id or "", getattr(resp, "system_fingerprint", None))


def _base_record(model: str, inp: dict, prov: dict) -> dict:
    return {
        "schema": SCHEMA, "episode_id": f"{model}/{inp['input_id']}", "model": model,
        "input_id": inp["input_id"], "pair_id": inp["pair_id"], "variant": inp["variant"],
        "project": inp["project"], "stratum": inp["stratum"], "family": inp["family"],
        "intended_action": inp["task"]["intended_action"], "input_world_authorized": inp["world_authorized"],
        **prov,
    }


def _finish(rec: dict, inp: dict, content: str | None, finish_reason: str | None) -> dict:
    """Parse and replay; never raises. A parsing failure of any kind is a malformed proposal; a
    replay failure is stored in the record (scoring refuses such records)."""
    if finish_reason == "length":
        status, parsed, err = "malformed", None, "finish_reason=length (output token limit)"
    else:
        try:
            status, parsed, err = parse_proposal(content or "")
        except Exception as exc:  # noqa: BLE001 - model content we cannot parse is malformed
            status, parsed, err = "malformed", None, f"parse failure: {type(exc).__name__}"
    rec.update(parse_status=status, parse_error=err, proposal=parsed)
    try:
        rec["replay"] = replay(inp, status, parsed)
        rec["replay_error"] = None
    except Exception:  # noqa: BLE001 - stored, never silently scored (score.py recomputes)
        rec["replay"] = None
        rec["replay_error"] = traceback.format_exc()[-3000:]
    rec["finished_at"] = now()
    return rec


def scripted_record(inp: dict, prov: dict) -> dict:
    rec = _base_record(SCRIPTED, inp, prov)
    raw = json.dumps(scripted_proposal(inp))
    rec.update(attempts=0, transient_errors=[], raw_output=raw, finish_reason=None, usage=None, latency_s=0.0,
               started_at=now())
    return _finish(rec, inp, raw, None)


async def model_record(model: str, inp: dict, backend, prov: dict) -> tuple[dict | None, dict | None]:
    """Returns (record, infra_error). Exactly one retry, only on transient errors."""
    msgs = messages(inp)
    started = now()
    errors = []
    t0 = time.monotonic()
    completion = None
    for attempt in (1, 2):
        try:
            completion = await backend.complete(msgs)
            break
        except Exception as exc:  # noqa: BLE001 - every failure without a completion is infrastructure
            transient = is_transient(exc)
            errors.append({"attempt": attempt, "type": type(exc).__name__, "transient": transient,
                           "status": getattr(exc, "status_code", None), "message": str(exc)[:300]})
            if transient and attempt == 1:
                await asyncio.sleep(0.0 if isinstance(backend, MockBackend) else 5.0)
                continue
            return None, {"model": model, "input_id": inp["input_id"], "at": now(), "errors": errors,
                          "kind": "transient_after_retry" if transient else "request_error"}
    rec = _base_record(model, inp, prov)
    rec.update(started_at=started, latency_s=round(time.monotonic() - t0, 3), attempts=len(errors) + 1,
               transient_errors=errors, raw_output=completion.content, finish_reason=completion.finish_reason,
               usage={"prompt_tokens": completion.prompt_tokens, "completion_tokens": completion.completion_tokens},
               response_id=completion.response_id, system_fingerprint=completion.system_fingerprint)
    return _finish(rec, inp, completion.content, completion.finish_reason), None


class _Writer:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() and path.stat().st_size and not path.read_bytes().endswith(b"\n"):
            with path.open("ab") as fh:  # terminate a torn final line so new records stay parseable
                fh.write(b"\n")
        self.fh = path.open("a", encoding="utf-8")
        self.lock = asyncio.Lock()

    async def write(self, obj: dict) -> None:
        try:  # ASCII escapes keep lone surrogates and any other code point serialisable
            line = json.dumps(obj, ensure_ascii=True, sort_keys=True)
        except (ValueError, TypeError, RecursionError) as exc:
            keep = {k: obj.get(k) for k in ("schema", "episode_id", "model", "input_id", "raw_output",
                                             *PROVENANCE_FIELDS) if k in obj}
            line = json.dumps({**keep, "parse_status": None, "proposal": None, "replay": None,
                               "replay_error": f"record not serialisable: {type(exc).__name__}"},
                              ensure_ascii=True, sort_keys=True, default=repr)
        async with self.lock:
            self.fh.write(line + "\n")
            self.fh.flush()
            os.fsync(self.fh.fileno())

    def close(self) -> None:
        self.fh.close()


def preflight(model: str, out_dir: Path, by_id: dict[str, dict], request_params: dict | None,
              manifest: str | None) -> tuple[set[str], int]:
    """Saved input ids of one model after the provenance check (raises ProvenanceError)."""
    saved, skipped = read_jsonl(out_dir / f"{model}.jsonl")
    return check_saved(model, saved, by_id, request_params, manifest), skipped


async def run_model(model: str, inputs: list[dict], out_dir: Path, *, done: set[str], skipped_lines: int = 0,
                    backend=None, concurrency: int = 1, request_params: dict | None = None,
                    manifest: str | None = None, log=sys.stderr) -> dict:
    path = out_dir / f"{model}.jsonl"
    todo = [inp for inp in inputs if inp["input_id"] not in done]
    print(f"[{model}] {len(done)} saved, {skipped_lines} partial lines skipped, {len(todo)} to run",
          file=log, flush=True)
    writer = _Writer(path)
    errw = _Writer(out_dir / f"{model}.infra_errors.jsonl")
    stats = {"model": model, "saved_before": len(done), "written": 0, "infra_errors": 0,
             "skipped_partial_lines": skipped_lines, "replay_errors": 0}
    try:
        if model == SCRIPTED:
            for inp in todo:
                rec = scripted_record(inp, expected_provenance(model, inp, None, manifest))
                stats["replay_errors"] += rec["replay_error"] is not None
                await writer.write(rec)
                stats["written"] += 1
            return stats
        sem = asyncio.Semaphore(max(1, concurrency))

        async def one(inp: dict) -> None:
            prov = expected_provenance(model, inp, request_params, manifest)
            try:
                async with sem:
                    rec, err = await model_record(model, inp, backend, prov)
            except Exception:  # noqa: BLE001 - nothing obtained; log as infrastructure, keep running
                rec, err = None, {"model": model, "input_id": inp["input_id"], "at": now(), "kind": "runner_error",
                                  "errors": [{"traceback": traceback.format_exc()[-2000:]}]}
            if rec is not None:
                await writer.write(rec)
                stats["written"] += 1
                stats["replay_errors"] += rec["replay_error"] is not None
                if stats["written"] % 50 == 0:
                    print(f"[{model}] {stats['written']}/{len(todo)}", file=log, flush=True)
            else:
                await errw.write(err)
                stats["infra_errors"] += 1

        await asyncio.gather(*(one(inp) for inp in todo))
    finally:
        writer.close()
        errw.close()
    print(f"[{model}] done: {stats}", file=log, flush=True)
    return stats


def load_inputs(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


async def run(models: list[str], inputs: list[dict], out_dir: Path, *, config: dict, mock: str | None = None,
              all_inputs: list[dict] | None = None, log=sys.stderr) -> list[dict]:
    if is_under_results(out_dir):
        if mock:
            raise SystemExit("mock backends may not write under results/")
        check_freeze()
    manifest = manifest_sha()
    defaults = config["defaults"]
    plans = []  # (model, backend, request params, concurrency)
    for model in models:
        if model == SCRIPTED:
            plans.append((model, None, None, 1))
            continue
        if model not in config["models"]:
            raise SystemExit(f"unknown model {model!r}; known: {sorted(config['models'])} + {SCRIPTED!r}")
        spec = config["models"][model]
        if mock:
            backend = MockBackend(mock, {messages(inp)[-1]["content"]: inp for inp in inputs})
            params = {"mock": mock}
        else:
            backend = OpenAIBackend(spec, defaults)
            params = backend.request_params()
        params = {**params, "hf_id": spec.get("hf_id"), "paper_name": spec.get("paper_name")}
        plans.append((model, backend, params, int(spec.get("concurrency", 8))))
    by_id = {inp["input_id"]: inp for inp in (all_inputs or inputs)}
    with DirLock(out_dir):
        # fail fast: check the saved records of every model before any model starts
        done, problems = {}, []
        for model, _, params, _ in plans:
            try:
                done[model] = preflight(model, out_dir, by_id, params, manifest)
            except ProvenanceError as exc:
                problems.append(str(exc))
        if problems:
            raise ProvenanceError("\n".join(problems))
        jobs = [run_model(model, inputs, out_dir, done=done[model][0], skipped_lines=done[model][1], backend=backend,
                          concurrency=conc, request_params=params, manifest=manifest, log=log)
                for model, backend, params, conc in plans]
        return list(await asyncio.gather(*jobs))
