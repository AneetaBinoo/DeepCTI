"""Resumable, append-only runner for the decision study (SPEC §3.5, §5, §6).

* One JSONL file per (model, config): ``<out>/<model>__<config>.jsonl``. Records are appended (one ``write`` of a
  complete line, then fsync) and never rewritten.
* Exclusive ``fcntl.flock`` on ``<out>/.lock``: a second runner on the same directory refuses to start.
* Resume: episode ids already present are skipped. A torn last line (crash during a write) is left in place, a
  newline is appended after it so later records stay parseable, and the torn episode runs again.
* Episodes whose model server failed after the single retry (``InfraError``; timeouts included) are not recorded;
  they go to ``_infra_errors.jsonl``, are counted per kind, and run again on resume. After
  ``max_consecutive_infra`` such failures for one model the runner stops that model.
* Every record and every ``_runs.jsonl`` entry carries the sha256 of ``results/sacmat/MANIFEST.json`` (None if
  absent), the cases hash and the prompt version. When ``--out`` lies under ``results/`` the runner refuses to start
  unless the manifest exists and ``scripts/sacmat/freeze.py --check`` passes, and it never writes mock or
  TEST-ONLY episodes there. Resume refuses duplicate episode ids, records filed under another model/config, and
  files whose records differ in cases hash, prompt version, manifest hash or model parameters.
* SIGINT/SIGTERM: stop scheduling, let in-flight episodes finish and be written, exit; a second signal cancels
  in-flight episodes (not written). A non-transient error in one worker cancels and awaits its siblings, stops the
  other models gracefully, and is re-raised after every task has finished; files are closed only after that.
* Order: per (model i, project j, case k within the project) the configuration order is cyclically shifted by
  i + j + k.
"""

from __future__ import annotations

import asyncio
import fcntl
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import yaml

from .cases import load_cases
from .configs import CONFIG_ORDER, CONFIGS
from .episode import episode_id, run_episode
from .llm import AsyncLLM, InfraError, MockLLM
from .prompts import PROMPT_VERSION

ROOT = Path(__file__).resolve().parents[4]
RESULTS = ROOT / "results"
MANIFEST = RESULTS / "sacmat" / "MANIFEST.json"
FREEZE = ROOT / "scripts" / "sacmat" / "freeze.py"
DEFAULT_OUT = RESULTS / "sacmat" / "episodes" / "decision"
DEFAULT_CASES = ROOT / "data" / "sacmat" / "decision" / "cases.jsonl"
DEFAULT_MODELS = ROOT / "config" / "sacmat_models.yaml"


def now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def load_panel(path: Path) -> tuple[dict, dict]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    return dict(data.get("defaults") or {}), dict(data["models"])


def out_file(out_dir: Path, model: str, config: str) -> Path:
    return Path(out_dir) / f"{model}__{config}.jsonl"


def file_sha256(path: Path) -> str | None:
    path = Path(path)
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.exists() else None


def canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, default=str)


def under(path: Path, root: Path) -> bool:
    try:
        Path(path).resolve().relative_to(Path(root).resolve())
        return True
    except ValueError:
        return False


def parse_record_line(line: bytes) -> dict | None:
    """One JSONL line -> record, or None if it is torn / undecodable / not a record. Never raises."""
    try:
        rec = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):  # JSONDecodeError and UnicodeDecodeError are ValueErrors
        return None
    if not isinstance(rec, dict) or not isinstance(rec.get("episode_id"), str):
        return None
    return rec


def read_existing(path: Path, model: str | None = None, config: str | None = None) -> tuple[set[str], dict]:
    """Episode ids recorded in ``path`` and integrity facts (hashes, versions, model params, torn lines,
    duplicate ids, records whose model/config does not match the file)."""
    ids: set[str] = set()
    info = {"cases_sha256": set(), "prompt_version": set(), "manifest_sha256": set(), "model_params": set(),
            "torn_lines": 0, "needs_newline": False, "duplicates": [], "misfiled": []}
    if not path.exists():
        return ids, info
    raw = path.read_bytes()
    if raw and not raw.endswith(b"\n"):
        info["needs_newline"] = True
    for line in raw.split(b"\n"):
        if not line.strip():
            continue
        rec = parse_record_line(line)
        if rec is None:
            info["torn_lines"] += 1
            continue
        eid = rec["episode_id"]
        if eid in ids:
            info["duplicates"].append(eid)
        if (model is not None and rec.get("model") != model) or (config is not None and rec.get("config") != config):
            info["misfiled"].append(eid)
        ids.add(eid)
        info["cases_sha256"].add(rec.get("cases_sha256"))
        info["prompt_version"].add(rec.get("prompt_version"))
        info["manifest_sha256"].add(rec.get("manifest_sha256"))
        info["model_params"].add(canon(rec.get("model_params")))
    return ids, info


class AppendWriter:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd: int | None = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o644)

    def write(self, rec: dict) -> None:
        if self.fd is None:
            raise RuntimeError(f"write after close: {self.path}")
        # ensure_ascii: lone surrogates or any other non-encodable text in model output is written as \u escapes
        data = (json.dumps(rec, ensure_ascii=True, sort_keys=True) + "\n").encode("ascii")
        view = memoryview(data)
        while view:
            n = os.write(self.fd, view)
            view = view[n:]
        os.fsync(self.fd)

    def newline(self) -> None:
        os.write(self.fd, b"\n")
        os.fsync(self.fd)

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None


class DirLock:
    """Exclusive advisory lock on ``<out>/.lock`` for the lifetime of a run."""

    def __init__(self, out_dir: Path):
        self.path = Path(out_dir) / ".lock"
        self.fd: int | None = None

    def acquire(self) -> None:
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o644)
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            os.close(self.fd)
            self.fd = None
            raise SystemExit(f"{self.path} is held by another runner; refusing to start") from None
        os.ftruncate(self.fd, 0)
        os.write(self.fd, f"{os.getpid()} {now_iso()}\n".encode())

    def release(self) -> None:
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None


def schedule(cases: list[dict], models: list[str], configs: list[str]) -> dict[str, list[tuple[str, dict]]]:
    projects: list[str] = []
    by_project: dict[str, list[dict]] = defaultdict(list)
    for c in cases:
        if c["project"] not in by_project:
            projects.append(c["project"])
        by_project[c["project"]].append(c)
    n = len(configs)
    plan: dict[str, list[tuple[str, dict]]] = {}
    for mi, m in enumerate(models):
        items = []
        for pj, proj in enumerate(projects):
            for ci, case in enumerate(by_project[proj]):
                shift = (mi + pj + ci) % n
                items.extend((cfg, case) for cfg in configs[shift:] + configs[:shift])
        plan[m] = items
    return plan


def git_head() -> str | None:
    try:
        return subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
    except Exception:  # noqa: BLE001
        return None


def freeze_check() -> tuple[bool, str]:
    r = subprocess.run([sys.executable, str(FREEZE), "--check"], capture_output=True, text=True, check=False)
    return r.returncode == 0, (r.stdout + r.stderr)[-2000:]


@dataclass
class Stats:
    total: int = 0
    skipped: int = 0
    done: int = 0
    failures: int = 0
    extraction_failures: int = 0
    infra: int = 0
    infra_kinds: Counter = field(default_factory=Counter)
    retried_calls: Counter = field(default_factory=Counter)  # successful after the one retry, by error kind
    consecutive_infra: int = 0
    started: float = field(default_factory=time.monotonic)

    def summary(self) -> dict:
        return {"total": self.total, "skipped": self.skipped, "done": self.done, "output_failures": self.failures,
                "extraction_output_failures": self.extraction_failures, "infra_errors": self.infra,
                "infra_kinds": dict(self.infra_kinds), "retried_calls": dict(self.retried_calls)}


@dataclass
class RunOptions:
    cases_path: Path = DEFAULT_CASES
    models_path: Path = DEFAULT_MODELS
    out_dir: Path = DEFAULT_OUT
    models: list[str] | None = None
    configs: list[str] | None = None
    limit: int | None = None
    case_ids: list[str] | None = None
    mock: str | None = None  # mock behaviour; None = real servers
    concurrency: int | None = None
    allow_test_only: bool = False
    max_consecutive_infra: int = 20
    progress_every_s: float = 60.0
    quiet: bool = False
    manifest_path: Path = MANIFEST
    freeze_check: Callable[[], tuple[bool, str]] = freeze_check


def _log(opts: RunOptions, msg: str) -> None:
    if not opts.quiet:
        print(f"[{now_iso()}] {msg}", file=sys.stderr, flush=True)


async def _run_model(model: str, llm, items, writers, stats: Stats, concurrency: int, stop: asyncio.Event,
                     opts: RunOptions, stamp: dict, infra_writer: AppendWriter) -> None:
    queue: asyncio.Queue = asyncio.Queue()
    for it in items:
        queue.put_nowait(it)
    model_stop = asyncio.Event()  # this model only (infrastructure failures)

    async def worker():
        while not stop.is_set() and not model_stop.is_set():
            try:
                cfg_name, case = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            cfg = CONFIGS[cfg_name]
            try:
                rec = await run_episode(case, cfg, llm, model)
            except InfraError as exc:
                stats.infra += 1
                stats.infra_kinds[exc.kind] += 1
                stats.consecutive_infra += 1
                infra_writer.write({"time": now_iso(), "model": model, "config": cfg_name, "kind": exc.kind,
                                    "episode_id": episode_id(model, cfg_name, case["case_id"]), "error": str(exc),
                                    **stamp})
                if stats.consecutive_infra >= opts.max_consecutive_infra:
                    _log(opts, f"{model}: {stats.consecutive_infra} consecutive infrastructure failures; "
                               "stopping this model (resume later)")
                    model_stop.set()
                continue
            stats.consecutive_infra = 0
            for c in rec["model_calls"]:
                if c.get("retry_error"):
                    stats.retried_calls[c["retry_error"]] += 1
            rec.update(stamp)
            rec["recorded_at"] = now_iso()
            writers[cfg_name].write(rec)
            stats.done += 1
            stats.failures += rec["output_failure"] is not None
            stats.extraction_failures += len(rec.get("extraction_output_failures") or [])

    try:
        # TaskGroup: an exception in one worker cancels the siblings and awaits them before propagating
        async with asyncio.TaskGroup() as tg:
            for _ in range(max(1, concurrency)):
                tg.create_task(worker())
    except BaseException:
        stop.set()  # let the other models wind down gracefully
        raise


async def run(opts: RunOptions) -> dict:
    cases = load_cases(opts.cases_path)
    cases_sha = file_sha256(opts.cases_path)
    out_dir = Path(opts.out_dir)
    test_only = any(c.get("test_only") for c in cases)
    if test_only and not opts.allow_test_only:
        raise SystemExit("refusing to run TEST-ONLY cases without --allow-test-only")
    in_results = under(out_dir, RESULTS)
    if in_results and (opts.mock or test_only):
        raise SystemExit("refusing to write mock / TEST-ONLY episodes under results/")
    if in_results:
        if not Path(opts.manifest_path).exists():
            raise SystemExit(f"{opts.manifest_path} does not exist; run scripts/sacmat/freeze.py --write first")
        ok, out = opts.freeze_check()
        if not ok:
            raise SystemExit(f"freeze.py --check failed; refusing to run into results/:\n{out}")
    manifest_sha = file_sha256(opts.manifest_path)
    if opts.case_ids:
        wanted = set(opts.case_ids)
        cases = [c for c in cases if c["case_id"] in wanted]
    if opts.limit is not None:
        cases = cases[: opts.limit]
    defaults, panel = load_panel(opts.models_path)
    models = opts.models or list(panel)
    for m in models:
        if m not in panel and not opts.mock:
            raise SystemExit(f"unknown model {m!r}; known: {list(panel)}")
    configs = opts.configs or list(CONFIG_ORDER)
    for c in configs:
        if c not in CONFIGS:
            raise SystemExit(f"unknown config {c!r}; known: {list(CONFIG_ORDER)}")
    configs = [c for c in CONFIG_ORDER if c in configs]  # canonical base order before rotation
    out_dir.mkdir(parents=True, exist_ok=True)
    lock = DirLock(out_dir)
    lock.acquire()
    stamp = {"cases_sha256": cases_sha, "manifest_sha256": manifest_sha}
    plan = schedule(cases, models, configs)
    writers: dict[str, dict[str, AppendWriter]] = {}
    infra_writer: AppendWriter | None = None
    stats: dict[str, Stats] = {}
    llms: dict = {}
    tasks: list[asyncio.Task] = []
    installed: list = []
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    try:
        # ---- all checks before any task starts
        prepared = []
        for m in models:
            llm = MockLLM(m, opts.mock) if opts.mock else AsyncLLM(m, panel[m], defaults)
            llms[m] = llm
            params = canon(llm.request_params())
            done_ids: set[str] = set()
            infos = {}
            for cfg in configs:
                path = out_file(out_dir, m, cfg)
                ids, info = read_existing(path, m, cfg)
                problems = []
                if info["duplicates"]:
                    problems.append(f"duplicate episode ids {info['duplicates'][:5]}")
                if info["misfiled"]:
                    problems.append(f"records of another model/config {info['misfiled'][:5]}")
                if ids & done_ids:
                    problems.append(f"episode ids also present in another file {sorted(ids & done_ids)[:5]}")
                if info["cases_sha256"] - {cases_sha}:
                    problems.append(f"cases {sorted(map(str, info['cases_sha256']))}")
                if info["prompt_version"] - {PROMPT_VERSION}:
                    problems.append(f"prompts {sorted(map(str, info['prompt_version']))}")
                if info["manifest_sha256"] - {manifest_sha}:
                    problems.append(f"manifest {sorted(map(str, info['manifest_sha256']))}")
                if info["model_params"] - {params}:
                    problems.append("model parameters")
                if problems:
                    raise SystemExit(f"{path}: {'; '.join(problems)}; refusing to resume")
                infos[cfg] = info
                done_ids |= ids
            items = [(cfg, case) for cfg, case in plan[m] if episode_id(m, cfg, case["case_id"]) not in done_ids]
            prepared.append((m, infos, items))

        run_meta = {"time": now_iso(), "argv": sys.argv, "cases_path": str(opts.cases_path),
                    "cases_sha256": cases_sha, "manifest_sha256": manifest_sha, "n_cases": len(cases),
                    "models": models, "configs": configs, "mock": opts.mock, "prompt_version": PROMPT_VERSION,
                    "git_head": git_head(), "defaults": defaults, "model_specs": {m: panel.get(m) for m in models},
                    "model_params": {m: llms[m].request_params() for m in models}, "pid": os.getpid()}
        runs_writer = AppendWriter(out_dir / "_runs.jsonl")
        runs_writer.write(run_meta)
        runs_writer.close()
        infra_writer = AppendWriter(out_dir / "_infra_errors.jsonl")

        def on_signal(sig: signal.Signals) -> None:
            if not stop.is_set():
                _log(opts, f"signal {sig.name}: finishing in-flight episodes, then exiting (repeat to abort now; "
                           "unfinished episodes are not written and run again on resume)")
                stop.set()
            else:
                _log(opts, f"signal {sig.name} again: cancelling in-flight episodes")
                for t in tasks:
                    t.cancel()

        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, on_signal, sig)
                installed.append(sig)
            except (NotImplementedError, RuntimeError):
                pass

        for m, infos, items in prepared:
            writers[m] = {}
            for cfg in configs:
                w = AppendWriter(out_file(out_dir, m, cfg))
                if infos[cfg]["needs_newline"]:
                    _log(opts, f"{w.path}: torn last line from an earlier crash; appending newline, the torn "
                               "episode will run again")
                    w.newline()
                writers[m][cfg] = w
            st = Stats(total=len(plan[m]), skipped=len(plan[m]) - len(items))
            stats[m] = st
            conc = opts.concurrency or int(panel.get(m, {}).get("concurrency", 8))
            _log(opts, f"{m}: {len(items)} episodes to run, {st.skipped} already recorded, concurrency {conc}")
            tasks.append(asyncio.create_task(
                _run_model(m, llms[m], items, writers[m], st, conc, stop, opts, stamp, infra_writer)))

        async def progress():
            while True:
                await asyncio.sleep(opts.progress_every_s)
                for m, st in stats.items():
                    el = time.monotonic() - st.started
                    rate = st.done / el if el > 0 else 0.0
                    _log(opts, f"{m}: {st.done + st.skipped}/{st.total} recorded ({st.done} this run, "
                               f"{rate:.2f}/s), output failures {st.failures}, extraction output failures "
                               f"{st.extraction_failures}, infra errors {dict(st.infra_kinds)}, "
                               f"retried calls {dict(st.retried_calls)}")

        prog = asyncio.create_task(progress())
        try:
            results = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            prog.cancel()
        errors = [r for r in results if isinstance(r, BaseException) and not isinstance(r, asyncio.CancelledError)]
        if errors:
            raise errors[0]
    finally:
        # make sure nothing can still write before files close
        for t in tasks:
            if not t.done():
                t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        for sig in installed:
            loop.remove_signal_handler(sig)
        for ws in writers.values():
            for w in ws.values():
                w.close()
        if infra_writer is not None:
            infra_writer.close()
        for llm in llms.values():
            await llm.close()
        lock.release()
    summary = {m: st.summary() for m, st in stats.items()}
    _log(opts, f"finished: {json.dumps(summary)}")
    return summary
