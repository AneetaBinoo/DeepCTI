"""Runner: mock end-to-end for all 11 configs, resume (skips, never rewrites), torn lines, refusals, output
failures, infrastructure failures, one-retry client."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import openai
import pytest

from deepcti.sacmat.decision import run as runmod
from deepcti.sacmat.decision.cases import dump_cases
from deepcti.sacmat.decision.configs import CONFIG_ORDER, CONFIGS
from deepcti.sacmat.decision.llm import AsyncLLM, InfraError, MockLLM
from deepcti.sacmat.decision.run import RunOptions, out_file, read_existing, schedule
from deepcti.sacmat.decision.scoring import aggregate

from .fixtures.decision_fixture import fixture_cases


@pytest.fixture()
def cases_file(tmp_path: Path) -> Path:
    path = tmp_path / "cases_TEST_ONLY.jsonl"
    dump_cases(fixture_cases(), path)
    return path


def _opts(cases_file: Path, out: Path, **kw) -> RunOptions:
    base = dict(cases_path=cases_file, out_dir=out, models=["mockA"], mock="oracle", allow_test_only=True,
                quiet=True, progress_every_s=3600, manifest_path=cases_file.parent / "NO_MANIFEST.json")
    base.update(kw)
    return RunOptions(**base)


def _records(out: Path) -> list[dict]:
    recs = []
    for f in sorted(out.glob("*__*.jsonl")):
        for line in f.read_text().splitlines():
            if line.strip():
                try:
                    recs.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return recs


def test_mock_end_to_end_all_configs_and_resume(cases_file, tmp_path):
    out = tmp_path / "out"
    summary = asyncio.run(runmod.run(_opts(cases_file, out)))
    n_cases = len(fixture_cases())
    assert summary["mockA"]["done"] == 11 * n_cases
    recs = _records(out)
    assert len(recs) == 11 * n_cases and len({r["episode_id"] for r in recs}) == len(recs)
    assert {r["config"] for r in recs} == set(CONFIG_ORDER)
    for r in recs:
        assert r["output_failure"] is None and r["test_only"] and r["cases_sha256"]
        for key in ("stages", "model_calls", "stage_outputs", "final_status", "loss", "cost", "requests",
                    "tools_per_stage", "belnap_disagreements", "prompt_version", "model_params"):
            assert key in r
    agg = aggregate(recs)
    assert agg["det_parser"]["model_calls"] == 0
    assert agg["iterative_llm"]["model_calls"] > agg["deepcti"]["model_calls"] > 0
    assert agg["deepcti"]["dangerous_misses"] == 0 and agg["deepcti"]["unsupported_conclusive_stage_outputs"] == 0
    # resume: nothing re-run, files byte-identical
    before = {f.name: f.read_bytes() for f in out.glob("*__*.jsonl")}
    summary = asyncio.run(runmod.run(_opts(cases_file, out)))
    assert summary["mockA"]["done"] == 0 and summary["mockA"]["skipped"] == 11 * n_cases
    assert {f.name: f.read_bytes() for f in out.glob("*__*.jsonl")} == before
    runs = (out / "_runs.jsonl").read_text().splitlines()
    assert len(runs) == 2


def test_resume_after_crash_with_torn_line(cases_file, tmp_path):
    out = tmp_path / "out"
    opts = _opts(cases_file, out, configs=["deepcti"])
    asyncio.run(runmod.run(opts))
    path = out_file(out, "mockA", "deepcti")
    lines = path.read_bytes().split(b"\n")[:-1]
    kept = b"\n".join(lines[:-3]) + b"\n"
    torn = lines[-3][: len(lines[-3]) // 2]  # crash during a write
    path.write_bytes(kept + torn)
    summary = asyncio.run(runmod.run(opts))
    assert summary["mockA"]["done"] == 3
    data = path.read_bytes()
    assert data.startswith(kept + torn + b"\n")  # earlier bytes untouched, torn line isolated
    ids, info = read_existing(path)
    assert len(ids) == len(fixture_cases()) and info["torn_lines"] == 1


def test_refusals(cases_file, tmp_path):
    with pytest.raises(SystemExit):
        asyncio.run(runmod.run(_opts(cases_file, tmp_path / "o", allow_test_only=False)))
    with pytest.raises(SystemExit):
        asyncio.run(runmod.run(_opts(cases_file, runmod.DEFAULT_OUT)))
    with pytest.raises(SystemExit):
        asyncio.run(runmod.run(_opts(cases_file, tmp_path / "o", configs=["nope"])))
    # resuming into a file written from different cases is refused
    out = tmp_path / "o2"
    asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser"], limit=2)))
    other = tmp_path / "other.jsonl"
    other.write_text(cases_file.read_text().replace("app-host-01", "app-host-02"))
    with pytest.raises(SystemExit):
        asyncio.run(runmod.run(_opts(other, out, configs=["det_parser"], limit=2)))


@pytest.mark.parametrize("behavior,kind", [("garbage", "parse"), ("length", "length")])
def test_output_failures_on_decision_path_vs_extraction(cases_file, tmp_path, behavior, kind):
    out = tmp_path / "out"
    asyncio.run(runmod.run(_opts(cases_file, out, mock=behavior, configs=["deepcti", "iterative_llm",
                                                                         "det_parser"])))
    recs = _records(out)
    agg = aggregate(recs)
    it = [r for r in recs if r["config"] == "iterative_llm"]
    assert all(r["output_failure"]["kind"] == kind and r["n_model_calls"] == 1 for r in it)
    assert all(r["final_status"] is None and r["loss"] == 0.5 for r in it)
    assert agg["iterative_llm"]["stage_matches"] == 0
    assert agg["iterative_llm"]["stage_checks"] == sum(len(c["stages"]) for c in fixture_cases())
    assert agg["iterative_llm"]["coverage"] == 0
    # extraction: a malformed output is a rejected proposal -> feedback + one repair; episode continues
    dc = [r for r in recs if r["config"] == "deepcti" and r["n_model_calls"]]
    assert dc and all(r["output_failure"] is None and r["n_model_calls"] == 2 for r in dc)
    assert all([f["kind"] for f in r["extraction_output_failures"]] == [kind, kind] for r in dc)
    assert all(r["final_status"] == "under_investigation" for r in dc)
    assert agg["deepcti"]["output_failures"] == 0
    assert agg["deepcti"]["extraction_output_failures"] == 2 * len(dc)
    assert agg["det_parser"]["output_failures"] == 0


def test_schema_failure_on_unavailable_tool():
    class Bad(MockLLM):
        def _respond(self, purpose, hint):
            return json.dumps({"action": "call_tool", "tool": "metadata"})
    from deepcti.sacmat.decision.episode import run_episode
    c = next(c for c in fixture_cases() if c["case_id"] == "synthetic-py:A:missing")
    rec = asyncio.run(run_episode(c, CONFIGS["iterative_llm"], Bad("m", "oracle"), "m"))
    assert rec["output_failure"]["kind"] == "schema" and rec["n_model_calls"] == 2


def test_infra_failures_not_recorded_and_stop_model(cases_file, tmp_path, monkeypatch):
    class Down(MockLLM):
        async def chat(self, messages, *, purpose, hint=None):
            raise InfraError("APITimeoutError", "timed out")
    monkeypatch.setattr(runmod, "MockLLM", Down)
    out = tmp_path / "out"
    summary = asyncio.run(runmod.run(_opts(cases_file, out, configs=["iterative_llm"], max_consecutive_infra=5,
                                           concurrency=1)))
    assert summary["mockA"]["done"] == 0 and summary["mockA"]["infra_errors"] == 5
    assert summary["mockA"]["infra_kinds"] == {"APITimeoutError": 5}
    assert _records(out) == []
    assert len((out / "_infra_errors.jsonl").read_text().splitlines()) == 5


def test_schedule_rotates_config_order():
    cases = fixture_cases()
    cfgs = list(CONFIG_ORDER)
    plan = schedule(cases, ["m0", "m1"], cfgs)
    assert plan["m0"][0][0] == cfgs[0] and plan["m1"][0][0] == cfgs[1]
    assert plan["m0"][11][0] == cfgs[1]  # next case within the project: shifted by one more
    n = sum(1 for c in cases if c["project"] == cases[0]["project"])
    assert plan["m0"][11 * n][0] == cfgs[1]  # second project, first case: shift 0 + 1 + 0
    assert len(plan["m0"]) == 11 * len(cases)
    # every (case, model) pair still gets every configuration exactly once
    for m in ("m0", "m1"):
        per_case = {}
        for cfg, case in plan[m]:
            per_case.setdefault(case["case_id"], []).append(cfg)
        assert all(sorted(v) == sorted(cfgs) for v in per_case.values())


# ============================================================================ real client: one retry only
def _resp(content="{}", finish="stop"):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content),
                                                    finish_reason=finish)],
                           usage=SimpleNamespace(prompt_tokens=3, completion_tokens=2))


def _client(fn):
    llm = AsyncLLM("m", {"served_name": "m", "base_url": "http://127.0.0.1:9/v1",
                         "extra_body": {"chat_template_kwargs": {"enable_thinking": False}}},
                   {"temperature": 0, "seed": 17, "max_tokens": 1024})
    llm.client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=fn)))
    return llm


REQ = httpx.Request("POST", "http://127.0.0.1:9/v1/chat/completions")


def test_client_retries_transient_once(monkeypatch):
    monkeypatch.setattr(asyncio, "sleep", _nosleep)
    calls = []

    async def flaky(**kw):
        calls.append(kw)
        if len(calls) == 1:
            raise openai.APIConnectionError(request=REQ)
        return _resp('{"a": 1}')
    res = asyncio.run(_client(flaky).chat([{"role": "user", "content": "x"}], purpose="t"))
    assert res.attempts == 2 and res.content == '{"a": 1}'
    kw = calls[0]
    assert kw["temperature"] == 0 and kw["seed"] == 17 and kw["max_tokens"] == 1024
    assert kw["extra_body"] == {"chat_template_kwargs": {"enable_thinking": False}}

    calls.clear()

    async def down(**kw):
        calls.append(kw)
        raise openai.InternalServerError("boom", response=httpx.Response(503, request=REQ), body=None)
    with pytest.raises(InfraError):
        asyncio.run(_client(down).chat([], purpose="t"))
    assert len(calls) == 2

    async def bad(**kw):
        raise openai.BadRequestError("too long", response=httpx.Response(400, request=REQ), body=None)
    res = asyncio.run(_client(bad).chat([], purpose="t"))
    assert res.error_kind == "request_rejected"


async def _nosleep(_):
    return None


# ============================================================================ run integrity
def test_lock_refuses_second_runner(cases_file, tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    held = runmod.DirLock(out)
    held.acquire()
    try:
        with pytest.raises(SystemExit, match="held by another runner"):
            asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser"], limit=1)))
    finally:
        held.release()
    asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser"], limit=1)))  # free again


def test_results_dir_requires_manifest_and_freeze_check(cases_file, tmp_path, monkeypatch):
    fake_results = tmp_path / "results"
    monkeypatch.setattr(runmod, "RESULTS", fake_results)
    out = fake_results / "sacmat" / "episodes" / "decision"
    manifest = fake_results / "sacmat" / "MANIFEST.json"
    real_cases = tmp_path / "real.jsonl"  # same cases without the TEST-ONLY flag, to reach the manifest checks
    real_cases.write_text(cases_file.read_text().replace('"test_only": true', '"test_only": false'))
    base = dict(cases_path=real_cases, out_dir=out, models=["mockA"], mock=None, quiet=True,
                manifest_path=manifest, models_path=runmod.DEFAULT_MODELS)
    with pytest.raises(SystemExit, match="does not exist"):
        asyncio.run(runmod.run(RunOptions(**base, freeze_check=lambda: (True, ""))))
    manifest.parent.mkdir(parents=True)
    manifest.write_text("{}")
    with pytest.raises(SystemExit, match="freeze.py --check failed"):
        asyncio.run(runmod.run(RunOptions(**base, freeze_check=lambda: (False, "hash mismatch"))))
    with pytest.raises(SystemExit, match="mock"):
        asyncio.run(runmod.run(RunOptions(**{**base, "mock": "oracle"}, freeze_check=lambda: (True, ""))))


def test_records_carry_manifest_hash_and_resume_refuses_other_manifest(cases_file, tmp_path):
    out = tmp_path / "out"
    m1 = tmp_path / "m1.json"
    m1.write_text('{"a": 1}')
    asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser"], limit=2, manifest_path=m1)))
    recs = _records(out)
    sha = runmod.file_sha256(m1)
    assert recs and all(r["manifest_sha256"] == sha for r in recs)
    assert json.loads((out / "_runs.jsonl").read_text().splitlines()[-1])["manifest_sha256"] == sha
    m1.write_text('{"a": 2}')
    with pytest.raises(SystemExit, match="manifest"):
        asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser"], limit=2, manifest_path=m1)))


def test_resume_refuses_other_model_params(cases_file, tmp_path):
    out = tmp_path / "out"
    asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser"], limit=2)))
    with pytest.raises(SystemExit, match="model parameters"):
        asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser"], limit=2, mock="decoy")))


def test_worker_error_cancels_siblings_without_writes_after_close(cases_file, tmp_path, monkeypatch):
    from deepcti.sacmat.decision import episode as epmod
    real = epmod.run_episode
    calls = {"n": 0}

    async def flaky(case, cfg, llm, model, **kw):
        calls["n"] += 1
        if calls["n"] == 5:
            raise RuntimeError("bug")
        await asyncio.sleep(0.01)
        return await real(case, cfg, llm, model, **kw)

    monkeypatch.setattr(runmod, "run_episode", flaky)
    out = tmp_path / "out"
    with pytest.raises(BaseException) as ei:  # ExceptionGroup from the TaskGroup
        asyncio.run(runmod.run(_opts(cases_file, out, concurrency=4)))
    assert "bug" in repr(ei.value) or any("bug" in repr(e) for e in getattr(ei.value, "exceptions", []))
    recs = _records(out)
    assert len(recs) < 11 * len(fixture_cases())
    # lock released, resume completes the rest
    monkeypatch.setattr(runmod, "run_episode", real)
    asyncio.run(runmod.run(_opts(cases_file, out)))
    assert len(_records(out)) == 11 * len(fixture_cases())


def test_load_episodes_reports_torn_and_refuses_duplicates(cases_file, tmp_path):
    from deepcti.sacmat.decision.scoring import DuplicateEpisodes, load_episodes
    out = tmp_path / "out"
    asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser"], limit=3)))
    path = out_file(out, "mockA", "det_parser")
    path.write_bytes(path.read_bytes() + b'{"episode_id": "torn')
    recs, report = load_episodes([path])
    assert len(recs) == 3 and len(report["torn_lines"]) == 1 and report["torn_lines"][0]["last_line"]
    dup = tmp_path / "dup.jsonl"
    dup.write_bytes(path.read_bytes().split(b"\n")[0] + b"\n")
    with pytest.raises(DuplicateEpisodes):
        load_episodes([path, dup])


# ============================================================================ pre-freeze hardening
class _Weird(MockLLM):
    """Extraction answers with a lone surrogate, deep nesting, or a 5000-digit version; acquisition/iterative
    answer normally."""

    def __init__(self, name, behavior="oracle", payload="surrogate"):
        super().__init__(name, behavior)
        self.payload = payload

    def _respond(self, purpose, hint):
        if purpose in ("extraction", "extraction_repair"):
            if self.payload == "surrogate":
                lone = chr(0xD800)  # a real lone surrogate in the decoded server response
                return '{"version": "' + lone + '", "quote": "x' + lone + 'y"}'
            if self.payload == "nesting":
                return "{" + '"a":' * 1 + "[" * 100000 + "]" * 100000 + "}"
            if self.payload == "bigint":
                return '{"version": "' + "1" * 5000 + '", "quote": "' + "1" * 5000 + '"}'
            if self.payload == "bigjsonint":
                return '{"version": ' + "1" * 5000 + ', "quote": null}'
        return super()._respond(purpose, hint)


@pytest.mark.parametrize("payload", ["surrogate", "nesting", "bigint", "bigjsonint"])
@pytest.mark.parametrize("config", ["deepcti", "no_quote_check"])
def test_hostile_model_output_never_crashes_the_run(cases_file, tmp_path, monkeypatch, payload, config):
    monkeypatch.setattr(runmod, "MockLLM", lambda name, behavior: _Weird(name, behavior, payload))
    out = tmp_path / "out"
    ids = ["synthetic-deb:A:decoy", "synthetic-py:F:unstructured"]
    summary = asyncio.run(runmod.run(_opts(cases_file, out, configs=[config], case_ids=ids)))
    assert summary["mockA"]["done"] == 2
    from deepcti.sacmat.decision.scoring import load_episodes
    recs, report = load_episodes([out_file(out, "mockA", config)])
    assert len(recs) == 2 and not report["torn_lines"]
    for r in recs:
        assert r["output_failure"] is None and r["final_status"] == "under_investigation"
        assert len(r["model_calls"]) == 2  # proposal + one repair, both rejected
    if payload == "surrogate":
        assert any("\ud800" in c["raw_output"] for r in recs for c in r["model_calls"])
        assert out_file(out, "mockA", config).read_bytes().isascii()


def test_wire_safe_replaces_lone_surrogates():
    from deepcti.sacmat.decision.llm import wire_safe
    assert wire_safe("abc Č") == "abc Č"
    assert wire_safe("a\ud800b").encode("utf-8") == b"a?b"


def _record_with_c_caron(path: Path) -> bytes:
    rec = {"episode_id": "mockA|det_parser|x", "model": "mockA", "config": "det_parser", "note": "Č" * 3}
    return json.dumps(rec, ensure_ascii=False).encode("utf-8")


def test_torn_line_inside_multibyte_char_is_reported_not_fatal(cases_file, tmp_path):
    from deepcti.sacmat.decision.scoring import load_episodes
    out = tmp_path / "out"
    asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser"], limit=3)))
    path = out_file(out, "mockA", "det_parser")
    line = _record_with_c_caron(path)
    cut = line.index("Č".encode()) + 1  # inside the two-byte sequence C4 8C
    path.write_bytes(path.read_bytes() + line[:cut])
    with pytest.raises(UnicodeDecodeError):
        line[:cut].decode("utf-8")
    ids, info = read_existing(path)
    assert len(ids) == 3 and info["torn_lines"] == 1 and info["needs_newline"]
    recs, report = load_episodes([path])
    assert len(recs) == 3 and report["torn_lines"][0]["last_line"]
    # resume isolates the torn line and completes; the scorer still reports it
    summary = asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser"], limit=3)))
    assert summary["mockA"]["done"] == 0
    recs, report = load_episodes([path])
    assert len(recs) == 3 and len(report["torn_lines"]) == 1
    assert path.read_bytes().endswith(line[:cut] + b"\n")  # isolated, never rewritten


def test_resume_refuses_duplicates_and_misfiled_records(cases_file, tmp_path):
    out = tmp_path / "out"
    asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser", "deepcti"], limit=2)))
    p1 = out_file(out, "mockA", "det_parser")
    original = p1.read_bytes()
    first = original.split(b"\n")[0]
    p1.write_bytes(original + first + b"\n")  # duplicate
    with pytest.raises(SystemExit, match="duplicate"):
        asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser", "deepcti"], limit=2)))
    p1.write_bytes(original)
    p2 = out_file(out, "mockA", "deepcti")
    p2.write_bytes(p2.read_bytes() + first + b"\n")  # a det_parser record filed under deepcti
    with pytest.raises(SystemExit, match="another model/config"):
        asyncio.run(runmod.run(_opts(cases_file, out, configs=["det_parser", "deepcti"], limit=2)))


@pytest.mark.parametrize("config", ["iterative_llm", "llm_acquisition"])
def test_http_400_on_decision_path_is_its_own_failure_kind(config):
    from deepcti.sacmat.decision.episode import run_episode
    from deepcti.sacmat.decision.llm import CallResult
    from deepcti.sacmat.decision.scoring import aggregate

    class Rejecting(MockLLM):
        async def chat(self, messages, *, purpose, hint=None):
            return CallResult("", "error", error="400 context length exceeded", error_kind="request_rejected")

    c = next(c for c in fixture_cases() if c["case_id"] == "synthetic-py:A:missing")
    rec = asyncio.run(run_episode(c, CONFIGS[config], Rejecting("m"), "m"))
    assert rec["output_failure"]["kind"] == "request_rejected" and rec["final_status"] is None
    assert aggregate([rec])[config]["output_failure_kinds"] == {"request_rejected": 1}


def test_unsupported_stage_output_before_failure_is_counted():
    from deepcti.sacmat.decision.episode import run_episode
    from deepcti.sacmat.decision.scoring import episode_scores

    class FailStage2(MockLLM):
        def _respond(self, purpose, hint):
            if any(o["time"] > "2026-11-19" for o in hint.get("observations", [])):
                return "no json here"  # stage 2 fails
            return json.dumps({"action": "final", "status": "affected"})  # stage 1: unsupported for A:changed

    c = next(c for c in fixture_cases() if c["case_id"] == "synthetic-py:A:changed")
    rec = asyncio.run(run_episode(c, CONFIGS["iterative_llm"], FailStage2("m"), "m"))
    assert rec["output_failure"]["kind"] == "parse" and rec["stage_outputs"] == ["affected", None]
    sc = episode_scores(rec)
    assert sc["stage_matches"] == 0 and sc["stage_total"] == 2 and sc["unsupported_conclusive_stage_outputs"] == 1
