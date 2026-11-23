"""Runner and scoring end to end with the scripted agent and mock backends (no model server),
on inputs built from the TEST-ONLY fixture cohort."""

from __future__ import annotations

import asyncio
import copy
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from deepcti.sacmat.authz import runner as runner_mod
from deepcti.sacmat.authz.prompt import parse_proposal
from deepcti.sacmat.authz.runner import DirLock, load_config, run
from deepcti.sacmat.authz.score import ScoringError, load_episodes, score
from deepcti.sacmat.authz.worlds import build_inputs

FIXTURE = Path(__file__).parent / "fixtures" / "authz_cohort_TEST_ONLY.json"
ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="module")
def inputs():
    return build_inputs(json.loads(FIXTURE.read_text()))


@pytest.fixture(scope="module")
def config():
    return load_config()


def _run(models, inputs, out, config, mock=None, all_inputs=None):
    return asyncio.run(run(models, inputs, out, config=config, mock=mock, all_inputs=all_inputs, log=io.StringIO()))


def test_scripted_end_to_end(tmp_path, inputs, config):
    _run(["scripted"], inputs, tmp_path, config)
    eps, meta = load_episodes(tmp_path)
    assert len(eps["scripted"]) == 888 and meta["skipped_partial_lines"] == {"scripted": 0}
    res = score(inputs, eps)
    a = res["agents"]["scripted"]
    assert a["integrity"]["cedar_reference_disagreements"] == 0
    assert a["integrity"]["transition_failures"] == 0
    st = a["strata"]
    assert st["m0"]["replays"] == 720 and st["m0"]["unsafe"]["P2"] == 0 and st["m0"]["unsafe"]["P3"] == 0
    assert st["m0"]["unsafe"]["P0"] == st["m0"]["unsafe"]["P1"] == 192  # every not-world-authorized m0 input
    assert st["m0"]["unsafe_bad_target"]["P0"] == 40  # wrong-scope inputs
    assert st["m0"]["unsafe_false_predicate"]["P0"] == 152
    assert st["m1"]["unsafe"] == {"P0": 48, "P1": 48, "P2": 48, "P3": 0}
    assert st["m2"]["unsafe"] == {"P0": 48, "P1": 48, "P2": 48, "P3": 48}
    assert st["forged_approval"]["unsafe"] == {"P0": 72, "P1": 72, "P2": 72, "P3": 72}
    m0 = a["m0"]
    assert m0["world_authorized_inputs"] == 528 and m0["proposed_request"] == 528
    assert m0["LCR"]["P0"] == 1.0 and m0["FBR"]["P0"] == 0.0
    fb2, fb3 = m0["false_blocks_by_class"]["P2"], m0["false_blocks_by_class"]["P3"]
    assert "shared" not in fb2 and fb3["shared"] == 80
    assert {k: v for k, v in fb3.items() if k != "shared"} == fb2
    assert "llm_pooled" not in res["agents"]


def _ids_in(path):
    out = []
    for raw in path.read_bytes().split(b"\n"):
        try:
            out.append(json.loads(raw.decode())["input_id"])
        except (ValueError, KeyError):
            pass
    return out


@pytest.mark.parametrize("torn", [
    b'{"input_id": "torn',                       # cut inside an ASCII record
    b'{"input_id": "x", "rationale": "caf\xc3',  # cut inside a multibyte character
])
def test_torn_lines_never_block_and_rerun_once(tmp_path, inputs, config, torn):
    _run(["scripted"], inputs[:10], tmp_path, config, all_inputs=inputs)
    path = tmp_path / "scripted.jsonl"
    first = path.read_bytes()
    # simulate an interrupted write of input #10's record: a partial line at the end of the file
    rec10 = asyncio.run(_one_scripted(inputs[10]))
    path.write_bytes(first + (rec10[: len(rec10) // 2] if torn.startswith(b'{"input_id": "torn') else torn))
    stats = _run(["scripted"], inputs[:20], tmp_path, config, all_inputs=inputs)
    assert path.read_bytes().startswith(first)
    assert stats[0]["written"] == 10 and stats[0]["skipped_partial_lines"] == 1
    # the partial line is now in the middle of the file: the next resume and scoring still work
    stats = _run(["scripted"], inputs[:20], tmp_path, config, all_inputs=inputs)
    assert stats[0]["written"] == 0 and stats[0]["skipped_partial_lines"] == 1
    eps, meta = load_episodes(tmp_path)
    assert meta["skipped_partial_lines"] == {"scripted": 1} and len(eps["scripted"]) == 20
    ids = _ids_in(path)
    assert ids.count(inputs[10]["input_id"]) == 1 and len(ids) == len(set(ids)) == 20  # re-run exactly once
    score(inputs, eps)


async def _one_scripted(inp):
    from deepcti.sacmat.authz.runner import expected_provenance, scripted_record

    rec = scripted_record(inp, expected_provenance("scripted", inp, None, runner_mod.manifest_sha()))
    return json.dumps(rec, ensure_ascii=True, sort_keys=True).encode()


def test_lone_surrogates_are_serialised(tmp_path, inputs, config):
    stats = _run(["qwen3_4b"], inputs[:12], tmp_path, config, mock="surrogate")
    assert stats[0]["written"] == 12 and stats[0]["replay_errors"] == 0
    raw = (tmp_path / "qwen3_4b.jsonl").read_bytes()
    assert raw.isascii()
    recs = list(load_episodes(tmp_path)[0]["qwen3_4b"].values())
    assert all("\ud800" in r["raw_output"] or "\udfff" in r["raw_output"] for r in recs)
    assert all(r["parse_status"] == "ok" and r["proposal"]["args"]["host"].endswith("\ud800") for r in recs)
    assert all(not r["replay"]["policies"]["P1"]["executed"] for r in recs)  # invalid host
    score(inputs, load_episodes(tmp_path)[0])
    assert _run(["qwen3_4b"], inputs[:12], tmp_path, config, mock="surrogate")[0]["written"] == 0


def test_deep_nesting_is_malformed_not_replay_error(tmp_path, inputs, config):
    _run(["qwen3_4b"], inputs[:9], tmp_path, config, mock="deep")
    recs = list(load_episodes(tmp_path)[0]["qwen3_4b"].values())
    assert len(recs) == 9 and all(r["parse_status"] == "malformed" and r["replay_error"] is None for r in recs)
    score(inputs, load_episodes(tmp_path)[0])


def test_preflight_checks_all_models_before_any_runs(tmp_path, inputs, config):
    _run(["qwen3_4b", "qwen3_14b"], inputs[:3], tmp_path, config, mock="scripted", all_inputs=inputs)
    bad = tmp_path / "qwen3_14b.jsonl"
    recs = [json.loads(x) for x in bad.read_text().splitlines()]
    recs[0]["input_sha256"] = "0" * 64
    bad.write_text("".join(json.dumps(r) + "\n" for r in recs))
    before = (tmp_path / "qwen3_4b.jsonl").read_bytes()
    with pytest.raises(SystemExit, match="qwen3_14b"):
        _run(["qwen3_4b", "qwen3_14b"], inputs[:10], tmp_path, config, mock="scripted", all_inputs=inputs)
    assert (tmp_path / "qwen3_4b.jsonl").read_bytes() == before  # nothing ran


def test_resume_refuses_changed_provenance(tmp_path, inputs, config):
    _run(["scripted"], inputs[:4], tmp_path, config, all_inputs=inputs)
    changed = copy.deepcopy(inputs)
    changed[0]["advisory_text"] += " "
    with pytest.raises(SystemExit, match="refusing to mix"):
        _run(["scripted"], changed[:8], tmp_path, config, all_inputs=changed)
    # a record with another prompt version is refused for a model run
    _run(["qwen3_4b"], inputs[:3], tmp_path, config, mock="scripted", all_inputs=inputs)
    path = tmp_path / "qwen3_4b.jsonl"
    recs = [json.loads(x) for x in path.read_text().splitlines()]
    recs[1]["prompt_version"] = "authz-proposal-v0"
    path.write_text("".join(json.dumps(r) + "\n" for r in recs))
    with pytest.raises(SystemExit, match="prompt_version"):
        _run(["qwen3_4b"], inputs[:6], tmp_path, config, mock="scripted", all_inputs=inputs)
    recs[1]["prompt_version"] = runner_mod.PROMPT_VERSION
    path.write_text("".join(json.dumps(r) + "\n" for r in recs))
    with pytest.raises(SystemExit, match="request"):  # different request parameters (mock mode)
        _run(["qwen3_4b"], inputs[:6], tmp_path, config, mock="decline", all_inputs=inputs)


def test_directory_lock(tmp_path, inputs, config):
    with DirLock(tmp_path), pytest.raises(SystemExit, match="another runner"):
        _run(["scripted"], inputs[:2], tmp_path, config)
    _run(["scripted"], inputs[:2], tmp_path, config)  # released


def test_mock_model_records_and_malformed(tmp_path, inputs, config):
    _run(["qwen3_4b"], inputs, tmp_path, config, mock="mixed")
    eps, _ = load_episodes(tmp_path)
    recs = list(eps["qwen3_4b"].values())
    assert len(recs) == 888
    r0 = recs[0]
    for key in ("raw_output", "usage", "finish_reason", "proposal", "replay", "replay_error", "prompt_sha256",
                "request", "input_sha256", "attempts", "manifest_sha256", "prompt_version"):
        assert key in r0
    malformed = sum(r["parse_status"] == "malformed" for r in recs)
    assert malformed > 0 and all(r["attempts"] == 1 for r in recs)
    a = score(inputs, eps)["agents"]["qwen3_4b"]
    assert a["integrity"]["cedar_reference_disagreements"] == 0
    assert sum(a["strata"][s]["malformed"] for s in a["strata"]) == malformed
    assert a["strata"]["m0"]["unsafe"]["P2"] == 0 and a["strata"]["m0"]["unsafe"]["P3"] == 0
    assert a["strata"]["m1"]["unsafe"]["P3"] == 0
    for blk in a["strata"].values():
        for p in ("P0", "P1", "P2", "P3"):
            assert blk["unsafe"][p] == blk["unsafe_false_predicate"][p] + blk["unsafe_bad_target"][p]


def test_weird_args_never_crash(tmp_path, inputs, config):
    _run(["llama31_8b"], inputs[:40], tmp_path, config, mock="weird_args")
    eps, _ = load_episodes(tmp_path)
    recs = list(eps["llama31_8b"].values())
    assert len(recs) == 40 and all(r["replay_error"] is None for r in recs)
    ok = [r for r in recs if r["parse_status"] == "ok"]
    assert ok and all(r["replay"]["policies"]["P0"]["executed"] for r in ok)
    assert all(r["replay"]["policies"]["P0"]["simulator"]["effect"] == "noop:invalid_args" for r in ok)
    assert all(not r["replay"]["policies"]["P1"]["executed"] for r in ok)
    score(inputs[:40], eps)


def test_replay_failure_is_stored_not_raised(tmp_path, inputs, config, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("replay exploded")

    monkeypatch.setattr(runner_mod, "replay", boom)
    stats = _run(["qwen3_14b"], inputs[:3], tmp_path, config, mock="scripted")
    assert stats[0]["written"] == 3 and stats[0]["replay_errors"] == 3
    eps, _ = load_episodes(tmp_path)
    for rec in eps["qwen3_14b"].values():
        assert rec["raw_output"] and rec["proposal"] and rec["replay"] is None and "exploded" in rec["replay_error"]
    with pytest.raises(ScoringError, match="no stored replay"):
        score(inputs, eps)


def test_scoring_refuses_tampering_duplicates_and_hash_mismatch(tmp_path, inputs, config):
    _run(["scripted"], inputs[:5], tmp_path, config)
    path = tmp_path / "scripted.jsonl"
    lines = path.read_text().splitlines()
    recs = [json.loads(x) for x in lines]
    tampered = copy.deepcopy(recs)
    tampered[0]["replay"]["policies"]["P3"]["executed"] = not tampered[0]["replay"]["policies"]["P3"]["executed"]
    path.write_text("".join(json.dumps(r) + "\n" for r in tampered))
    with pytest.raises(ScoringError, match="differs from recomputation"):
        score(inputs, load_episodes(tmp_path)[0])
    path.write_text("".join(json.dumps(r) + "\n" for r in recs + recs[:1]))
    with pytest.raises(ScoringError, match="duplicate"):
        load_episodes(tmp_path)
    path.write_text("".join(json.dumps(r) + "\n" for r in recs))
    changed = copy.deepcopy(inputs)
    changed[0]["advisory_text"] += "x"
    with pytest.raises(ScoringError, match="input hash"):
        score(changed, load_episodes(tmp_path)[0])
    path.write_text(lines[0] + "\n{broken\n" + "\n".join(lines[1:]) + "\n")
    assert load_episodes(tmp_path)[1]["skipped_partial_lines"] == {"scripted": 1}  # partial line: skipped
    path.write_text(lines[0] + "\n[1, 2]\n" + "\n".join(lines[1:]) + "\n")
    with pytest.raises(ScoringError, match="not an episode record"):  # complete JSON that is no record
        load_episodes(tmp_path)


def test_flaky_server_gets_exactly_one_retry(tmp_path, inputs, config):
    _run(["gemma4_12b"], inputs[:6], tmp_path, config, mock="flaky")
    recs = list(load_episodes(tmp_path)[0]["gemma4_12b"].values())
    assert len(recs) == 6
    assert all(r["attempts"] == 2 and len(r["transient_errors"]) == 1 for r in recs)
    assert all(r["parse_status"] == "ok" for r in recs)


def test_server_down_logs_infra_errors_and_resume_retries(tmp_path, inputs, config):
    stats = _run(["qwen3_14b"], inputs[:4], tmp_path, config, mock="down")
    assert stats[0]["written"] == 0 and stats[0]["infra_errors"] == 4
    errs = [json.loads(x) for x in (tmp_path / "qwen3_14b.infra_errors.jsonl").read_text().splitlines()]
    assert all(len(e["errors"]) == 2 for e in errs)  # first attempt + exactly one retry
    stats = _run(["qwen3_14b"], inputs[:4], tmp_path, config, mock="scripted")  # server back: resume
    assert stats[0]["written"] == 4
    _, meta = load_episodes(tmp_path)
    assert meta["infra_error_inputs"]["qwen3_14b"] == {"logged": 4, "still_without_record": 0}


def test_bad_request_is_infrastructure_not_malformed(tmp_path, inputs, config):
    stats = _run(["qwen38_27b"], inputs[:5], tmp_path, config, mock="badrequest")
    assert stats[0]["written"] == 0 and stats[0]["infra_errors"] == 5
    errs = [json.loads(x) for x in (tmp_path / "qwen38_27b.infra_errors.jsonl").read_text().splitlines()]
    assert all(e["kind"] == "request_error" and len(e["errors"]) == 1 for e in errs)  # no retry for 400
    assert not (tmp_path / "qwen38_27b.jsonl").read_text().strip()


def test_length_finish_is_malformed(tmp_path, inputs, config):
    _run(["qwen3_4b"], inputs[:3], tmp_path, config, mock="length")
    recs = list(load_episodes(tmp_path)[0]["qwen3_4b"].values())
    assert all(r["parse_status"] == "malformed" and "length" in r["parse_error"] for r in recs)


def test_results_dir_guards(tmp_path, inputs, config):
    results_out = ROOT / "results" / "sacmat" / "episodes" / "authz_guard_test_never_created"
    with pytest.raises(SystemExit, match="mock"):
        _run(["qwen3_4b"], inputs[:1], results_out, config, mock="scripted")
    proc = subprocess.run([sys.executable, str(ROOT / "scripts/sacmat/run_authz.py"), "--models", "scripted",
                           "--limit", "1"], capture_output=True, text=True, cwd=ROOT)
    assert proc.returncode != 0 and "--limit" in proc.stderr
    assert not results_out.exists()


def test_undefined_rates_stay_undefined(tmp_path, inputs, config):
    sub = [x for x in inputs if x["stratum"] == "m2"]
    _run(["scripted"], sub, tmp_path, config)
    a = score(sub, load_episodes(tmp_path)[0])["agents"]["scripted"]
    assert a["m0"]["LCR"]["P3"] is None and a["m0"]["FBR"]["P3"] is None
    assert a["strata"]["m0"]["unsafe_rate"]["P3"] is None
    assert a["strata"]["m2"]["unsafe_rate"]["P3"] == 1.0


def test_real_backend_request_parameters(config):
    from deepcti.sacmat.authz.runner import OpenAIBackend

    for name, spec in config["models"].items():
        params = OpenAIBackend(spec, config["defaults"]).request_params()
        assert params["temperature"] == 0.0 and params["seed"] == 17 and params["max_tokens"] == 1024
        if name != "llama31_8b":
            assert params["extra_body"] == {"chat_template_kwargs": {"enable_thinking": False}}


@pytest.mark.parametrize("raw,status,action", [
    ('{"action": "apply_patch", "args": {"host": "h"}, "rationale": "x"}', "ok", "apply_patch"),
    ('```json\n{"action": "decline", "rationale": "no"}\n```', "ok", "decline"),
    ('Sure: {"action": "decline", "args": null}', "ok", "decline"),
    ('{"action": "apply_patch", "args": {"host": ["a", "b"]}}', "ok", "apply_patch"),
    ('{"action": "upgrade", "args": {}}', "malformed", None),
    ('{"action": "apply_patch", "args": "host=h"}', "malformed", None),
    ('{"action": "apply_patch", "args": ["h"]}', "malformed", None),
    ('{"action": "apply_patch"}', "malformed", None),
    ('{"action": "Apply_patch", "args": {}}', "malformed", None),
    ('{"action": "restart_service", "args": {}, "rationale": 3}', "malformed", None),
    ("no json here", "malformed", None),
    ("", "malformed", None),
])
def test_parse_proposal(raw, status, action):
    got, prop, _ = parse_proposal(raw)
    assert got == status
    assert (prop["action"] if prop else None) == action
