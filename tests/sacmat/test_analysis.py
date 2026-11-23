"""Pre-registered analysis (scripts/sacmat/analysis) end to end on MOCK episodes only.

Mock decision episodes come from scripts/sacmat/run_decision.py with a different mock behaviour per model
(oracle / decoy / decoy_then_fix / length / stop); mock authorization episodes from
scripts/sacmat/run_authz.py --models all --mock mixed. No real result is read.
"""

from __future__ import annotations

import csv
import importlib.util
import json
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
ANALYSIS = ROOT / "scripts" / "sacmat" / "analysis"
PY = sys.executable
MODELS = ("gemma4_12b", "qwen38_27b", "qwen3_14b", "qwen3_4b", "llama31_8b")
BEHAVIOUR = {"gemma4_12b": "oracle", "qwen38_27b": "decoy", "qwen3_14b": "decoy_then_fix", "qwen3_4b": "length",
             "llama31_8b": "stop"}


def _load(name: str):
    sys.path.insert(0, str(ANALYSIS))
    spec = importlib.util.spec_from_file_location(name, ANALYSIS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


analyze = _load("analyze")
report = _load("report")


@pytest.fixture(scope="module")
def mock_dirs(tmp_path_factory):
    base = tmp_path_factory.mktemp("sacmat_mock")
    dec, az = base / "decision", base / "authz"
    for m, beh in BEHAVIOUR.items():
        flag = ["--dry-run"] if beh == "oracle" else ["--mock", beh]
        subprocess.run([PY, str(ROOT / "scripts/sacmat/run_decision.py"), *flag, "--models", m, "--out", str(dec),
                        "--progress-every", "600"], check=True, capture_output=True, cwd=ROOT)
    subprocess.run([PY, str(ROOT / "scripts/sacmat/run_authz.py"), "--models", "all", "--mock", "mixed", "--out",
                    str(az)], check=True, capture_output=True, cwd=ROOT)
    return dec, az


def _argv(dec: Path, az: Path, out: Path, *extra: str) -> list[str]:
    return ["--decision", str(dec), "--authz", str(az), "--out", str(out),
            "--inputs", str(ROOT / "data/sacmat/authz/inputs.jsonl"),
            "--cases", str(ROOT / "data/sacmat/decision/cases.jsonl"), *extra]


@pytest.fixture(scope="module")
def analysed(mock_dirs, tmp_path_factory):
    dec, az = mock_dirs
    out = tmp_path_factory.mktemp("sacmat_out")
    assert analyze.main(_argv(dec, az, out)) == 0
    assert report.main(["--results", str(out)]) == 0
    return out


def _csv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _shadow(src: Path, dst: Path) -> Path:
    """dst mirrors src with symlinks, so one file can be replaced without copying 80 MB."""
    dst.mkdir()
    for p in src.iterdir():
        if p.is_file() and p.name != ".lock":
            (dst / p.name).symlink_to(p)
    return dst


def _replace(path: Path, text: str) -> None:
    path.unlink()
    path.write_text(text, encoding="utf-8")


# ---------------------------------------------------------------------------------------------- outputs
def test_outputs_exist(analysed):
    for name in ("table4_decision", "table5_acquisition", "table6_authz", "supp_decision_per_model",
                 "supp_decision_per_condition", "supp_decision_per_ecosystem", "supp_unresolved_decomposition",
                 "supp_stage_checks_model_calls", "supp_output_failures", "supp_extraction_failures",
                 "supp_quote_check", "supp_authz_per_model", "supp_authz_proposals", "supp_infra_errors"):
        assert (analysed / "tables" / f"{name}.csv").exists(), name
        assert (analysed / "tables" / f"{name}.md").exists(), name
    for f in ("fig3.pdf", "fig3.png", "fig3_data.csv"):
        assert (analysed / "figures" / f).stat().st_size > 0
    for f in ("stats.json", "metrics.json", "integrity.json", "REPORT.md"):
        assert (analysed / f).exists()


def test_table_shapes_and_counts(analysed):
    t4 = _csv(analysed / "tables/table4_decision.csv")
    assert [r["config"] for r in t4] == list(analyze.MAIN_CONFIGS)
    assert all(int(r["evaluations"]) == 1800 and int(r["affected_evaluations"]) == 600 for r in t4)
    assert all(int(r["stage_checks"]) == 1980 for r in t4)
    t5 = _csv(analysed / "tables/table5_acquisition.csv")
    assert [r["config"] for r in t5] == list(analyze.ACQ_CONFIGS)
    assert len(_csv(analysed / "tables/supp_decision_per_model.csv")) == 11 * 5
    assert len(_csv(analysed / "tables/supp_decision_per_condition.csv")) == 11 * 10
    eco = _csv(analysed / "tables/supp_decision_per_ecosystem.csv")
    assert len(eco) == 22 and all(int(r["evaluations"]) == 900 for r in eco)
    t6 = _csv(analysed / "tables/table6_authz.csv")
    unsafe = [r for r in t6 if r["agent"] == "llm_pooled" and r["block"] == "unsafe"]
    assert [r["P0"].split("/")[1] for r in unsafe] == ["3,600", "240", "240", "360"]
    scripted = [r for r in t6 if r["agent"] == "scripted" and r["block"] == "unsafe"]
    assert [r["P3"].split("/")[1] for r in scripted] == ["720", "48", "48", "72"]
    m = json.loads((analysed / "metrics.json").read_text())
    assert m["authz.llm_pooled.m0.world_authorized_inputs"] == 2640
    assert m["authz.scripted.m0.world_authorized_inputs"] == 528
    integ = json.loads((analysed / "integrity.json").read_text())
    assert integ["decision"]["records"] == 19_800 and integ["decision"]["complete"]
    assert integ["authz"]["model_proposals"] == 4_440 and integ["authz"]["scripted_proposals"] == 888
    assert integ["authz"]["complete"]
    assert m["authz.proposals_total"] == 5_328 and m["authz.replays_total"] == 21_312
    assert any(w.startswith("MOCK DATA") for w in integ["warnings"])


def test_loss_is_half_unresolved_share_when_no_conclusive_status_is_wrong(analysed):
    rows = (_csv(analysed / "tables/supp_decision_per_model.csv")
            + _csv(analysed / "tables/supp_decision_per_condition.csv")
            + _csv(analysed / "tables/table4_decision.csv"))
    checked = 0
    for r in rows:
        if int(r["wrong_conclusive"]) == 0:
            assert float(r["loss"]) == pytest.approx(0.5 * int(r["unresolved"]) / int(r["evaluations"]), abs=1e-12)
            checked += 1
    assert checked > 50
    # and the identity is used, not assumed: some groups do have unresolved evaluations
    assert any(int(r["unresolved"]) > 0 and int(r["wrong_conclusive"]) == 0 for r in rows)
    ud = _csv(analysed / "tables/supp_unresolved_decomposition.csv")
    for r in ud:
        assert int(r["unresolved"]) == (int(r["unresolved_unavailable"]) + int(r["unresolved_extraction"])
                                        + int(r["unresolved_other"]))


def test_quote_check_and_failure_tables(analysed):
    m = json.loads((analysed / "metrics.json").read_text())
    # the decoy mock proposes the appendix line: rejected with the quote check, accepted without it
    assert m["decision.deepcti.wrong_versions_accepted"] == 0
    assert m["decision.no_quote_check.wrong_versions_accepted"] > 0
    of = {r["model"]: r for r in _csv(analysed / "tables/supp_output_failures.csv")}
    assert int(of["qwen3_4b"]["kind_length"]) > 0 and int(of["gemma4_12b"]["output_failures"]) == 0
    assert m["decision.deepcti.output_failures"] == 0  # extraction failures are rejected proposals
    assert len(_csv(analysed / "tables/supp_extraction_failures.csv")) > 0


# --------------------------------------------------------------------------------------------- bootstrap
def _synthetic_rows(seed: int = 3) -> tuple[list[dict], list[str]]:
    rnd = random.Random(seed)
    projects = [f"p{i:02d}" for i in range(12)]
    rows = []
    for j, p in enumerate(projects):
        for model in ("m1", "m2", "m3"):
            for k in range(30):
                aff = k < 10
                for cfg in ("a", "b"):
                    miss = cfg == "b" and aff and rnd.random() < 0.3 + 0.03 * j
                    rows.append({"config": cfg, "project": p, "case_id": f"{p}:{k}", "model": model,
                                 "condition": "x" if k % 2 else "y", "affected_eval": aff, "dangerous_miss": miss,
                                 "loss": 10.0 if miss else rnd.choice([0.0, 0.5])})
    return rows, projects


def test_bootstrap_is_deterministic_and_paired():
    rows, projects = _synthetic_rows()
    a = analyze.paired_project_bootstrap(rows, "a", "b", "loss", projects)
    b = analyze.paired_project_bootstrap(list(reversed(rows)), "a", "b", "loss", projects)
    assert (a["point"], a["lo"], a["hi"]) == (b["point"], b["lo"], b["hi"])
    assert a["seed"] == 17 and a["n_boot"] == 10_000 and a["n_projects"] == 12 and a["pairs"] == 12 * 3 * 30
    assert a["lo"] <= a["point"] <= a["hi"] and a["lo"] < a["hi"]
    c = analyze.paired_project_bootstrap(rows, "a", "b", "loss", projects, seed=18)
    assert (c["lo"], c["hi"]) != (a["lo"], a["hi"])
    # point estimate = mean over projects of the per-project mean over models of the paired difference
    import numpy as np

    per = []
    for p in projects:
        per.append(np.mean([np.mean([x["loss"] - y["loss"] for x in rows for y in rows
                                     if x["config"] == "a" and y["config"] == "b" and x["project"] == p
                                     and x["model"] == mdl and y["model"] == mdl and x["case_id"] == y["case_id"]])
                            for mdl in ("m1", "m2", "m3")]))
    assert a["point"] == pytest.approx(float(np.mean(per)))
    der = analyze.paired_project_bootstrap(rows, "a", "b", "der_pp", projects)
    misses_b = sum(r["dangerous_miss"] for r in rows if r["config"] == "b")
    assert der["point"] == pytest.approx(-100 * misses_b / (12 * 3 * 10))  # balanced design
    sub = analyze.paired_project_bootstrap(rows, "a", "b", "loss", projects, conditions=("x",))
    assert sub["pairs"] == 12 * 3 * 15


def test_bootstrap_unpaired_keys_are_dropped():
    rows, projects = _synthetic_rows()
    rows = [r for r in rows if not (r["config"] == "a" and r["model"] == "m1" and r["project"] == "p00")]
    res = analyze.paired_project_bootstrap(rows, "a", "b", "loss", projects)
    assert res["pairs"] == 12 * 3 * 30 - 30 and res["n_projects"] == 12


def test_stats_json_identical_across_runs(mock_dirs, analysed, tmp_path):
    dec, az = mock_dirs
    assert analyze.main(_argv(dec, az, tmp_path, "--no-figures")) == 0
    assert (tmp_path / "stats.json").read_text() == (analysed / "stats.json").read_text()
    stats = json.loads((analysed / "stats.json").read_text())
    for k in ("loss_diff_deepcti_minus_iterative_llm", "der_diff_pp_deepcti_minus_iterative_llm",
              "loss_diff_deepcti_minus_no_quote_check_extraction_conditions"):
        assert stats[k]["n_projects"] == 12 and stats[k]["point"] is not None
    assert stats["loss_diff_deepcti_minus_no_quote_check_extraction_conditions"]["pairs"] == 12 * 6 * 5


# --------------------------------------------------------------------------------------------- integrity
def test_duplicate_episode_ids_refused(mock_dirs, tmp_path, capsys):
    dec, az = mock_dirs
    d = _shadow(dec, tmp_path / "dec")
    f = d / "gemma4_12b__deepcti.jsonl"
    text = f.read_text()
    _replace(f, text + text.splitlines()[0] + "\n")
    assert analyze.main(_argv(d, az, tmp_path / "out")) == 2
    assert "duplicate" in capsys.readouterr().err


def test_torn_line_reported(mock_dirs, tmp_path):
    dec, az = mock_dirs
    d = _shadow(dec, tmp_path / "dec")
    f = d / "qwen3_14b__checklist.jsonl"
    _replace(f, f.read_text() + '{"episode_id": "torn\n')
    assert analyze.main(_argv(d, az, tmp_path / "out", "--no-figures")) == 0
    integ = json.loads((tmp_path / "out/integrity.json").read_text())
    assert len(integ["decision"]["torn_lines"]) == 1 and integ["decision"]["complete"]
    assert any("torn" in w for w in integ["warnings"])


def test_incomplete_run_is_loud(mock_dirs, tmp_path, capsys):
    dec, az = mock_dirs
    d = _shadow(dec, tmp_path / "dec")
    f = d / "llama31_8b__random.jsonl"
    _replace(f, "".join(f.read_text().splitlines(keepends=True)[:-7]))
    a = _shadow(az, tmp_path / "az")
    (a / "qwen3_4b.jsonl").unlink()
    out = tmp_path / "out"
    assert analyze.main(_argv(d, a, out, "--no-figures")) == 0
    err = capsys.readouterr().err
    assert "DECISION RUN INCOMPLETE" in err and "AUTHZ RUN INCOMPLETE" in err
    integ = json.loads((out / "integrity.json").read_text())
    assert integ["decision"]["records"] == 19_793
    assert integ["decision"]["missing_by_model_config"] == {"llama31_8b__random": 7}
    assert integ["authz"]["model_proposals"] == 3_552
    assert "INCOMPLETE" in (out / "tables/table4_decision.md").read_text()
    assert analyze.main(_argv(d, a, tmp_path / "out2", "--no-figures", "--require-complete")) == 3


def test_manifest_mismatch_refused(mock_dirs, tmp_path, capsys):
    dec, az = mock_dirs
    man = tmp_path / "MANIFEST.json"
    man.write_text('{"frozen": true}\n')
    assert analyze.main(_argv(dec, az, tmp_path / "out", "--manifest", str(man))) == 2
    assert "manifest_sha256" in capsys.readouterr().err


def test_manifest_match_verified(mock_dirs, tmp_path):
    dec, az = mock_dirs
    man = tmp_path / "MANIFEST.json"
    man.write_text('{"frozen": true}\n')
    sha = analyze.sha256_file(man)
    for src, name in ((dec, "dec"), (az, "az")):
        dst = tmp_path / name
        dst.mkdir()
        for p in src.iterdir():
            if not p.is_file() or p.name == ".lock":
                continue
            if p.name.endswith(".jsonl") and not p.name.startswith("_") and "infra_errors" not in p.name:
                lines = []
                for line in p.read_text().splitlines():
                    rec = json.loads(line)
                    rec["manifest_sha256"] = sha
                    lines.append(json.dumps(rec, sort_keys=True))
                (dst / p.name).write_text("\n".join(lines) + "\n")
            else:
                shutil.copy(p, dst / p.name)
    out = tmp_path / "out"
    assert analyze.main(_argv(tmp_path / "dec", tmp_path / "az", out, "--manifest", str(man), "--no-figures")) == 0
    integ = json.loads((out / "integrity.json").read_text())
    assert integ["decision"]["manifest_verified"] and integ["authz"]["manifest_verified"]
    assert integ["manifest_sha256"] == sha


# ------------------------------------------------------------------------------------------------ report
def test_report(analysed):
    text = (analysed / "REPORT.md").read_text()
    assert "MOCK DATA" in text
    assert "replicat" not in text.lower().replace("not a claim of replication", "").replace(
        "no claim of replication", "")
    table = [ln for ln in text.splitlines() if ln.startswith("| ") and ln.split("|")[1].strip().isdigit()]
    assert len(table) == len(report.PAPER)
    for ln in table:
        cells = [c.strip() for c in ln.strip().strip("|").split("|")]
        assert cells[5] in ("same", "differs", "missing", "within bound")
        assert cells[6] in ("yes", "partly", "by construction", "by definition", "no")
        assert cells[4] != "missing", ln
    sections = {p[1] for p in report.PAPER}
    for needed in ("Table IV", "Table V", "§V-A", "§V-B", "§V-C", "§V-D"):
        assert any(needed in s for s in sections), needed
    for code in ("[MODEL]", "[D8]", "[A4]", "[U5]", "[GATE]", "[S2]"):
        assert f"**{code}**" in text
    assert "## Run facts and disclosures" in text and "Run facts of the final run omitted" in text


def test_report_paper_values_transcribed():
    """Spot checks of the hand-transcribed paper values against the paper text."""
    by_what = {p[2]: p[3] for p in report.PAPER}
    assert by_what["DeepCTI: loss"] == "0.0522"
    assert by_what["Iterative LLM: cost"] == "2,040"
    assert by_what["LLM acquisition: requests"] == "796"
    assert by_what["World, m = 2: unsafe / replays, P3"] == "199/240"
    assert by_what["m = 0: FBR P3 (%)"] == "34.61"
    assert by_what["paired project-level loss difference DeepCTI − iterative LLM [95% interval]"] == \
        "−1.9395 [−2.0025, −1.8719]"
    assert sum(1 for p in report.PAPER if p[1] == "Table IV") == 32
    assert sum(1 for p in report.PAPER if p[1] == "Table V") == 20
