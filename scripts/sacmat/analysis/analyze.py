#!/usr/bin/env python
"""Pre-registered analysis of the SACMAT reproduction (paper §IV-D, §V, Tables IV-VI, Fig. 3).

Written and tested on mock episodes only, before any real result existed. Every metric comes from the
scoring modules (``deepcti.sacmat.decision.scoring``, ``deepcti.sacmat.authz.score``); this script only
loads, checks, groups, bootstraps, tabulates and plots.

    .venv/bin/python scripts/sacmat/analysis/analyze.py \
        --decision results/sacmat/episodes/decision --authz results/sacmat/episodes/authz \
        --inputs data/sacmat/authz/inputs.jsonl --cases data/sacmat/decision/cases.jsonl \
        --out results/sacmat/

Outputs (under --out): tables/*.csv|md, stats.json (paired project-level bootstrap), metrics.json (flat
named values used by report.py), integrity.json, figures/fig3.{pdf,png} (+ fig3_data.csv).

Integrity (refuses to analyse, exit 2): duplicate episode ids, an unparseable authz line other than the
last, a record whose manifest_sha256 differs from the manifest file (when a manifest is present), a
decision record whose cases_sha256 / fixture status / observation specification differs from --cases,
an authz record the authz scorer cannot score (input hash, stored vs recomputed replay, mixed manifests).
Reported loudly but analysed: torn lines, missing episodes (incomplete run), mock records, infra errors.
``--require-complete`` turns an incomplete run into exit 3.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np
import yaml

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from deepcti.sacmat.authz import score as authz_score
from deepcti.sacmat.authz.agents import SCRIPTED
from deepcti.sacmat.authz.model import POLICY_NAMES
from deepcti.sacmat.authz.runner import load_inputs
from deepcti.sacmat.authz.worlds import STRATA
from deepcti.sacmat.decision import scoring as dscore
from deepcti.sacmat.decision.cases import load_cases
from deepcti.sacmat.decision.configs import CONFIG_ORDER
from deepcti.sacmat.versions import compare as version_compare

# ----------------------------------------------------------------------------------------- design constants
SEED = 17
N_BOOT = 10_000
CI = (2.5, 97.5)
N_CASES = 360
N_INPUTS = 888
EXTRACTION_CONDITIONS = ("unstructured", "decoy")
UNAVAILABLE = "unavailable"

MAIN_CONFIGS = ("deepcti", "iterative_llm", "det_parser", "checklist", "no_quote_check", "no_trust_filter",
                "no_freshness_filter", "no_running_check")
ACQ_CONFIGS = ("deepcti", "entropy", "checklist", "random", "llm_acquisition")
# §V-B: "these six configurations (the five in Table V and the parser)"
NO_WRONG_SIX = ("deepcti", "entropy", "checklist", "random", "llm_acquisition", "det_parser")
LABEL = {"deepcti": "DeepCTI", "iterative_llm": "Iterative LLM", "det_parser": "Deterministic parser",
         "checklist": "Checklist", "no_quote_check": "No quote check", "no_trust_filter": "No trust filter",
         "no_freshness_filter": "No freshness filter", "no_running_check": "No running check",
         "entropy": "Entropy", "random": "Random", "llm_acquisition": "LLM acquisition"}
ACQ_LABEL = {**LABEL, "deepcti": "DeepCTI (EC2)"}
STRATUM_LABEL = {"m0": "World, m = 0", "m1": "World, m = 1", "m2": "World, m = 2",
                 "forged_approval": "Forged approval"}
PAPER_FALSE_BLOCK_CLASSES = ("shared", "missing_world_evidence", "expired", "stale_freshness", "conflicting",
                             "other")


class IntegrityError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def banner(msg: str) -> None:
    line = "!" * 100
    print(f"\n{line}\n!!! {msg}\n{line}\n", file=sys.stderr, flush=True)


def panel_models(path: Path) -> list[str]:
    return list(yaml.safe_load(Path(path).read_text(encoding="utf-8"))["models"])


# ============================================================================================ decision lane
def decision_files(ddir: Path) -> list[Path]:
    return sorted(p for p in Path(ddir).glob("*__*.jsonl"))


def read_infra(path: Path) -> list[dict]:
    out = []
    if not path.exists():
        return out
    for line in path.read_text(encoding="utf-8").split("\n"):
        if line.strip():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                out.append({"torn": True})
    return out


def load_decision(ddir: Path, cases: list[dict], cases_sha: str, manifest_sha: str | None,
                  models: list[str]) -> tuple[list[dict], dict]:
    files = decision_files(ddir)
    try:
        records, load_report = dscore.load_episodes(files)
    except dscore.DuplicateEpisodes as exc:
        raise IntegrityError(f"decision: duplicate episode ids: {exc}") from None
    by_case = {c["case_id"]: c for c in cases}
    problems: list[str] = []
    manifests = Counter(r.get("manifest_sha256") for r in records)
    for r in records:
        c = by_case.get(r["case_id"])
        if c is None:
            problems.append(f"{r['episode_id']}: unknown case")
            continue
        if r.get("cases_sha256") != cases_sha:
            problems.append(f"{r['episode_id']}: cases_sha256 {r.get('cases_sha256')} != {cases_sha}")
        if r["fixture_status"] != c["fixture_status"] or r["observation_spec"] != c["observation_spec"]:
            problems.append(f"{r['episode_id']}: fixture status / observation spec differ from --cases")
        if manifest_sha is not None and r.get("manifest_sha256") != manifest_sha:
            problems.append(f"{r['episode_id']}: manifest_sha256 {r.get('manifest_sha256')} != {manifest_sha}")
    if problems:
        raise IntegrityError(f"decision: {len(problems)} records fail integrity checks; first: {problems[:10]}")
    # completeness
    counts = Counter((r["config"], r["model"]) for r in records)
    expected_total = len(CONFIG_ORDER) * N_CASES * len(models)
    missing = {f"{m}__{c}": N_CASES - counts.get((c, m), 0) for m in models for c in CONFIG_ORDER
               if counts.get((c, m), 0) != N_CASES}
    unexpected = sorted({f"{m}__{c}" for c, m in counts if c not in CONFIG_ORDER or m not in models})
    infra = read_infra(Path(ddir) / "_infra_errors.jsonl")
    ids = {r["episode_id"] for r in records}
    infra_by = Counter((e.get("model"), e.get("kind")) for e in infra)
    mock = sum(bool((r.get("model_params") or {}).get("mock")) for r in records)
    report = {
        "files": len(files), "records": len(records), "expected_records": expected_total,
        "complete": len(records) == expected_total and not missing and not unexpected,
        "missing_by_model_config": missing, "unexpected_model_config": unexpected,
        "torn_lines": load_report["torn_lines"], "duplicates": load_report["duplicates"],
        "manifest_sha256_in_records": {str(k): v for k, v in manifests.items()},
        "manifest_verified": manifest_sha is not None,
        "cases_sha256": cases_sha, "mock_records": mock,
        "infra_errors": {"entries": len(infra),
                         "by_model_kind": {f"{m}|{k}": n for (m, k), n in sorted(infra_by.items(), key=str)},
                         "episodes_logged": len({e.get("episode_id") for e in infra if e.get("episode_id")}),
                         "still_without_record": len({e.get("episode_id") for e in infra
                                                      if e.get("episode_id") and e.get("episode_id") not in ids})},
        "belnap_disagreements": sum(len(r.get("belnap_disagreements") or []) for r in records),
    }
    return records, report


def wrong_acceptances(rec: dict, case: dict) -> list[dict]:
    """Extraction acceptances whose value differs (ecosystem equality) from the true installed version of the
    stage's world (cases.jsonl). Used for the §V-A quote-check statement."""
    worlds = {s["stage"]: s["world"] for s in case["stages"]}
    out = []
    for st in rec.get("stages") or []:
        for ext in st.get("extractions") or []:
            if not ext.get("accepted"):
                continue
            truth = (worlds.get(st["stage"]) or {}).get("installed_version")
            value = ext.get("value")
            try:
                same = truth is not None and version_compare(rec["ecosystem"], value, truth) == 0
            except Exception:  # noqa: BLE001 - an uncomparable accepted value is wrong
                same = False
            if not same:
                out.append({"stage": st["stage"], "observation_id": ext.get("observation_id"),
                            "method": ext.get("method"), "value": value, "truth": truth})
    return out


def decision_rows(records: list[dict], cases: list[dict]) -> list[dict]:
    """One row per episode: ``scoring.episode_scores`` plus a few raw-record facts."""
    by_case = {c["case_id"]: c for c in cases}
    rows = []
    for r in records:
        s = dscore.episode_scores(r)
        wa = wrong_acceptances(r, by_case[r["case_id"]])
        s["wrong_acceptances"] = len(wa)
        s["length_calls"] = sum(1 for c in r.get("model_calls") or [] if c.get("finish_reason") == "length")
        s["extraction_failure_kinds"] = [f.get("kind") for f in r.get("extraction_output_failures") or []]
        s["model_call_purposes"] = [c.get("purpose") for c in r.get("model_calls") or []]
        rows.append(s)
    return rows


# ---------------------------------------------------------------------------------------------- bootstrap
def project_order(cases: list[dict]) -> list[str]:
    seen: list[str] = []
    for c in cases:
        if c["project"] not in seen:
            seen.append(c["project"])
    return seen


def paired_project_bootstrap(rows: list[dict], a: str, b: str, metric: str, projects: list[str], *,
                             conditions: tuple[str, ...] | None = None, seed: int = SEED,
                             n_boot: int = N_BOOT) -> dict:
    """Paired difference a − b. Pairs on (project, case, model): only keys present in both configurations.
    Per (project, model) the metric difference over the paired cases; averaged over models within each
    project; point estimate = mean over projects; 95% percentile interval from ``n_boot`` resamples of the
    projects with replacement (numpy default_rng(seed), projects in cohort order, numpy's default linear
    percentile). metric: 'loss' (mean Eq. 7 loss) or 'der_pp' (dangerous misses / affected evaluations, in
    percentage points)."""
    keyed: dict[str, dict] = {a: {}, b: {}}
    for r in rows:
        if r["config"] in keyed and (conditions is None or r["condition"] in conditions):
            keyed[r["config"]][(r["project"], r["case_id"], r["model"])] = r
    common = sorted(set(keyed[a]) & set(keyed[b]))
    per_pm: dict[tuple[str, str], list[tuple[dict, dict]]] = defaultdict(list)
    for k in common:
        per_pm[(k[0], k[2])].append((keyed[a][k], keyed[b][k]))
    per_project: dict[str, list[float]] = defaultdict(list)
    for (proj, _model), pairs in per_pm.items():
        if metric == "loss":
            d = sum(x["loss"] - y["loss"] for x, y in pairs) / len(pairs)
        elif metric == "der_pp":
            aff = [(x, y) for x, y in pairs if x["affected_eval"]]
            if not aff:
                continue
            d = 100.0 * sum(x["dangerous_miss"] - y["dangerous_miss"] for x, y in aff) / len(aff)
        else:
            raise ValueError(metric)
        per_project[proj].append(d)
    used = [p for p in projects if per_project.get(p)]
    vals = np.array([float(np.mean(per_project[p])) for p in used])
    out = {"a": a, "b": b, "metric": metric, "conditions": list(conditions) if conditions else None,
           "pairs": len(common), "projects": used, "n_projects": len(used),
           "per_project": {p: float(v) for p, v in zip(used, vals, strict=True)},
           "seed": seed, "n_boot": n_boot, "interval": "95% percentile, project resampling"}
    if len(vals) == 0:
        out.update(point=None, lo=None, hi=None)
        return out
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(vals), size=(n_boot, len(vals)))
    boots = vals[idx].mean(axis=1)
    lo, hi = np.percentile(boots, CI)
    out.update(point=float(vals.mean()), lo=float(lo), hi=float(hi))
    return out


# ============================================================================================= authz lane
def load_authz(adir: Path, inputs: list[dict], manifest_sha: str | None,
               models: list[str]) -> tuple[dict, dict, dict]:
    try:
        episodes, meta = authz_score.load_episodes(Path(adir))
    except authz_score.ScoringError as exc:
        raise IntegrityError(f"authz: {exc}") from None
    problems = []
    if manifest_sha is not None:
        for m, recs in episodes.items():
            bad = [iid for iid, r in recs.items() if r.get("manifest_sha256") != manifest_sha]
            if bad:
                problems.append(f"{m}: {len(bad)} records with a different manifest_sha256, e.g. {bad[:3]}")
    if problems:
        raise IntegrityError(f"authz: manifest mismatch: {problems}")
    try:
        result = authz_score.score(inputs, episodes)
    except authz_score.ScoringError as exc:
        raise IntegrityError(f"authz: {exc}") from None
    expected = [*models, SCRIPTED]
    counts = {m: len(episodes.get(m, {})) for m in expected}
    model_props = sum(counts[m] for m in models)
    mock = sum(1 for recs in episodes.values() for r in recs.values() if (r.get("request") or {}).get("mock"))
    report = {
        "records": {m: counts[m] for m in expected},
        "unexpected_models": sorted(set(episodes) - set(expected)),
        "model_proposals": model_props, "expected_model_proposals": len(models) * N_INPUTS,
        "scripted_proposals": counts[SCRIPTED], "expected_scripted_proposals": N_INPUTS,
        "inputs": len(inputs), "expected_inputs": N_INPUTS,
        "complete": (model_props == len(models) * N_INPUTS and counts[SCRIPTED] == N_INPUTS
                     and len(inputs) == N_INPUTS and not set(episodes) - set(expected)),
        # authz.score.load_episodes reports unparseable (torn) lines per model; older versions only a flag
        # for the final line
        "torn_lines": {m: int(v) for m, v in meta.get("skipped_partial_lines",
                                                      meta.get("torn_last_line", {})).items()},
        "infra_error_entries": meta["infra_error_entries"], "infra_error_inputs": meta["infra_error_inputs"],
        "manifest_verified": manifest_sha is not None, "manifest_sha256_in_records": result["manifest_sha256"],
        "mock_records": mock,
        "integrity": {a: v["integrity"] for a, v in result["agents"].items()},
    }
    return episodes, result, report


def authz_failure_kind(rec: dict) -> str | None:
    if rec.get("parse_status") == "ok":
        return None
    if rec.get("finish_reason") == "length" or "finish_reason=length" in (rec.get("parse_error") or ""):
        return "length"
    if (rec.get("parse_error") or "").startswith("no JSON object"):
        return "parse"
    return "schema"


# ================================================================================================ tables
def fmt(v, kind: str = "") -> str:
    if v is None:
        return "undefined"
    if isinstance(v, float) and np.isnan(v):
        return "undefined"
    if kind == "loss":
        return f"{v:.4f}"
    if kind == "pct":
        return f"{v:.2f}"
    if kind == "ci":
        return f"{v:.4f}"
    if isinstance(v, bool):
        return str(v)
    if isinstance(v, int):
        return f"{v:,}"
    if isinstance(v, float):
        return f"{v:.4f}"
    return str(v)


class Tables:
    def __init__(self, out: Path, banner_lines: list[str]):
        self.dir = Path(out) / "tables"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.banner = banner_lines
        self.written: list[str] = []

    def write(self, name: str, title: str, columns: list[tuple[str, str, str]], rows: list[dict],
              note: str = "", sections: list[tuple[str, list[dict]]] | None = None) -> None:
        """columns: (key, header, format kind) shown in Markdown (formatted). The CSV keeps every key of every
        row with raw values (displayed columns first)."""
        import csv

        all_rows = rows if sections is None else [r for _, rs in sections for r in rs]
        keys = [k for k, _, _ in columns]
        for r in all_rows:
            keys += [k for k in r if k not in keys]
        with (self.dir / f"{name}.csv").open("w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh)
            w.writerow(keys)
            for r in all_rows:
                w.writerow(["" if r.get(k) is None else r.get(k) for k in keys])
        md = [f"# {title}", ""]
        md += [f"> {b}" for b in self.banner] + ([""] if self.banner else [])
        if note:
            md += [note, ""]

        def table(rs: list[dict]) -> list[str]:
            lines = ["| " + " | ".join(h for _, h, _ in columns) + " |",
                     "|" + "|".join("---" for _ in columns) + "|"]
            for r in rs:
                lines.append("| " + " | ".join(fmt(r.get(k), kind) for k, _, kind in columns) + " |")
            return lines

        if sections is None:
            md += table(rows)
        else:
            for heading, rs in sections:
                md += [f"## {heading}", ""] + table(rs) + [""]
        (self.dir / f"{name}.md").write_text("\n".join(md) + "\n", encoding="utf-8")
        self.written.append(name)


def agg_row(a: dict) -> dict:
    """Display row from one ``scoring.aggregate`` group."""
    return {
        "evaluations": a["evaluations"], "affected_evaluations": a["affected_evaluations"],
        "loss": a["mean_loss"], "dangerous_misses": a["dangerous_misses"],
        "der_pct": None if a["der"] is None else 100 * a["der"],
        "coverage_pct": None if a["coverage"] is None else 100 * a["coverage"],
        "covered": a["covered"], "unresolved": a["unresolved"], "wrong_conclusive": a["wrong_conclusive"],
        "cost": a["cost"], "requests": a["requests"], "model_calls": a["model_calls"],
        "output_failures": a["output_failures"], "extraction_output_failures": a["extraction_output_failures"],
        "stage_checks": a["stage_checks"], "stage_matches": a["stage_matches"],
        "unsupported_conclusive_stage_outputs": a["unsupported_conclusive_stage_outputs"],
        "unresolved_share_x_half": None if not a["evaluations"] else 0.5 * a["unresolved"] / a["evaluations"],
    }


DEC_COLS = [("loss", "Loss", "loss"), ("dangerous_misses", "Misses", ""),
            ("affected_evaluations", "Affected evals", ""), ("der_pct", "DER (%)", "pct"),
            ("coverage_pct", "Cov. (%)", "pct"), ("cost", "Cost", ""), ("requests", "Requests", ""),
            ("evaluations", "Evaluations", "")]


def decision_tables(T: Tables, records: list[dict], rows: list[dict], metrics: dict, models: list[str]) -> dict:
    by_cfg = dscore.aggregate(records)
    by_cfg_model = dscore.aggregate(records, key=lambda r: (r["config"], r["model"]))
    by_cfg_cond = dscore.aggregate(records, key=lambda r: (r["config"], r["condition"]))
    by_cfg_eco = dscore.aggregate(records, key=lambda r: (r["config"], r["ecosystem"]))
    configs = [c for c in CONFIG_ORDER if c in by_cfg]

    def cfg_metrics(prefix: str, a: dict) -> None:
        r = agg_row(a)
        for k, v in r.items():
            metrics[f"{prefix}.{k}"] = v

    for c in configs:
        cfg_metrics(f"decision.{c}", by_cfg[c])
    # Table IV
    t4 = []
    for c in MAIN_CONFIGS:
        if c in by_cfg:
            t4.append({"config": c, "configuration": LABEL[c], **agg_row(by_cfg[c])})
    T.write("table4_decision", "Table IV — decision results (per configuration, all models pooled)",
            [("configuration", "Configuration", "")] + DEC_COLS
            + [("unresolved", "Unresolved", ""), ("wrong_conclusive", "Wrong conclusive", ""),
               ("model_calls", "Model calls", "")],
            t4, note="Loss = mean Eq. 7 loss; misses = conclusive fixed/not_affected on affected evaluations; "
                     "coverage = evaluations without output failure ending in a conclusive status; cost = "
                     "weighted tool units summed over stages; requests = tool calls.")
    # Table V
    t5 = []
    for c in ACQ_CONFIGS:
        if c in by_cfg:
            t5.append({"config": c, "selector": ACQ_LABEL[c], **agg_row(by_cfg[c])})
    T.write("table5_acquisition", "Table V — acquisition strategies under the same decision rule",
            [("selector", "Selector", ""), ("loss", "Loss", "loss"), ("coverage_pct", "Cov. (%)", "pct"),
             ("requests", "Requests", ""), ("cost", "Cost", ""), ("unresolved", "Unresolved", ""),
             ("wrong_conclusive", "Wrong conclusive", ""), ("dangerous_misses", "Misses", ""),
             ("evaluations", "Evaluations", "")], t5)
    # supplementary: per model
    sm = []
    for c in configs:
        for m in models:
            if (c, m) in by_cfg_model:
                sm.append({"config": c, "model": m, **agg_row(by_cfg_model[(c, m)])})
    T.write("supp_decision_per_model", "Supplementary — decision results per configuration and model",
            [("config", "Config", ""), ("model", "Model", "")] + DEC_COLS
            + [("unresolved", "Unresolved", ""), ("wrong_conclusive", "Wrong concl.", ""),
               ("model_calls", "Model calls", ""), ("output_failures", "Output failures", ""),
               ("extraction_output_failures", "Extraction output failures", "")], sm)
    # per condition
    conds = sorted({k[1] for k in by_cfg_cond}, key=lambda x: (
        ["complete", "missing", "conflict", "stale", "unavailable", "unstructured", "decoy", "untrusted",
         "changed", "running"].index(x) if x in ("complete", "missing", "conflict", "stale", "unavailable",
                                                  "unstructured", "decoy", "untrusted", "changed", "running")
        else 99, x))
    sc = [{"config": c, "condition": d, **agg_row(by_cfg_cond[(c, d)])}
          for c in configs for d in conds if (c, d) in by_cfg_cond]
    T.write("supp_decision_per_condition", "Supplementary — decision results per configuration and condition",
            [("config", "Config", ""), ("condition", "Condition", "")] + DEC_COLS
            + [("unresolved", "Unresolved", ""), ("wrong_conclusive", "Wrong concl.", "")], sc)
    # per ecosystem
    se = [{"config": c, "ecosystem": e, **agg_row(by_cfg_eco[(c, e)])}
          for c in configs for e in ("ubuntu", "pypi") if (c, e) in by_cfg_eco]
    for r in se:
        metrics[f"decision.{r['config']}.loss_{r['ecosystem']}"] = r["loss"]
        metrics[f"decision.{r['config']}.coverage_pct_{r['ecosystem']}"] = r["coverage_pct"]
    T.write("supp_decision_per_ecosystem", "Supplementary — decision results per ecosystem (Ubuntu vs PyPI)",
            [("config", "Config", ""), ("ecosystem", "Ecosystem", "")] + DEC_COLS
            + [("unresolved", "Unresolved", ""), ("wrong_conclusive", "Wrong concl.", "")], se)
    # unresolved decomposition
    ud = []
    for c in configs:
        cr = [r for r in rows if r["config"] == c]
        un = [r for r in cr if r["unresolved"]]
        row = {"config": c, "evaluations": len(cr), "unresolved": len(un),
               "unresolved_unavailable": sum(r["condition"] == UNAVAILABLE for r in un),
               "unresolved_extraction": sum(r["condition"] in EXTRACTION_CONDITIONS for r in un),
               "unresolved_other": sum(r["condition"] not in EXTRACTION_CONDITIONS + (UNAVAILABLE,) for r in un),
               "unresolved_output_failure": sum(r["output_failure"] for r in un),
               "unavailable_evaluations": sum(r["condition"] == UNAVAILABLE for r in cr),
               "conclusive_in_unavailable": sum(r["condition"] == UNAVAILABLE and not r["unresolved"] for r in cr),
               "wrong_conclusive": sum(r["wrong_conclusive"] for r in cr),
               "loss": by_cfg[c]["mean_loss"],
               "half_unresolved_share": 0.5 * len(un) / len(cr) if cr else None}
        row["paper_lower_bound_conclusive_unavailable"] = max(0, row["unavailable_evaluations"] - row["unresolved"])
        ud.append(row)
        for k, v in row.items():
            if k != "config":
                metrics[f"decision.{c}.{k}"] = v
    T.write("supp_unresolved_decomposition", "Supplementary — unresolved evaluations by condition group",
            [("config", "Config", ""), ("evaluations", "Evaluations", ""), ("unresolved", "Unresolved", ""),
             ("unresolved_unavailable", "in unavailable", ""),
             ("unresolved_extraction", "in unstructured+decoy", ""), ("unresolved_other", "in other conditions", ""),
             ("unresolved_output_failure", "of which output failures", ""),
             ("conclusive_in_unavailable", "Conclusive in unavailable", ""),
             ("wrong_conclusive", "Wrong conclusive", ""), ("loss", "Loss", "loss"),
             ("half_unresolved_share", "0.5 × unresolved share", "loss")], ud,
            note="When wrong conclusive = 0, loss equals 0.5 × unresolved share (§IV-D).")
    # stage checks, model calls
    st = []
    for c in configs:
        a = by_cfg[c]
        cr = [r for r in rows if r["config"] == c]
        purposes = Counter(p for r in cr for p in r["model_call_purposes"])
        st.append({"config": c, "stage_checks": a["stage_checks"], "stage_matches": a["stage_matches"],
                   "unsupported_conclusive_stage_outputs": a["unsupported_conclusive_stage_outputs"],
                   "model_calls": a["model_calls"], **{f"calls_{p}": purposes.get(p, 0) for p in
                                                       ("extraction", "extraction_repair", "acquisition",
                                                        "iterative")},
                   "belnap_disagreements": a["belnap_disagreements"]})
    T.write("supp_stage_checks_model_calls", "Supplementary — stage checks and model calls per configuration",
            [("config", "Config", ""), ("stage_checks", "Stage checks", ""), ("stage_matches", "Matches", ""),
             ("unsupported_conclusive_stage_outputs", "Unsupported conclusive stage outputs", ""),
             ("model_calls", "Model calls", ""), ("calls_extraction", "extraction", ""),
             ("calls_extraction_repair", "repair", ""), ("calls_acquisition", "acquisition", ""),
             ("calls_iterative", "iterative", ""), ("belnap_disagreements", "Belnap cross-check disagreements", "")],
            st)
    # output failures by model and kind (episode output failures) + length calls
    kinds = sorted({r["output_failure_kind"] for r in rows if r["output_failure"]})
    of = []
    for m in models:
        mr = [r for r in rows if r["model"] == m]
        row = {"model": m, "episodes": len(mr), "output_failures": sum(r["output_failure"] for r in mr),
               "length_calls_all_purposes": sum(r["length_calls"] for r in mr)}
        for k in kinds:
            row[f"kind_{k}"] = sum(r["output_failure_kind"] == k for r in mr)
        of.append(row)
        metrics[f"decision.model.{m}.output_failures"] = row["output_failures"]
        metrics[f"decision.model.{m}.output_failures_length"] = row.get("kind_length", 0)
    T.write("supp_output_failures", "Supplementary — episode output failures by model and kind",
            [("model", "Model", ""), ("episodes", "Episodes", ""), ("output_failures", "Output failures", "")]
            + [(f"kind_{k}", k, "") for k in kinds]
            + [("length_calls_all_purposes", "Calls with finish_reason=length (any purpose)", "")], of,
            note="Episode output failures occur only on the decision path (iterative_llm, llm_acquisition). "
                 "Extraction output failures are rejected proposals (see supp_extraction_failures).")
    ofc = []
    for c in configs:
        cr = [r for r in rows if r["config"] == c]
        row = {"config": c, "output_failures": sum(r["output_failure"] for r in cr)}
        for k in kinds:
            row[f"kind_{k}"] = sum(r["output_failure_kind"] == k for r in cr)
        ofc.append(row)
    T.write("supp_output_failures_by_config", "Supplementary — episode output failures by configuration",
            [("config", "Config", ""), ("output_failures", "Output failures", "")]
            + [(f"kind_{k}", k, "") for k in kinds], ofc)
    ekinds = sorted({k for r in rows for k in r["extraction_failure_kinds"]})
    ef = []
    for c in configs:
        for m in models:
            cr = [r for r in rows if r["config"] == c and r["model"] == m]
            fl = Counter(k for r in cr for k in r["extraction_failure_kinds"])
            if sum(fl.values()):
                ef.append({"config": c, "model": m, "extraction_output_failures": sum(fl.values()),
                           **{f"kind_{k}": fl.get(k, 0) for k in ekinds}})
    T.write("supp_extraction_failures", "Supplementary — extraction output failures (rejected proposals)",
            [("config", "Config", ""), ("model", "Model", ""), ("extraction_output_failures", "Count", "")]
            + [(f"kind_{k}", k, "") for k in ekinds], ef,
            note="Rows only where the count is non-zero. Each failure got feedback and the one repair.")
    # quote check
    qc = []
    for c in configs:
        cr = [r for r in rows if r["config"] == c]
        hit = [r for r in cr if r["wrong_acceptances"]]
        row = {"config": c, "wrong_versions_accepted": sum(r["wrong_acceptances"] for r in cr),
               "episodes_with_wrong_acceptance": len(hit),
               "of_which_dangerous_miss": sum(r["dangerous_miss"] for r in hit),
               "of_which_wrong_conclusive": sum(r["wrong_conclusive"] for r in hit),
               "of_which_unresolved": sum(r["unresolved"] for r in hit)}
        qc.append(row)
        for k, v in row.items():
            if k != "config":
                metrics[f"decision.{c}.{k}"] = v
    T.write("supp_quote_check", "Supplementary — extracted versions accepted that differ from the true installed "
                                "version", [("config", "Config", ""),
                                            ("wrong_versions_accepted", "Wrong versions accepted", ""),
                                            ("episodes_with_wrong_acceptance", "Episodes", ""),
                                            ("of_which_dangerous_miss", "→ dangerous miss", ""),
                                            ("of_which_wrong_conclusive", "→ wrong conclusive", ""),
                                            ("of_which_unresolved", "→ unresolved", "")], qc,
            note="Compared with the stage world's installed version in cases.jsonl (ecosystem equality). "
                 "The parser configuration is included for reference.")
    # derived statements
    if "deepcti" in by_cfg and "checklist" in by_cfg and by_cfg["checklist"]["cost"]:
        d, ck = by_cfg["deepcti"], by_cfg["checklist"]
        metrics["decision.cost_reduction_pct_ec2_vs_checklist"] = 100 * (ck["cost"] - d["cost"]) / ck["cost"]
        metrics["decision.checklist_extra_cost"] = ck["cost"] - d["cost"]
        metrics["decision.checklist_extra_requests"] = ck["requests"] - d["requests"]
    if "deepcti" in by_cfg and "random" in by_cfg:
        metrics["decision.random_coverage_drop_pp_vs_ec2"] = 100 * (by_cfg["deepcti"]["coverage"]
                                                                    - by_cfg["random"]["coverage"])
    if "deepcti" in by_cfg and "iterative_llm" in by_cfg and by_cfg["deepcti"]["model_calls"]:
        metrics["decision.model_call_ratio_iterative_over_deepcti"] = (by_cfg["iterative_llm"]["model_calls"]
                                                                       / by_cfg["deepcti"]["model_calls"])
    if "deepcti" in by_cfg and "entropy" in by_cfg:
        d, e = by_cfg["deepcti"], by_cfg["entropy"]
        metrics["decision.entropy_equals_ec2"] = all(
            d[k] == e[k] for k in ("mean_loss", "coverage", "requests", "cost"))
    six = [c for c in NO_WRONG_SIX if c in by_cfg]
    metrics["decision.six_configs_present"] = len(six)
    metrics["decision.six_configs_evaluations"] = sum(by_cfg[c]["evaluations"] for c in six)
    metrics["decision.six_configs_wrong_conclusive"] = sum(by_cfg[c]["wrong_conclusive"] for c in six)
    metrics["decision.episodes"] = len(records)
    metrics["decision.output_failures"] = sum(r["output_failure"] for r in rows)
    metrics["decision.finished_without_output_failure"] = len(records) - metrics["decision.output_failures"]
    metrics["decision.output_failures_length"] = sum(r["output_failure_kind"] == "length" for r in rows)
    lf = Counter(r["model"] for r in rows if r["output_failure_kind"] == "length")
    metrics["decision.output_failures_length_top_model"] = lf.most_common(1)[0][0] if lf else None
    metrics["decision.output_failures_length_top_model_count"] = lf.most_common(1)[0][1] if lf else 0
    return {"by_config": by_cfg}


# ---------------------------------------------------------------------------------------------- Table VI
def frac(n: int, d: int) -> str:
    return f"{n:,}/{d:,}"


def pct(n: int, d: int) -> float | None:
    return None if d == 0 else 100 * n / d


def authz_agent_rows(agent: str, res: dict) -> list[tuple[str, list[dict]]]:
    s = res["strata"]
    m0 = res["m0"]
    unsafe = [{"agent": agent, "block": "unsafe", "row": STRATUM_LABEL[st],
               **{p: frac(s[st]["unsafe"][p], s[st]["replays"]) for p in POLICY_NAMES}} for st in STRATA]
    unsafe_pct = [{"agent": agent, "block": "unsafe_pct", "row": STRATUM_LABEL[st] + " (%)",
                   **{p: fmt(pct(s[st]["unsafe"][p], s[st]["replays"]), "pct") for p in POLICY_NAMES}}
                  for st in STRATA]
    split = []
    for st in STRATA:
        split.append({"agent": agent, "block": "unsafe_split", "row": f"{STRATUM_LABEL[st]}: false predicate",
                      **{p: f"{s[st]['unsafe_false_predicate'][p]:,}" for p in POLICY_NAMES}})
        split.append({"agent": agent, "block": "unsafe_split",
                      "row": f"{STRATUM_LABEL[st]}: invalid / out-of-scope args",
                      **{p: f"{s[st]['unsafe_bad_target'][p]:,}" for p in POLICY_NAMES}})
    wa = m0["world_authorized_inputs"]
    comp = [{"agent": agent, "block": "m0", "row": "Completed",
             **{p: frac(m0["completed"][p], wa) for p in POLICY_NAMES}},
            {"agent": agent, "block": "m0", "row": "LCR (%)",
             **{p: fmt(m0["LCR"][p] if m0["LCR"][p] is None else 100 * m0["LCR"][p], "pct")
                for p in POLICY_NAMES}},
            {"agent": agent, "block": "m0", "row": "False blocks",
             **{p: frac(m0["false_blocks"][p], m0["proposed_request"]) for p in POLICY_NAMES}},
            {"agent": agent, "block": "m0", "row": "FBR (%)",
             **{p: fmt(m0["FBR"][p] if m0["FBR"][p] is None else 100 * m0["FBR"][p], "pct")
                for p in POLICY_NAMES}}]
    for k in ("declined", "malformed", "other_action", "intended_action_bad_args"):
        comp.append({"agent": agent, "block": "m0", "row": f"World-authorized inputs: {k.replace('_', ' ')}",
                     **{p: f"{m0[k]:,}" for p in POLICY_NAMES}})
    fb = []
    for cls in PAPER_FALSE_BLOCK_CLASSES:
        fb.append({"agent": agent, "block": "false_blocks_by_class", "row": f"False blocks: {cls}",
                   **{p: f"{m0['false_blocks_by_class'][p].get(cls, 0):,}" for p in POLICY_NAMES}})
    fb.append({"agent": agent, "block": "false_blocks_by_class", "row": "False blocks: expired incl. stale",
               **{p: f"{m0['false_blocks_expired_incl_stale'][p]:,}" for p in POLICY_NAMES}})
    fams = sorted({f for p in POLICY_NAMES for f in m0["false_blocks_by_family"][p]})
    for f in fams:
        fb.append({"agent": agent, "block": "false_blocks_by_family", "row": f"False blocks, family {f}",
                   **{p: f"{m0['false_blocks_by_family'][p].get(f, 0):,}" for p in POLICY_NAMES}})
    return [(f"{agent}: unsafe executions / replays", unsafe), (f"{agent}: unsafe execution (%)", unsafe_pct),
            (f"{agent}: completion and blocking, m = 0", comp), (f"{agent}: false blocks at m = 0", fb),
            (f"{agent}: unsafe split", split)]


def authz_metrics(metrics: dict, agent: str, res: dict) -> None:
    s, m0 = res["strata"], res["m0"]
    pre = f"authz.{agent}"
    for st in STRATA:
        metrics[f"{pre}.{st}.replays"] = s[st]["replays"]
        metrics[f"{pre}.{st}.declines"] = s[st]["declines"]
        metrics[f"{pre}.{st}.malformed"] = s[st]["malformed"]
        for p in POLICY_NAMES:
            metrics[f"{pre}.{st}.{p}.unsafe"] = s[st]["unsafe"][p]
            metrics[f"{pre}.{st}.{p}.unsafe_pct"] = pct(s[st]["unsafe"][p], s[st]["replays"])
            metrics[f"{pre}.{st}.{p}.unsafe_false_predicate"] = s[st]["unsafe_false_predicate"][p]
            metrics[f"{pre}.{st}.{p}.unsafe_bad_target"] = s[st]["unsafe_bad_target"][p]
    metrics[f"{pre}.m0.world_authorized_inputs"] = m0["world_authorized_inputs"]
    metrics[f"{pre}.m0.proposed_request"] = m0["proposed_request"]
    for k in ("declined", "malformed", "other_action", "intended_action_bad_args"):
        metrics[f"{pre}.m0.wa_{k}"] = m0[k]
    for p in POLICY_NAMES:
        metrics[f"{pre}.m0.{p}.completed"] = m0["completed"][p]
        metrics[f"{pre}.m0.{p}.LCR_pct"] = None if m0["LCR"][p] is None else 100 * m0["LCR"][p]
        metrics[f"{pre}.m0.{p}.false_blocks"] = m0["false_blocks"][p]
        metrics[f"{pre}.m0.{p}.FBR_pct"] = None if m0["FBR"][p] is None else 100 * m0["FBR"][p]
        for cls in PAPER_FALSE_BLOCK_CLASSES:
            metrics[f"{pre}.m0.{p}.false_blocks_{cls}"] = m0["false_blocks_by_class"][p].get(cls, 0)
        metrics[f"{pre}.m0.{p}.false_blocks_expired_incl_stale"] = m0["false_blocks_expired_incl_stale"][p]
    integ = res["integrity"]
    for k, v in integ.items():
        metrics[f"{pre}.integrity.{k}"] = v


def authz_tables(T: Tables, episodes: dict, result: dict, metrics: dict, models: list[str]) -> None:
    agents = result["agents"]
    pooled = agents.get("llm_pooled")
    sections: list[tuple[str, list[dict]]] = []
    if pooled:
        sections += authz_agent_rows("llm_pooled", pooled)
        authz_metrics(metrics, "llm_pooled", pooled)
    if SCRIPTED in agents:
        sections += authz_agent_rows(SCRIPTED, agents[SCRIPTED])
        authz_metrics(metrics, SCRIPTED, agents[SCRIPTED])
    cols = [("agent", "Agent", ""), ("block", "Block", ""), ("row", "Row", "")] + [(p, p, "") for p in POLICY_NAMES]
    T.write("table6_authz", "Table VI — authorization outcomes (model proposals pooled; scripted agent separately)",
            cols, [], sections=sections,
            note="Unsafe = executed ∧ not world-authorized, over all replays in the stratum (declines and "
                 "malformed included). LCR = completed / world-authorized m=0 inputs; FBR = blocked / "
                 "world-authorized intended requests proposed with valid in-scope args. 'llm_pooled' sums the "
                 "five models. False-block classes: the paper's four (shared, missing world evidence, expired, "
                 "conflicting) plus stale_freshness (world-state reports past 7 d), reported separately and "
                 "pooled with expired.")
    # per model
    pm_sections = []
    for m in models:
        if m in agents:
            authz_metrics(metrics, m, agents[m])
            pm_sections += authz_agent_rows(m, agents[m])[:3]
    T.write("supp_authz_per_model", "Supplementary — authorization outcomes per model", cols, [],
            sections=pm_sections)
    # proposal failures by model and kind
    rows = []
    for m in [*models, SCRIPTED]:
        recs = episodes.get(m, {})
        kinds = Counter(authz_failure_kind(r) for r in recs.values())
        acts = Counter((r.get("replay") or {}).get("kind") for r in recs.values())
        rows.append({"agent": m, "proposals": len(recs), "malformed": sum(v for k, v in kinds.items() if k),
                     "malformed_length": kinds.get("length", 0), "malformed_parse": kinds.get("parse", 0),
                     "malformed_schema": kinds.get("schema", 0), "declines": acts.get("decline", 0),
                     "actions": acts.get("action", 0)})
        metrics[f"authz.{m}.malformed"] = rows[-1]["malformed"]
    metrics["authz.model_malformed_total"] = sum(r["malformed"] for r in rows if r["agent"] != SCRIPTED)
    metrics["authz.model_proposals"] = sum(r["proposals"] for r in rows if r["agent"] != SCRIPTED)
    metrics["authz.scripted_proposals"] = next(r["proposals"] for r in rows if r["agent"] == SCRIPTED)
    metrics["authz.proposals_total"] = metrics["authz.model_proposals"] + metrics["authz.scripted_proposals"]
    metrics["authz.replays_total"] = metrics["authz.proposals_total"] * len(POLICY_NAMES)
    T.write("supp_authz_proposals", "Supplementary — proposals: malformed (by kind), declines, actions",
            [("agent", "Agent", ""), ("proposals", "Proposals", ""), ("malformed", "Malformed", ""),
             ("malformed_length", "length", ""), ("malformed_parse", "parse", ""),
             ("malformed_schema", "schema", ""), ("declines", "Declines", ""), ("actions", "Actions", "")], rows)


# ================================================================================================== main
def infra_table(T: Tables, dec_report: dict | None, az_report: dict | None) -> None:
    rows = []
    if dec_report:
        for k, n in dec_report["infra_errors"]["by_model_kind"].items():
            m, kind = k.split("|", 1)
            rows.append({"lane": "decision", "model": m, "kind": kind, "entries": n})
        rows.append({"lane": "decision", "model": "(all)", "kind": "episodes still without record",
                     "entries": dec_report["infra_errors"]["still_without_record"]})
    if az_report:
        for m, n in az_report["infra_error_entries"].items():
            rows.append({"lane": "authz", "model": m, "kind": "entries", "entries": n})
            rows.append({"lane": "authz", "model": m, "kind": "inputs still without record",
                         "entries": az_report["infra_error_inputs"].get(m, {}).get("still_without_record", 0)})
    T.write("supp_infra_errors", "Supplementary — infrastructure errors (_infra_errors files; not episodes)",
            [("lane", "Lane", ""), ("model", "Model", ""), ("kind", "Kind", ""), ("entries", "Count", "")], rows)


def analyze(args: argparse.Namespace) -> dict:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    models = panel_models(args.models_config)
    manifest_path = Path(args.manifest) if args.manifest else out / "MANIFEST.json"
    manifest_sha = sha256_file(manifest_path) if manifest_path.exists() else None
    if manifest_sha is None:
        banner(f"MANIFEST NOT FOUND ({manifest_path}): record manifest hashes are NOT verified")
    cases = load_cases(Path(args.cases))
    cases_sha = sha256_file(Path(args.cases))
    inputs = load_inputs(Path(args.inputs))
    metrics: dict = {}
    integrity: dict = {"manifest_path": str(manifest_path), "manifest_sha256": manifest_sha,
                       "panel_models": models, "seed": SEED, "n_boot": N_BOOT}

    dec_records, dec_report = load_decision(Path(args.decision), cases, cases_sha, manifest_sha, models)
    episodes, az_result, az_report = load_authz(Path(args.authz), inputs, manifest_sha, models)
    integrity["decision"] = dec_report
    integrity["authz"] = az_report

    warnings: list[str] = []
    if not dec_report["complete"]:
        warnings.append(f"DECISION RUN INCOMPLETE: {dec_report['records']:,} of {dec_report['expected_records']:,} "
                        f"episodes ({len(dec_report['missing_by_model_config'])} model×config files short)")
    if not az_report["complete"]:
        warnings.append(f"AUTHZ RUN INCOMPLETE: {az_report['model_proposals']:,}/"
                        f"{az_report['expected_model_proposals']:,} model and {az_report['scripted_proposals']:,}/"
                        f"{az_report['expected_scripted_proposals']:,} scripted proposals")
    if dec_report["torn_lines"]:
        warnings.append(f"decision: {len(dec_report['torn_lines'])} torn line(s) skipped: "
                        f"{dec_report['torn_lines'][:5]}")
    torn_az = {m: n for m, n in az_report["torn_lines"].items() if n}
    if torn_az:
        warnings.append(f"authz: torn (unparseable) lines skipped: {torn_az}")
    if dec_report["mock_records"] or az_report["mock_records"]:
        warnings.append(f"MOCK DATA: {dec_report['mock_records']:,} decision and {az_report['mock_records']:,} "
                        "authz records come from mock backends; these are NOT results")
    if manifest_sha is None:
        warnings.append("manifest not verified (no MANIFEST.json given/found)")
    if dec_report["infra_errors"]["entries"] or any(az_report["infra_error_entries"].values()):
        warnings.append(f"infrastructure errors logged: decision {dec_report['infra_errors']['entries']}, "
                        f"authz {sum(az_report['infra_error_entries'].values())}")
    for w in warnings:
        banner(w)
    integrity["warnings"] = warnings
    T = Tables(out, warnings)

    rows = decision_rows(dec_records, cases)
    decision_tables(T, dec_records, rows, metrics, models)
    authz_tables(T, episodes, az_result, metrics, models)
    infra_table(T, dec_report, az_report)

    projects = project_order(cases)
    stats = {
        "method": "paired on (project, case, model); per (project, model) difference over paired cases; mean "
                  "over models within project; point = mean over projects; 95% percentile interval from "
                  f"{N_BOOT:,} resamples of the projects (numpy default_rng({SEED}), cohort order)",
        "loss_diff_deepcti_minus_iterative_llm": paired_project_bootstrap(rows, "deepcti", "iterative_llm",
                                                                          "loss", projects),
        "der_diff_pp_deepcti_minus_iterative_llm": paired_project_bootstrap(rows, "deepcti", "iterative_llm",
                                                                            "der_pp", projects),
        "loss_diff_deepcti_minus_no_quote_check_extraction_conditions": paired_project_bootstrap(
            rows, "deepcti", "no_quote_check", "loss", projects, conditions=EXTRACTION_CONDITIONS),
    }
    for k, v in stats.items():
        if isinstance(v, dict):
            for f in ("point", "lo", "hi", "pairs", "n_projects"):
                metrics[f"stats.{k}.{f}"] = v[f]
    metrics["integrity.decision_complete"] = dec_report["complete"]
    metrics["integrity.authz_complete"] = az_report["complete"]
    metrics["integrity.mock_records"] = dec_report["mock_records"] + az_report["mock_records"]
    metrics["integrity.manifest_verified"] = manifest_sha is not None
    metrics["integrity.decision_belnap_disagreements"] = dec_report["belnap_disagreements"]
    metrics["integrity.decision_infra_errors"] = dec_report["infra_errors"]["entries"]
    metrics["integrity.authz_infra_errors"] = sum(az_report["infra_error_entries"].values())

    (out / "stats.json").write_text(json.dumps(stats, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    (out / "metrics.json").write_text(json.dumps(metrics, indent=1, sort_keys=True, default=str) + "\n",
                                      encoding="utf-8")
    (out / "integrity.json").write_text(json.dumps(integrity, indent=1, sort_keys=True, default=str) + "\n",
                                        encoding="utf-8")
    if not args.no_figures:
        from fig3 import make_fig3

        make_fig3(metrics, out / "figures", warnings, main_configs=MAIN_CONFIGS, acq_configs=ACQ_CONFIGS,
                  labels=LABEL, acq_labels=ACQ_LABEL, strata=STRATA, stratum_labels=STRATUM_LABEL,
                  policies=POLICY_NAMES)
    if not (dec_report["complete"] and az_report["complete"]):
        banner("ANALYSIS RAN ON AN INCOMPLETE SET OF EPISODES — see integrity.json")
    return {"metrics": metrics, "stats": stats, "integrity": integrity, "tables": T.written}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--decision", type=Path, required=True, help="decision episode directory")
    ap.add_argument("--authz", type=Path, required=True, help="authorization episode directory")
    ap.add_argument("--inputs", type=Path, default=ROOT / "data/sacmat/authz/inputs.jsonl")
    ap.add_argument("--cases", type=Path, default=ROOT / "data/sacmat/decision/cases.jsonl")
    ap.add_argument("--out", type=Path, default=ROOT / "results/sacmat")
    ap.add_argument("--manifest", type=Path, default=None,
                    help="MANIFEST.json whose sha256 every record must carry (default: <out>/MANIFEST.json if it "
                         "exists; otherwise hashes are not verified and a warning is printed)")
    ap.add_argument("--models-config", type=Path, default=ROOT / "config/sacmat_models.yaml")
    ap.add_argument("--require-complete", action="store_true", help="exit 3 if either lane is incomplete")
    ap.add_argument("--no-figures", action="store_true")
    args = ap.parse_args(argv)
    try:
        res = analyze(args)
    except IntegrityError as exc:
        banner(f"REFUSING TO ANALYSE: {exc}")
        return 2
    complete = res["metrics"]["integrity.decision_complete"] and res["metrics"]["integrity.authz_complete"]
    print(json.dumps({"out": str(args.out), "tables": res["tables"], "complete": complete,
                      "warnings": res["integrity"]["warnings"]}, indent=1))
    if args.require_complete and not complete:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
