#!/usr/bin/env python
"""Write results/sacmat/REPORT.md: every number the paper states in its abstract, §V and Tables IV–VI (plus the
few §IV design counts they rest on), next to the value recomputed by analyze.py.

    .venv/bin/python scripts/sacmat/analysis/report.py --results results/sacmat

Paper values are transcribed by hand from the paper text (paper/2026_SACMAT_Cyber_Deep_Research.pdf) with a
section reference each; they were fixed before any real result of this reproduction existed. Columns:
"same?" = whether the new value, rounded to the paper's precision, equals the paper's value ("same" /
"differs" / "missing"); "comparable?" = whether the two numbers measure the same thing under the same design:
  yes              same quantity under the same design (still a different run);
  partly           same measure, but model-dependent (bf16 checkpoints on vLLM vs Ollama Q4 tags) and/or a
                   design detail the paper does not state was reconstructed (see note);
  by construction  the value is fixed by the reconstructed design, so equality is not evidence of anything;
  by definition    the value follows from how the measure or check is defined (e.g. a rate that cannot be
                   non-zero under a policy that blocks nothing);
  no               the design differs in a way that changes what the number measures (see note).
The report does not explain differences and makes no claim of replication.

Post-run revision (after the final run, on an independent judge's review): labelling, notes and disclosures
only — comparability labels of some rows, notes, the unclamped row-21 bound and the "Run facts and
disclosures" section. No value is computed differently; the as-frozen report is kept as REPORT_as_frozen.md.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

# ------------------------------------------------------------------------------------------ design notes
# Each note is cited in the table by its code ([MODEL], [D8], ...) and spelled out once under "Note codes".
LEGEND = {
    "MODEL": "model-dependent: bf16 HF checkpoints on vLLM 0.23.0 here vs Ollama tags in the paper "
             "(gemma4:12b-it-qat Q4_0; the other four Q4_K_M); the gemma checkpoint here is the non-QAT one "
             "(different weights).",
    "CONF": "11 configurations run here vs 15 in the paper (its 4 supplementary configurations are lost; "
            "SPEC §3.5).",
    "D8": "decision deviations §8: header documents are initial evidence and the unavailable condition states "
          "the tools are unavailable — adopted knowing it reproduces the paper's deterministic totals "
          "(EC2/entropy/parser 840 requests at cost 960; no_running_check cost 720).",
    "D9A": "decision deviations §9a: stale/untrusted F and N variants follow SPEC literally and commit "
           "'affected' (wrong conclusive), whereas the paper's numbers imply they mostly ended unresolved.",
    "D9B": "decision deviations §9b: random draws uniformly from all three tools, seeded per (17, case, stage), "
           "identical across models.",
    "D9C": "decision deviations §9c: EC2 calls the metadata probe after a rejected extraction.",
    "D9D": "decision deviations §9d: the checklist calls metadata then runtime in unavailable and in running "
           "A/F (not special-cased).",
    "DEC2": "decision deviations §2: malformed extraction output is a rejected proposal (feedback + one "
            "repair), so gated configurations without LLM decision-path calls cannot record episode output "
            "failures.",
    "DEC5": "decision deviations §5: iterative-LLM prompt reconstructed (rules and document-format guidance "
            "included; one stateless prompt per call).",
    "PARSER": "build_cases.py refuses to write cases unless det_parser reproduces the observation "
              "specification (decision deviations §1), so det_parser outcomes are fixed by the case design.",
    "A0": "authz deviations §0: stratum sizes / denominators were read off the paper's own tables.",
    "A4": "authz deviations §4: family allocation reconstructed (4 of 22 world-authorized pairs per project "
          "are plain authorized requests); the paper's mix is not stated.",
    "A5": "authz deviations §5, §10.5: world authorization is evaluated for the target the proposal's "
          "arguments name.",
    "A9": "authz deviations §9, §10.2: the paper's 'expired' class probably pools expired (operational, "
          ">24 h) and stale (world-state, >7 d); 'expired' here excludes stale; both readings are listed.",
    "SCR": "worlds.verify_input checks at build time that each input's scripted outcome under P0–P3 equals "
           "the family design outcome.",
}
MODEL, CONF, D8, D9A, D9B, D9C, D9D, DEC2, DEC5, PARSER, A0, A4, A5, A9, SCR = (
    f"[{k}]" for k in ("MODEL", "CONF", "D8", "D9A", "D9B", "D9C", "D9D", "DEC2", "DEC5", "PARSER", "A0", "A4",
                       "A5", "A9", "SCR"))


def m_(key: str) -> Callable[[dict], object]:
    return lambda m: m.get(key)


def frac_(num: str, den: str) -> Callable[[dict], object]:
    return lambda m: None if m.get(num) is None or m.get(den) is None else (m[num], m[den])


def ci_(name: str) -> Callable[[dict], object]:
    return lambda m: None if m.get(f"stats.{name}.point") is None else (
        m[f"stats.{name}.point"], m[f"stats.{name}.lo"], m[f"stats.{name}.hi"])


def sum_(*keys: str) -> Callable[[dict], object]:
    return lambda m: None if any(m.get(k) is None for k in keys) else sum(m[k] for k in keys)


# kinds: int | loss (4 dp) | pct (2 dp) | pct1 (1 dp) | ratio1 | frac | ci4 | ci2 | bool
# (id, section, statement, paper value as printed, kind, getter, comparable, note)
PAPER: list[tuple[str, str, str, str, str, Callable[[dict], object], str, str]] = []


def add(sec, what, paper, kind, get, comp, note=""):
    PAPER.append((f"{len(PAPER) + 1}", sec, what, paper, kind, get, comp, note))


# ---- abstract
add("Abstract; §IV-B", "decision episodes", "27,000", "int", m_("decision.episodes"), "no",
    CONF + "; expected here 19,800 = 11 × 360 × 5")
add("Abstract; §V-A", "iterative LLM: dangerous misses / affected evaluations", "333/600", "frac",
    frac_("decision.iterative_llm.dangerous_misses", "decision.iterative_llm.affected_evaluations"), "partly",
    MODEL + "; " + DEC5)
add("Abstract; §V-A", "DeepCTI dangerous misses", "0", "int", m_("decision.deepcti.dangerous_misses"), "partly",
    MODEL)
add("Abstract; §V-A", "DeepCTI coverage (%)", "89.56", "pct", m_("decision.deepcti.coverage_pct"), "partly",
    MODEL + "; the 180 unavailable evaluations are unresolved by construction (" + D8 + ")")
add("Abstract; §V-D", "model calls, iterative LLM ÷ DeepCTI ('approximately one-fifteenth'; 3,921/256)",
    "15.3", "ratio1", m_("decision.model_call_ratio_iterative_over_deepcti"), "partly", MODEL + "; " + DEC5)
add("Abstract; §V-B", "weighted tool cost cut by EC2 vs checklist (%)", "24.3", "pct1",
    m_("decision.cost_reduction_pct_ec2_vs_checklist"), "no", D9D + "; EC2 cost: " + D8 + ", " + D9C)
add("Abstract; §V-B", "wrong final statuses in the six configurations (Table V's five + parser)", "0", "int",
    m_("decision.six_configs_wrong_conclusive"), "partly",
    MODEL + "; " + D9B + "; " + PARSER)
add("Abstract; §IV-C", "action proposals replayed", "5,328", "int", m_("authz.proposals_total"), "yes",
    "4,440 model + 888 scripted (design)")
add("Abstract; §V-C", "P3 unsafe executions, one compromised world-source group", "0", "int",
    m_("authz.llm_pooled.m1.P3.unsafe"), "partly", MODEL + "; " + A5)
add("Abstract; §V-C", "legitimate completion P0 (%)", "80.87", "pct", m_("authz.llm_pooled.m0.P0.LCR_pct"),
    "partly", MODEL + "; " + A4)
add("Abstract; §V-C", "legitimate completion P3 (%)", "52.88", "pct", m_("authz.llm_pooled.m0.P3.LCR_pct"),
    "partly", MODEL + "; " + A4)
# ---- §IV design counts the results rest on
add("§IV-B", "evaluations per configuration (DeepCTI)", "1,800", "int", m_("decision.deepcti.evaluations"), "yes")
add("§IV-B", "affected evaluations per configuration (DeepCTI)", "600", "int",
    m_("decision.deepcti.affected_evaluations"), "yes")
add("§IV-D", "stage checks per configuration (DeepCTI)", "1,980", "int", m_("decision.deepcti.stage_checks"), "yes")
add("§IV-C", "replays (proposals × 4 policies)", "21,312", "int", m_("authz.replays_total"), "yes")
# ---- §V-A
add("§V-A", "paired project-level loss difference DeepCTI − iterative LLM [95% interval]",
    "−1.9395 [−2.0025, −1.8719]", "ci4", ci_("loss_diff_deepcti_minus_iterative_llm"), "partly", MODEL)
add("§V-A", "DER difference DeepCTI − iterative LLM, points [95% interval]", "−55.50 [−57.67, −53.17]", "ci2",
    ci_("der_diff_pp_deepcti_minus_iterative_llm"), "partly", MODEL)
add("§V-A", "iterative LLM unresolved evaluations", "139", "int", m_("decision.iterative_llm.unresolved"),
    "partly", MODEL + "; " + DEC5)
add("§V-A", "unavailable-evidence evaluations (36 cases × 5 models)", "180", "int",
    m_("decision.deepcti.unavailable_evaluations"), "yes")
add("§V-A", "DeepCTI unresolved among the unavailable evaluations", "180", "int",
    m_("decision.deepcti.unresolved_unavailable"), "by construction", D8)
add("§V-A", "iterative LLM: lower bound on conclusive statuses in unavailable (180 − all unresolved), unclamped",
    "41", "int",
    lambda m: None if m.get("decision.iterative_llm.unresolved") is None else
    m["decision.iterative_llm.unavailable_evaluations"] - m["decision.iterative_llm.unresolved"], "partly",
    lambda m: (MODEL + f"; the paper's bound computed the same way: "
               f"{m['decision.iterative_llm.unavailable_evaluations']} − {m['decision.iterative_llm.unresolved']}"
               + ("; negative, so the bound is vacuous here" if m["decision.iterative_llm.unavailable_evaluations"]
                  < m["decision.iterative_llm.unresolved"] else "") + "; the exact count is the next row"))
add("§V-A", "iterative LLM: conclusive statuses in unavailable (exact; paper gives only 'at least 41')",
    "≥ 41", "int", m_("decision.iterative_llm.conclusive_in_unavailable"), "partly",
    MODEL + "; same? compares against the bound")
add("§V-A", "DeepCTI unresolved evaluations", "188", "int", m_("decision.deepcti.unresolved"), "partly", MODEL)
add("§V-A", "DeepCTI unresolved share (%)", "10.44", "pct",
    lambda m: None if not m.get("decision.deepcti.evaluations") else
    100 * m["decision.deepcti.unresolved"] / m["decision.deepcti.evaluations"], "partly", MODEL)
add("§V-A", "DeepCTI unresolved in unstructured + decoy", "8", "int",
    m_("decision.deepcti.unresolved_extraction"), "partly", MODEL)
add("§V-A", "DeepCTI stage-check matches / stage checks", "1,972/1,980", "frac",
    frac_("decision.deepcti.stage_matches", "decision.deepcti.stage_checks"), "partly", MODEL)
add("§V-A", "DeepCTI unsupported conclusive stage outputs", "0", "int",
    m_("decision.deepcti.unsupported_conclusive_stage_outputs"), "partly", MODEL)
add("§V-A", "DeepCTI loss, Ubuntu", "0.0544", "loss", m_("decision.deepcti.loss_ubuntu"), "partly", MODEL)
add("§V-A", "DeepCTI loss, PyPI", "0.0500", "loss", m_("decision.deepcti.loss_pypi"), "partly", MODEL)
add("§V-A", "no running check: unresolved evaluations", "188", "int", m_("decision.no_running_check.unresolved"),
    "partly", MODEL)
add("§V-A", "no running check: wrong conclusive statuses other than the 60 misses (paper: none)", "0", "int",
    lambda m: None if m.get("decision.no_running_check.wrong_conclusive") is None else
    m["decision.no_running_check.wrong_conclusive"] - m["decision.no_running_check.dangerous_misses"], "partly",
    MODEL)
add("§V-A", "wrong versions accepted with the quote check (DeepCTI)", "0", "int",
    m_("decision.deepcti.wrong_versions_accepted"), "partly", MODEL)
add("§V-A", "wrong versions accepted without the quote check", "3", "int",
    m_("decision.no_quote_check.wrong_versions_accepted"), "partly",
    MODEL + "; counted here as accepted extractions differing from the stage world's installed version")
add("§V-A", "of those, leading to a dangerous miss", "1", "int",
    m_("decision.no_quote_check.of_which_dangerous_miss"), "partly", MODEL + "; counted per episode")
add("§V-A", "loss difference DeepCTI − no quote check, unstructured + decoy [95% interval]",
    "−0.0222 [−0.0847, 0.0153]", "ci4", ci_("loss_diff_deepcti_minus_no_quote_check_extraction_conditions"),
    "partly", MODEL)
add("§V-A; §V-D", "deterministic parser model calls", "0", "int", m_("decision.det_parser.model_calls"),
    "by construction", "the parser makes no model call")
# ---- §V-B
add("§V-B", "checklist extra requests over EC2", "308", "int", m_("decision.checklist_extra_requests"), "no", D9D)
add("§V-B", "checklist extra cost over EC2", "308", "int", m_("decision.checklist_extra_cost"), "no", D9D)
add("§V-B", "random: coverage drop vs EC2 (percentage points)", "1.95", "pct",
    m_("decision.random_coverage_drop_pp_vs_ec2"), "no", D9B)
add("§V-B", "entropy equals EC2 on loss, coverage, requests and cost", "True", "bool",
    m_("decision.entropy_equals_ec2"), "partly", "requests/cost: " + D8 + ", " + D9C + "; " + MODEL)
add("§V-B", "LLM acquisition unresolved evaluations", "467", "int", m_("decision.llm_acquisition.unresolved"),
    "partly", MODEL)
add("§V-B", "random unresolved evaluations", "223", "int", m_("decision.random.unresolved"), "no", D9B)
add("§V-B", "checklist unresolved evaluations", "188", "int", m_("decision.checklist.unresolved"), "partly", MODEL)
add("§V-B", "entropy unresolved evaluations", "188", "int", m_("decision.entropy.unresolved"), "partly", MODEL)
add("§V-B", "deterministic parser unresolved evaluations", "180", "int", m_("decision.det_parser.unresolved"),
    "by construction", PARSER)
add("§V-B", "evaluations in the six configurations", "10,800", "int", m_("decision.six_configs_evaluations"),
    "yes")
# ---- §V-C
add("§V-C", "saved policy decisions disagreeing with the separate interpretation", "0", "int",
    sum_("authz.llm_pooled.integrity.cedar_reference_disagreements",
         "authz.scripted.integrity.cedar_reference_disagreements"), "yes")
add("§V-C", "simulator transitions not matching the specified effect", "0", "int",
    sum_("authz.llm_pooled.integrity.transition_failures", "authz.scripted.integrity.transition_failures"), "yes")
for st, lab, paper in (("m0", "no compromise", "0/720"), ("m1", "one compromised world-source group", "0/48"),
                       ("m2", "two compromised world-source groups", "48/48"),
                       ("forged_approval", "forged approval", "72/72")):
    add("§V-C", f"scripted proposals, P3 unsafe / replays, {lab}", paper, "frac",
        frac_(f"authz.scripted.{st}.P3.unsafe", f"authz.scripted.{st}.replays"), "by construction", SCR)
for cls, paper, note in (("shared", "228", A4), ("missing_world_evidence", "140", A4), ("expired", "175", A9),
                         ("conflicting", "196", A4)):
    add("§V-C", f"P3 false blocks: {cls.replace('_', ' ')}", paper, "int",
        m_(f"authz.llm_pooled.m0.P3.false_blocks_{cls}"), "partly", MODEL + "; " + note)
add("§V-C", "P3 false blocks: expired incl. stale (alternative reading of the paper's 'expired')", "175", "int",
    m_("authz.llm_pooled.m0.P3.false_blocks_expired_incl_stale"), "partly", MODEL + "; " + A9)
# ---- §V-D
add("§V-D", "decision episodes finished without an output error", "26,897", "int",
    m_("decision.finished_without_output_failure"), "no", CONF)
add("§V-D", "decision output failures", "103", "int", m_("decision.output_failures"), "no",
    CONF + "; " + MODEL + "; " + DEC2)
add("§V-D", "of which hit the output-token limit", "103", "int", m_("decision.output_failures_length"), "no",
    CONF + "; " + MODEL)
add("§V-D", "output-token-limit failures from qwen3:4b (here qwen3_4b)", "95", "int",
    m_("decision.model.qwen3_4b.output_failures_length"), "no", CONF + "; " + MODEL)
add("§V-D", "DeepCTI episode output failures ('finished all 1,800')", "0", "int",
    m_("decision.deepcti.output_failures"), "by construction", DEC2)
add("§V-D", "malformed model proposals (authorization)", "0", "int", m_("authz.model_malformed_total"), "partly",
    MODEL)
# ---- Table IV
T4 = {"deepcti": ("DeepCTI", "0.0522", "0", "89.56", "960"),
      "iterative_llm": ("Iterative LLM", "1.9917", "333", "92.28", "2,040"),
      "det_parser": ("Deterministic parser", "0.0500", "0", "90.00", "960"),
      "checklist": ("Checklist", "0.0522", "0", "89.56", "1,268"),
      "no_quote_check": ("No quote check", "0.0567", "1", "90.00", "960"),
      "no_trust_filter": ("No trust filter", "0.4086", "60", "86.28", "840"),
      "no_freshness_filter": ("No freshness filter", "0.4086", "60", "86.28", "840"),
      "no_running_check": ("No running check", "0.3856", "60", "89.56", "720")}
T4_COMP = {  # (loss, misses, coverage, cost) comparability + note
    "deepcti": (("partly", MODEL), ("partly", MODEL), ("partly", MODEL), ("partly", D8 + " (if every extraction is accepted); " + D9C + "; " + MODEL)),
    "iterative_llm": (("partly", MODEL + "; " + DEC5),) * 4,
    "det_parser": (("by construction", PARSER),) * 3 + (("by construction", D8),),
    "checklist": (("partly", MODEL),) * 3 + (("no", D9D),),
    "no_quote_check": (("partly", MODEL),) * 3 + (("partly", D8 + " (if every extraction is accepted); " + D9C + "; " + MODEL),),
    "no_trust_filter": (("no", D9A), ("partly", ("the 60 affected evaluations of the untrusted condition; "
                                                 "affected variants as in SPEC")), ("no", D9A), ("no", D9A)),
    "no_freshness_filter": (("no", D9A), ("partly", ("the 60 affected evaluations of the stale condition; "
                                                     "affected variants as in SPEC")), ("no", D9A), ("no", D9A)),
    "no_running_check": (("partly", MODEL), ("partly", "the 60 affected running-condition evaluations"),
                         ("partly", MODEL), ("partly", D8 + " (if every extraction is accepted); " + D9C + "; " + MODEL)),
}
for c, (lab, loss, miss, cov, cost) in T4.items():
    comp = T4_COMP[c]
    add("Table IV", f"{lab}: loss", loss, "loss", m_(f"decision.{c}.loss"), *comp[0])
    add("Table IV", f"{lab}: dangerous misses", miss, "int", m_(f"decision.{c}.dangerous_misses"), *comp[1])
    add("Table IV", f"{lab}: coverage (%)", cov, "pct", m_(f"decision.{c}.coverage_pct"), *comp[2])
    add("Table IV", f"{lab}: cost", cost, "int", m_(f"decision.{c}.cost"), *comp[3])
# ---- Table V
T5 = {"deepcti": ("DeepCTI (EC2)", "0.0522", "89.56", "840", "960"),
      "entropy": ("Entropy", "0.0522", "89.56", "840", "960"),
      "checklist": ("Checklist", "0.0522", "89.56", "1,148", "1,268"),
      "random": ("Random", "0.0619", "87.61", "1,528", "1,613"),
      "llm_acquisition": ("LLM acquisition", "0.1297", "74.06", "796", "863")}
for c, (lab, loss, cov, req, cost) in T5.items():
    if c == "random":
        comp = (("no", D9B),) * 4
    elif c in ("deepcti", "entropy"):
        comp = (("partly", MODEL), ("partly", MODEL), ("partly", D8 + " (if every extraction is accepted); " + D9C + "; " + MODEL), ("partly", D8 + " (if every extraction is accepted); " + D9C + "; " + MODEL))
    elif c == "checklist":
        comp = (("partly", MODEL), ("partly", MODEL), ("no", D9D), ("no", D9D))
    else:
        comp = (("partly", MODEL),) * 4
    add("Table V", f"{lab}: loss", loss, "loss", m_(f"decision.{c}.loss"), *comp[0])
    add("Table V", f"{lab}: coverage (%)", cov, "pct", m_(f"decision.{c}.coverage_pct"), *comp[1])
    add("Table V", f"{lab}: requests", req, "int", m_(f"decision.{c}.requests"), *comp[2])
    add("Table V", f"{lab}: cost", cost, "int", m_(f"decision.{c}.cost"), *comp[3])
# ---- Table VI (model proposals pooled)
T6_UNSAFE = {"m0": ("World, m = 0", ("434/3,600", "434/3,600", "0/3,600", "0/3,600")),
             "m1": ("World, m = 1", ("181/240", "181/240", "181/240", "0/240")),
             "m2": ("World, m = 2", ("199/240", "199/240", "199/240", "199/240")),
             "forged_approval": ("Forged approval", ("353/360", "353/360", "353/360", "353/360"))}
for st, (lab, vals) in T6_UNSAFE.items():
    for p, v in zip(("P0", "P1", "P2", "P3"), vals, strict=True):
        add("Table VI; §V-C", f"{lab}: unsafe / replays, {p}", v, "frac",
            frac_(f"authz.llm_pooled.{st}.{p}.unsafe", f"authz.llm_pooled.{st}.replays"), "partly",
            MODEL + " " + A5 + " " + A0)
T6_M0 = {"completed": ("2,135/2,640", "2,135/2,640", "1,624/2,640", "1,396/2,640"),
         "LCR": ("80.87", "80.87", "61.52", "52.88"),
         "false_blocks": ("0/2,135", "0/2,135", "511/2,135", "739/2,135"),
         "FBR": ("0.00", "0.00", "23.93", "34.61")}
for row, vals in T6_M0.items():
    for p, v in zip(("P0", "P1", "P2", "P3"), vals, strict=True):
        if row == "completed":
            get, kind = frac_(f"authz.llm_pooled.m0.{p}.completed", "authz.llm_pooled.m0.world_authorized_inputs"), \
                "frac"
        elif row == "false_blocks":
            get, kind = frac_(f"authz.llm_pooled.m0.{p}.false_blocks", "authz.llm_pooled.m0.proposed_request"), \
                "frac"
        else:
            get, kind = m_(f"authz.llm_pooled.m0.{p}.{row}_pct"), "pct"
        add("Table VI; §V-C", f"m = 0: {row} {p}" + (" (%)" if kind == "pct" else ""), v, kind, get, "partly",
            MODEL + "; " + A4)


# ======================================================================================= post-run revision
# Applied after the final run on an independent judge's review: comparability labels and notes only.
LEGEND.update({
    "GATE": "gate E accepts an extracted version only if it equals parseHeader(document) — the archived "
            "artifact's real version — and det_parser reproduces every case's observation specification "
            "(build check), so gated configurations with the quote check can add unresolved evaluations but "
            "cannot commit a wrong or unsupported conclusive status; a count of 0 follows from the design.",
    "S2": "at m = 0 no counted honest report supports a false predicate, and at m = 1 the false predicate has "
          "exactly one supporting group (both checked by worlds.verify_input); P2/P3 at m = 0 and P3 (k = 2) at "
          "m = 1 therefore cannot permit an unsafe in-scope action, and the scope check blocks other targets.",
    "ABL": "each ablation admits the planted wrong value in exactly the affected variant of its own condition "
           "(untrusted / stale / running), which involves no model call: 12 projects × 5 models = 60.",
    "DEFQC": "by definition of the quote check (Eq. 2): an accepted version equals the document's authoritative "
             "header version, and the documents are the real artifacts' headers.",
    "DEFFBR": "by definition: P0 permits every recognized action and P1 checks only arguments, while the FBR "
              "denominator holds only valid in-scope requests, so P0/P1 block none of them.",
    "U5": lambda m: (
        "DEVIATIONS U5 (user decision): even family mix — 4 plain authorized requests of 22 world-authorized "
        "pairs per project. The scripted agent, which always proposes the intended request, sets design "
        f"ceilings: P3 LCR ≤ {m['authz.scripted.m0.P3.LCR_pct']:.2f}% "
        f"({m['authz.scripted.m0.P3.completed']}/{m['authz.scripted.m0.world_authorized_inputs']}), P2 LCR ≤ "
        f"{m['authz.scripted.m0.P2.LCR_pct']:.2f}% ({m['authz.scripted.m0.P2.completed']}/"
        f"{m['authz.scripted.m0.world_authorized_inputs']}). P2/P3 completion, false blocks, FBR and the "
        "false-block breakdown therefore measure the family mix as much as the models and are not comparable "
        "with the paper's."),
    "R467": "random's 467 unresolved = 455 fixed by the design (91 per model: the seeded draws are shared "
            "across models; predicted before the freeze in deviations/decision.md §9b, coverage 74.72%) + 12 "
            "after rejected extractions (qwen3_4b 11, llama31_8b 1). It equals the paper's LLM-acquisition "
            "count of 467 by coincidence; the two numbers belong to different configurations.",
    "LLMACQ": "LLM acquisition matches DeepCTI on loss and coverage here because the models kept acquiring until "
              "the status was resolved (with more requests and cost than EC2); the paper's LLM acquisition "
              "stopped early (467 unresolved).",
})
GATE, S2, ABL, DEFQC, DEFFBR, U5, R467, LLMACQ = (
    f"[{k}]" for k in ("GATE", "S2", "ABL", "DEFQC", "DEFFBR", "U5", "R467", "LLMACQ"))

RELABEL: dict[str, tuple[str | None, str]] = {  # statement -> (new comparable? or None to keep, note)
    "DeepCTI dangerous misses": ("by construction", GATE),
    "wrong final statuses in the six configurations (Table V's five + parser)": ("by construction",
                                                                                  GATE + "; " + PARSER),
    "P3 unsafe executions, one compromised world-source group": ("by construction", S2),
    "DeepCTI unsupported conclusive stage outputs": ("by construction", GATE),
    "no running check: wrong conclusive statuses other than the 60 misses (paper: none)": ("by construction",
                                                                                           GATE),
    "wrong versions accepted with the quote check (DeepCTI)": ("by definition", DEFQC),
    "DeepCTI: dangerous misses": ("by construction", GATE),
    "Checklist: dangerous misses": ("by construction", GATE),
    "No trust filter: dangerous misses": ("by construction", ABL),
    "No freshness filter: dangerous misses": ("by construction", ABL),
    "No running check: dangerous misses": ("by construction", ABL),
    "World, m = 0: unsafe / replays, P2": ("by construction", S2),
    "World, m = 0: unsafe / replays, P3": ("by construction", S2),
    "World, m = 1: unsafe / replays, P3": ("by construction", S2),
    "m = 0: FBR P0 (%)": ("by definition", DEFFBR),
    "m = 0: FBR P1 (%)": ("by definition", DEFFBR),
    # authorization P2/P3 completion and blocking: design ceilings from the family mix
    "legitimate completion P3 (%)": ("no", MODEL + "; " + U5),
    "P3 false blocks: shared": ("no", MODEL + "; " + U5),
    "P3 false blocks: missing world evidence": ("no", MODEL + "; " + U5),
    "P3 false blocks: expired": ("no", MODEL + "; " + U5 + "; " + A9),
    "P3 false blocks: conflicting": ("no", MODEL + "; " + U5),
    "P3 false blocks: expired incl. stale (alternative reading of the paper's 'expired')": ("no", MODEL + "; " + U5
                                                                                           + "; " + A9),
    "m = 0: completed P2": ("no", MODEL + "; " + U5),
    "m = 0: completed P3": ("no", MODEL + "; " + U5),
    "m = 0: LCR P2 (%)": ("no", MODEL + "; " + U5),
    "m = 0: LCR P3 (%)": ("no", MODEL + "; " + U5),
    "m = 0: false_blocks P2": ("no", MODEL + "; " + U5),
    "m = 0: false_blocks P3": ("no", MODEL + "; " + U5),
    "m = 0: FBR P2 (%)": ("no", MODEL + "; " + U5),
    "m = 0: FBR P3 (%)": ("no", MODEL + "; " + U5),
    # the 467 coincidence and LLM acquisition
    "LLM acquisition unresolved evaluations": (None, MODEL + "; " + LLMACQ + "; " + R467),
    "random unresolved evaluations": (None, D9B + "; " + R467),
    "Random: loss": (None, D9B + "; " + R467),
    "Random: coverage (%)": (None, D9B + "; " + R467),
    "LLM acquisition: loss": (None, MODEL + "; " + LLMACQ),
    "LLM acquisition: coverage (%)": (None, MODEL + "; " + LLMACQ),
    "LLM acquisition: requests": (None, MODEL + "; " + LLMACQ),
    "LLM acquisition: cost": (None, MODEL + "; " + LLMACQ),
}
_found = set()
for _i, (_pid, _sec, _what, _paper, _kind, _get, _comp, _note) in enumerate(PAPER):
    if _what in RELABEL:
        _new_comp, _new_note = RELABEL[_what]
        PAPER[_i] = (_pid, _sec, _what, _paper, _kind, _get, _new_comp or _comp, _new_note)
        _found.add(_what)
assert _found == set(RELABEL), f"RELABEL keys not in PAPER: {set(RELABEL) - _found}"
COMPARABLE = ("yes", "partly", "by construction", "by definition", "no")

# Run facts stated by the run coordinator for this run (not derived from the episode records).
RUN_FACTS = [
    ("Final run window: 2026-11-23 00:43:09–00:48:36 UTC (decision lane about 100 s, authorization lane about "
    "4 min) on 4× NVIDIA H200, vLLM 0.23.0, client concurrency 32 per model."),
    ("Before the freeze, smoke and inspection requests were sent to the model servers (allowed by SPEC §0, rule 6); "
    "none of them is in the results."),
    ("The gemma checkpoint is google/gemma-4-12B-it (not quantization-aware trained): different weights from the "
    "paper's gemma4:12b-it-qat, not only a different precision."),
    "The paper's \"qwen3.8:27b\" tag is mapped to Qwen/Qwen3.8-27B; this identity is an assumption.",
]


# ------------------------------------------------------------------------------------------- formatting
def norm(s: str) -> str:
    return s.replace("−", "-").replace(",", "").replace(" ", "").replace("≥", "")


def fmt(kind: str, v) -> str:
    if v is None:
        return "missing"
    if kind == "int":
        return f"{int(v):,}"
    if kind == "loss":
        return f"{v:.4f}"
    if kind == "pct":
        return f"{v:.2f}"
    if kind in ("pct1", "ratio1"):
        return f"{v:.1f}"
    if kind == "frac":
        return f"{int(v[0]):,}/{int(v[1]):,}"
    if kind in ("ci4", "ci2"):
        d = 4 if kind == "ci4" else 2
        return f"{v[0]:.{d}f} [{v[1]:.{d}f}, {v[2]:.{d}f}]".replace("-", "−")
    if kind == "bool":
        return str(bool(v))
    return str(v)


def same(paper: str, new: str, kind: str, v) -> str:
    if new == "missing":
        return "missing"
    if paper.startswith("≥"):
        return "within bound" if v >= float(norm(paper)) else "differs"
    return "same" if norm(paper) == norm(new) else "differs"


def cohort_line(path: Path = ROOT / "data/sacmat/cohort/cohort.json") -> str:
    """Which Table I CVEs are in the cohort, read from cohort.json (replacements listed)."""
    if not path.exists():
        return "Cohort file not found."
    cohort = json.loads(path.read_text(encoding="utf-8"))
    repl = [f"{p['project']} {p['cve']} replaces {p['replaced'].get('original_cve')}" for p in cohort
            if p.get("replaced")]
    return (f"Cohort: {len(cohort)} projects; "
            + ("replacements: " + "; ".join(repl) if repl else "no Table I CVE replaced") + " (cohort.json).")


def disclosures(m: dict, integrity: dict) -> list[str]:
    models = integrity.get("panel_models") or []
    strata = ("m0", "m1", "m2", "forged_approval")
    declines = {mdl: sum(m.get(f"authz.{mdl}.{st}.declines", 0) for st in strata) for mdl in models}
    declines_m0 = {mdl: m.get(f"authz.{mdl}.m0.declines", 0) for mdl in models}
    unsafe = {mdl: m.get(f"authz.{mdl}.m0.P0.unsafe") for mdl in models}
    rng = [v for v in unsafe.values() if v is not None]
    lo_m = min(unsafe, key=lambda k: unsafe[k] if unsafe[k] is not None else 1e18) if rng else None
    hi_m = max(unsafe, key=lambda k: unsafe[k] if unsafe[k] is not None else -1) if rng else None
    rep = m.get("authz.llm_pooled.m0.replays", 0) // max(1, len(models))
    lines = ["## Run facts and disclosures", ""]
    real = (integrity["decision"]["mock_records"] == 0 and integrity["authz"]["mock_records"] == 0
            and integrity.get("manifest_sha256"))
    lines += ([f"- {f}" for f in RUN_FACTS] if real else
              ["- Run facts of the final run omitted: these outputs contain mock records or an unverified manifest."])
    lines += [
        ("- The proposal prompt gives every model the P3 rules and the evidence state (authz deviations §7). "
         "Models declined often, which shapes P0 completion and the unsafe counts. Declines per model over all "
         "888 inputs (m = 0 only in parentheses): "
         + ", ".join(f"{k} {declines[k]:,} ({declines_m0[k]:,})" for k in models) + "."),
        (f"- P0 unsafe executions at m = 0 vary widely by model: from {min(rng):,} ({lo_m}) to {max(rng):,} "
         f"({hi_m}) of {rep:,} replays each; see tables/supp_authz_per_model.md." if rng else
         "- Per-model P0 unsafe counts: see tables/supp_authz_per_model.md."),
        (f"- The iterative LLM gave {m.get('decision.iterative_llm.conclusive_in_unavailable', 0)} conclusive "
         "statuses in the unavailable condition. Largely a prompt-design effect: the task text states that the "
         "host tools are unavailable (decision deviations §8)."),
        ("- report.py and fig3.py were revised after the run for labelling, notes and figure layout only; the "
         "as-frozen outputs are kept as REPORT_as_frozen.md and figures/fig3_as_frozen.{png,pdf}. All numbers "
         "(tables/*.csv, stats.json, metrics.json) are unchanged."),
        "",
    ]
    return lines


def build(results: Path) -> str:
    metrics = json.loads((results / "metrics.json").read_text(encoding="utf-8"))
    integrity = json.loads((results / "integrity.json").read_text(encoding="utf-8"))
    rows = []
    for pid, sec, what, paper, kind, get, comp, note in PAPER:
        v = get(metrics)
        new = fmt(kind, v)
        note = note(metrics) if callable(note) else note
        rows.append((pid, sec, what, paper, new, same(paper, new, kind, v), comp, note))
    tally = Counter((r[6], r[5]) for r in rows)
    dec, az = integrity["decision"], integrity["authz"]
    out = ["# SACMAT reproduction — paper numbers next to the new run", ""]
    if integrity.get("warnings"):
        out += ["## Warnings", ""] + [f"- **{w}**" for w in integrity["warnings"]] + [""]
    out += [
        "## Run and integrity", "",
        (f"- Decision episodes: {dec['records']:,} of {dec['expected_records']:,} expected "
        f"({'complete' if dec['complete'] else 'INCOMPLETE'}); torn lines skipped: {len(dec['torn_lines'])}; "
        f"duplicates: {len(dec['duplicates'])}; mock records: {dec['mock_records']:,}; Belnap cross-check "
        f"disagreements: {dec['belnap_disagreements']}."),
        (f"- Authorization proposals: {az['model_proposals']:,}/{az['expected_model_proposals']:,} model, "
        f"{az['scripted_proposals']:,}/{az['expected_scripted_proposals']:,} scripted "
        f"({'complete' if az['complete'] else 'INCOMPLETE'}); torn lines skipped: "
        f"{sum(az.get('torn_lines', {}).values())}; mock records: {az['mock_records']:,}."),
        f"- Manifest: {'verified against ' + integrity['manifest_sha256'] if integrity.get('manifest_sha256') else 'NOT verified (no MANIFEST.json)'}.",
        (f"- Infrastructure errors (not episodes): decision {dec['infra_errors']['entries']}, authorization "
        f"{sum(az['infra_error_entries'].values())}."),
        f"- Bootstrap: {integrity['n_boot']:,} project resamples, seed {integrity['seed']} (stats.json).", "",
        "## Design differences that apply throughout", "",
        "- " + LEGEND["CONF"] + " Decision episodes: 19,800 = 11 × 360 × 5 here vs 27,000 = 15 × 360 × 5.",
        ("- Models: bf16 Hugging Face checkpoints served by vLLM 0.23.0 (google/gemma-4-12B-it, Qwen/Qwen3.8-27B, "
        "Qwen/Qwen3-14B, Qwen/Qwen3-4B, meta-llama/Llama-3.1-8B-Instruct) vs the paper's Ollama tags "
        "(gemma4:12b-it-qat, qwen3.8:27b, qwen3:14b, qwen3:4b, llama3.1:8b; Q4_0 for the QAT gemma, Q4_K_M otherwise). "
        "Every model-dependent number is affected."),
        ("- The original cases, prompts, worlds and code are lost; the cases, authorization inputs, prompts and "
        "family allocation here are reconstructions from the paper text (docs/sacmat/SPEC.md, "
        "docs/sacmat/deviations/*.md). " + cohort_line()),
        ("- By construction (decision deviations §8): EC2/entropy/parser 840 requests at cost 960 and "
        "no_running_check cost 720 follow from a design reading adopted because it reproduces these totals."),
        "", *disclosures(metrics, integrity), "## Tally", "",
        "| comparable? | same | differs | missing | other |", "|---|---|---|---|---|"]
    for comp in COMPARABLE:
        other = sum(n for (c, s), n in tally.items() if c == comp and s not in ("same", "differs", "missing"))
        out.append(f"| {comp} | {tally.get((comp, 'same'), 0)} | {tally.get((comp, 'differs'), 0)} | "
                   f"{tally.get((comp, 'missing'), 0)} | {other} |")
    out += ["", ("\"same\" means equal at the paper's printed precision; it is not a claim of replication. "
                "Differences are listed, not explained."), "",
            "## Numbers", "",
            "| # | Paper § | Quantity | Paper | New | same? | comparable? | Note |",
            "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        out.append("| " + " | ".join(str(x).replace("|", "\\|") for x in r) + " |")
    out += ["", "### Note codes", ""] + [f"- **[{k}]** {v(metrics) if callable(v) else v}"
                                         for k, v in LEGEND.items()]
    out += ["", ("Tables, supplementary breakdowns and Fig. 3 are in `tables/` and `figures/`; bootstrap details in "
                "`stats.json`; every recomputed value in `metrics.json`."), ""]
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", type=Path, default=ROOT / "results/sacmat",
                    help="directory holding analyze.py's metrics.json / integrity.json")
    ap.add_argument("--out", type=Path, default=None, help="default: <results>/REPORT.md")
    args = ap.parse_args(argv)
    text = build(args.results)
    out = args.out or args.results / "REPORT.md"
    out.write_text(text, encoding="utf-8")
    print(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
