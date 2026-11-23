# Deviations from the paper — SACMAT camera-ready reproduction

The original experiment code, frozen cases, manifest and logs were lost. Everything was rebuilt from the paper text
(`paper/2026_SACMAT_Cyber_Deep_Research.pdf`) on 2026-11-22/23 and re-run on this machine. This file lists every
place where the re-run differs from the paper's stated setup, and the policy used for choices the paper leaves open.
Lane-level detail: `deviations/cohort.md`, `deviations/decision.md`, `deviations/authz.md`.

## Policy for open choices
- A reading of the paper is adopted only when the paper's **text** supports it. Inferences that rest only on the
  paper's reported numbers are documented, not adopted — with one exception approved by the user (below), whose
  consequences are stated.
- Every choice was made **before** any final model run, and recorded with a date. The protocol is frozen in
  `results/sacmat/MANIFEST.json` before inference; completed episodes are never rerun because of their scores.

## Decisions made by the user (2026-11-22)
| # | Topic | Paper | Re-run | Consequence |
|---|---|---|---|---|
| U1 | Configurations | 15 (11 named + 4 in lost supplementary material) | the 11 named | 19,800 decision episodes instead of 27,000 |
| U2 | Inference | Ollama, Q4_0/Q4_K_M quantization, one RTX 5090 | vLLM 0.23.0, bf16 official checkpoints, H200 GPUs | model outputs are not comparable token-for-token |
| U3 | Model panel | gemma4:12b-it-qat, qwen3.8:27b, qwen3:14b, qwen3:4b, llama3.1:8b | google/gemma-4-12B-it, Qwen/Qwen3.8-27B, Qwen/Qwen3-14B, Qwen/Qwen3-4B, meta-llama/Llama-3.1-8B-Instruct (revisions in the manifest) | same families and sizes, different precision |
| U4 | Cohort replacement rule | — | replace a CVE only if it no longer qualifies, by the paper's rule | no replacement was needed: the cohort equals Table I |
| U5 | Authorization family mix | not stated | even weighting across families (4 plain authorized of 22 world-authorized pairs per project) | P2/P3 completion and false-block rates are not comparable with the paper's |
| U6 | Decision-study tool reading | Table II "Exercises" column | unstructured/decoy documents are initial evidence; unavailable tools are known up front | chosen knowing it reproduces the paper's EC2/entropy/parser request and cost totals (840 / 960) and no_running_check cost 720 — these totals match **by construction** and are not evidence of replication |
| U7 | Deliverable | — | report with old vs new numbers; the paper text is not edited | — |

## Decisions made during the rebuild (before any final run)
- Exclusion rule for PyPI names read as "names listed in earlier **PyPI** evaluations" (the paper's own Table I keeps
  social-auth-core although an earlier Debian-source case of that name exists).
- Canonical CVE records fetched from `ubuntu.com/security/cves/<CVE>.json`; superseded affected `.deb`s verified
  against signed snapshot.ubuntu.com indexes (the paper names neither).
- Server failures persisting after the single allowed retry are infrastructure errors: logged, not scored as model
  output, retried on resume, and counted in the report. Model output failures (parse, schema, length) are scored.
- An extraction output that is unparseable, malformed or truncated is a rejected proposal (feedback + the one repair),
  consistent with "a rejected proposal receives feedback and one repair attempt"; it does not end the episode.
- Prompts expose only evidence: observation ids, host names and ticket numbers are opaque, and no stage total is
  shown (an earlier build leaked case ids; it was fixed before any final run).
- Authorization "expiry" is modelled with per-predicate freshness limits (24 h for operational predicates, 7 d for
  world-state predicates) so that all frozen timestamps are no later than the decision time, as the paper states.
- Registry group roles are enforced ("a world-source group reports world-state predicates, and the change-control
  group issues approvals").
- World-authorization is evaluated for the target the proposal's arguments name; unsafe executions are also reported
  split into false-predicate and invalid/out-of-scope-argument executions.
- JSON is parsed leniently (the first JSON object in the output), for every configuration alike.

## Known design-determined differences (documented, not adopted; see deviations/decision.md §9)
- Stale/untrusted variants for the fixed and absent states differ from the loss decomposition implied by Table IV.
- Random selection draws uniformly from all three tools with a seed shared across models.
- EC2 calls the metadata tool after a rejected extraction; the checklist calls tools in unavailable cases.
These make some request, cost and coverage values differ from the paper by design, independent of model behaviour.

## Post-run changes (2026-11-23, after the final run; reporting only)
The final run (00:43:09–00:48:36 UTC) completed with 0 output failures, 0 infrastructure errors and a passing
post-run manifest check. An independent judge then recomputed every number from the raw episodes (0 mismatches)
and asked for labelling and disclosure fixes. Only two frozen files changed, both for reporting:
- `scripts/sacmat/analysis/report.py`: "comparable?" labels (new "by definition" category; P2/P3 authorization
  completion rows marked not comparable with the design ceilings), the 467 note, the unclamped row-21 bound, and a
  "Run facts and disclosures" section.
- `scripts/sacmat/analysis/fig3.py`: label and marker layout.
All tables, `stats.json`, `metrics.json` and figure data are byte-identical before and after. The as-frozen outputs
are kept as `results/sacmat/REPORT_as_frozen.md` and `results/sacmat/figures/fig3_as_frozen.{png,pdf}`; the frozen
hashes of both scripts remain in `results/sacmat/MANIFEST.json`, so `freeze.py --check` now reports exactly these
two files as changed.
