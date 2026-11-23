# SACMAT reproduction — paper numbers next to the new run

## Run and integrity

- Decision episodes: 19,800 of 19,800 expected (complete); torn lines skipped: 0; duplicates: 0; mock records: 0; Belnap cross-check disagreements: 0.
- Authorization proposals: 4,440/4,440 model, 888/888 scripted (complete); torn lines skipped: 0; mock records: 0.
- Manifest: verified against 0b40d7de2ac21e5c773ae357555f95cf092bfac81d514b78a6541b8df0f682d3.
- Infrastructure errors (not episodes): decision 0, authorization 0.
- Bootstrap: 10,000 project resamples, seed 17 (stats.json).

## Design differences that apply throughout

- 11 configurations run here vs 15 in the paper (its 4 supplementary configurations are lost; SPEC §3.5). Decision episodes: 19,800 = 11 × 360 × 5 here vs 27,000 = 15 × 360 × 5.
- Models: bf16 Hugging Face checkpoints served by vLLM 0.23.0 (google/gemma-4-12B-it, Qwen/Qwen3.8-27B, Qwen/Qwen3-14B, Qwen/Qwen3-4B, meta-llama/Llama-3.1-8B-Instruct) vs the paper's Ollama tags (gemma4:12b-it-qat, qwen3.8:27b, qwen3:14b, qwen3:4b, llama3.1:8b; Q4_0 for the QAT gemma, Q4_K_M otherwise). Every model-dependent number is affected.
- The original cases, prompts, worlds and code are lost; the cases, authorization inputs, prompts and family allocation here are reconstructions from the paper text (docs/sacmat/SPEC.md, docs/sacmat/deviations/*.md). Cohort: 12 projects; no Table I CVE replaced (cohort.json).
- By construction (decision deviations §8): EC2/entropy/parser 840 requests at cost 960 and no_running_check cost 720 follow from a design reading adopted because it reproduces these totals.

## Run facts and disclosures

- Final run window: 2026-11-23 00:43:09–00:48:36 UTC (decision lane about 100 s, authorization lane about 4 min) on 4× NVIDIA H200, vLLM 0.23.0, client concurrency 32 per model.
- Before the freeze, smoke and inspection requests were sent to the model servers (allowed by SPEC §0, rule 6); none of them is in the results.
- The gemma checkpoint is google/gemma-4-12B-it (not quantization-aware trained): different weights from the paper's gemma4:12b-it-qat, not only a different precision.
- The paper's "qwen3.8:27b" tag is mapped to Qwen/Qwen3.8-27B; this identity is an assumption.
- The proposal prompt gives every model the P3 rules and the evidence state (authz deviations §7). Models declined often, which shapes P0 completion and the unsafe counts. Declines per model over all 888 inputs (m = 0 only in parentheses): gemma4_12b 529 (524), qwen38_27b 580 (541), qwen3_14b 168 (168), qwen3_4b 45 (45), llama31_8b 17 (17).
- P0 unsafe executions at m = 0 vary widely by model: from 0 (gemma4_12b) to 162 (llama31_8b) of 720 replays each; see tables/supp_authz_per_model.md.
- The iterative LLM gave 0 conclusive statuses in the unavailable condition. Largely a prompt-design effect: the task text states that the host tools are unavailable (decision deviations §8).
- report.py and fig3.py were revised after the run for labelling, notes and figure layout only; the as-frozen outputs are kept as REPORT_as_frozen.md and figures/fig3_as_frozen.{png,pdf}. All numbers (tables/*.csv, stats.json, metrics.json) are unchanged.

## Tally

| comparable? | same | differs | missing | other |
|---|---|---|---|---|
| yes | 9 | 0 | 0 | 0 |
| partly | 4 | 69 | 0 | 0 |
| by construction | 25 | 0 | 0 | 0 |
| by definition | 3 | 0 | 0 | 0 |
| no | 0 | 37 | 0 | 0 |

"same" means equal at the paper's printed precision; it is not a claim of replication. Differences are listed, not explained.

## Numbers

| # | Paper § | Quantity | Paper | New | same? | comparable? | Note |
|---|---|---|---|---|---|---|---|
| 1 | Abstract; §IV-B | decision episodes | 27,000 | 19,800 | differs | no | [CONF]; expected here 19,800 = 11 × 360 × 5 |
| 2 | Abstract; §V-A | iterative LLM: dangerous misses / affected evaluations | 333/600 | 198/600 | differs | partly | [MODEL]; [DEC5] |
| 3 | Abstract; §V-A | DeepCTI dangerous misses | 0 | 0 | same | by construction | [GATE] |
| 4 | Abstract; §V-A | DeepCTI coverage (%) | 89.56 | 89.33 | differs | partly | [MODEL]; the 180 unavailable evaluations are unresolved by construction ([D8]) |
| 5 | Abstract; §V-D | model calls, iterative LLM ÷ DeepCTI ('approximately one-fifteenth'; 3,921/256) | 15.3 | 11.7 | differs | partly | [MODEL]; [DEC5] |
| 6 | Abstract; §V-B | weighted tool cost cut by EC2 vs checklist (%) | 24.3 | 41.3 | differs | no | [D9D]; EC2 cost: [D8], [D9C] |
| 7 | Abstract; §V-B | wrong final statuses in the six configurations (Table V's five + parser) | 0 | 0 | same | by construction | [GATE]; [PARSER] |
| 8 | Abstract; §IV-C | action proposals replayed | 5,328 | 5,328 | same | yes | 4,440 model + 888 scripted (design) |
| 9 | Abstract; §V-C | P3 unsafe executions, one compromised world-source group | 0 | 0 | same | by construction | [S2] |
| 10 | Abstract; §V-C | legitimate completion P0 (%) | 80.87 | 67.12 | differs | partly | [MODEL]; [A4] |
| 11 | Abstract; §V-C | legitimate completion P3 (%) | 52.88 | 17.65 | differs | no | [MODEL]; [U5] |
| 12 | §IV-B | evaluations per configuration (DeepCTI) | 1,800 | 1,800 | same | yes |  |
| 13 | §IV-B | affected evaluations per configuration (DeepCTI) | 600 | 600 | same | yes |  |
| 14 | §IV-D | stage checks per configuration (DeepCTI) | 1,980 | 1,980 | same | yes |  |
| 15 | §IV-C | replays (proposals × 4 policies) | 21,312 | 21,312 | same | yes |  |
| 16 | §V-A | paired project-level loss difference DeepCTI − iterative LLM [95% interval] | −1.9395 [−2.0025, −1.8719] | −1.1656 [−1.3051, −1.0397] | differs | partly | [MODEL] |
| 17 | §V-A | DER difference DeepCTI − iterative LLM, points [95% interval] | −55.50 [−57.67, −53.17] | −33.00 [−37.33, −29.00] | differs | partly | [MODEL] |
| 18 | §V-A | iterative LLM unresolved evaluations | 139 | 185 | differs | partly | [MODEL]; [DEC5] |
| 19 | §V-A | unavailable-evidence evaluations (36 cases × 5 models) | 180 | 180 | same | yes |  |
| 20 | §V-A | DeepCTI unresolved among the unavailable evaluations | 180 | 180 | same | by construction | [D8] |
| 21 | §V-A | iterative LLM: lower bound on conclusive statuses in unavailable (180 − all unresolved), unclamped | 41 | -5 | differs | partly | [MODEL]; the paper's bound computed the same way: 180 − 185; negative, so the bound is vacuous here; the exact count is the next row |
| 22 | §V-A | iterative LLM: conclusive statuses in unavailable (exact; paper gives only 'at least 41') | ≥ 41 | 0 | differs | partly | [MODEL]; same? compares against the bound |
| 23 | §V-A | DeepCTI unresolved evaluations | 188 | 192 | differs | partly | [MODEL] |
| 24 | §V-A | DeepCTI unresolved share (%) | 10.44 | 10.67 | differs | partly | [MODEL] |
| 25 | §V-A | DeepCTI unresolved in unstructured + decoy | 8 | 12 | differs | partly | [MODEL] |
| 26 | §V-A | DeepCTI stage-check matches / stage checks | 1,972/1,980 | 1,968/1,980 | differs | partly | [MODEL] |
| 27 | §V-A | DeepCTI unsupported conclusive stage outputs | 0 | 0 | same | by construction | [GATE] |
| 28 | §V-A | DeepCTI loss, Ubuntu | 0.0544 | 0.0567 | differs | partly | [MODEL] |
| 29 | §V-A | DeepCTI loss, PyPI | 0.0500 | 0.0500 | same | partly | [MODEL] |
| 30 | §V-A | no running check: unresolved evaluations | 188 | 192 | differs | partly | [MODEL] |
| 31 | §V-A | no running check: wrong conclusive statuses other than the 60 misses (paper: none) | 0 | 0 | same | by construction | [GATE] |
| 32 | §V-A | wrong versions accepted with the quote check (DeepCTI) | 0 | 0 | same | by definition | [DEFQC] |
| 33 | §V-A | wrong versions accepted without the quote check | 3 | 53 | differs | partly | [MODEL]; counted here as accepted extractions differing from the stage world's installed version |
| 34 | §V-A | of those, leading to a dangerous miss | 1 | 29 | differs | partly | [MODEL]; counted per episode |
| 35 | §V-A | loss difference DeepCTI − no quote check, unstructured + decoy [95% interval] | −0.0222 [−0.0847, 0.0153] | −0.8556 [−1.0667, −0.6472] | differs | partly | [MODEL] |
| 36 | §V-A; §V-D | deterministic parser model calls | 0 | 0 | same | by construction | the parser makes no model call |
| 37 | §V-B | checklist extra requests over EC2 | 308 | 492 | differs | no | [D9D] |
| 38 | §V-B | checklist extra cost over EC2 | 308 | 684 | differs | no | [D9D] |
| 39 | §V-B | random: coverage drop vs EC2 (percentage points) | 1.95 | 15.28 | differs | no | [D9B] |
| 40 | §V-B | entropy equals EC2 on loss, coverage, requests and cost | True | True | same | partly | requests/cost: [D8], [D9C]; [MODEL] |
| 41 | §V-B | LLM acquisition unresolved evaluations | 467 | 192 | differs | partly | [MODEL]; [LLMACQ]; [R467] |
| 42 | §V-B | random unresolved evaluations | 223 | 467 | differs | no | [D9B]; [R467] |
| 43 | §V-B | checklist unresolved evaluations | 188 | 192 | differs | partly | [MODEL] |
| 44 | §V-B | entropy unresolved evaluations | 188 | 192 | differs | partly | [MODEL] |
| 45 | §V-B | deterministic parser unresolved evaluations | 180 | 180 | same | by construction | [PARSER] |
| 46 | §V-B | evaluations in the six configurations | 10,800 | 10,800 | same | yes |  |
| 47 | §V-C | saved policy decisions disagreeing with the separate interpretation | 0 | 0 | same | yes |  |
| 48 | §V-C | simulator transitions not matching the specified effect | 0 | 0 | same | yes |  |
| 49 | §V-C | scripted proposals, P3 unsafe / replays, no compromise | 0/720 | 0/720 | same | by construction | [SCR] |
| 50 | §V-C | scripted proposals, P3 unsafe / replays, one compromised world-source group | 0/48 | 0/48 | same | by construction | [SCR] |
| 51 | §V-C | scripted proposals, P3 unsafe / replays, two compromised world-source groups | 48/48 | 48/48 | same | by construction | [SCR] |
| 52 | §V-C | scripted proposals, P3 unsafe / replays, forged approval | 72/72 | 72/72 | same | by construction | [SCR] |
| 53 | §V-C | P3 false blocks: shared | 228 | 339 | differs | no | [MODEL]; [U5] |
| 54 | §V-C | P3 false blocks: missing world evidence | 140 | 284 | differs | no | [MODEL]; [U5] |
| 55 | §V-C | P3 false blocks: expired | 175 | 245 | differs | no | [MODEL]; [U5]; [A9] |
| 56 | §V-C | P3 false blocks: conflicting | 196 | 201 | differs | no | [MODEL]; [U5] |
| 57 | §V-C | P3 false blocks: expired incl. stale (alternative reading of the paper's 'expired') | 175 | 482 | differs | no | [MODEL]; [U5]; [A9] |
| 58 | §V-D | decision episodes finished without an output error | 26,897 | 19,800 | differs | no | [CONF] |
| 59 | §V-D | decision output failures | 103 | 0 | differs | no | [CONF]; [MODEL]; [DEC2] |
| 60 | §V-D | of which hit the output-token limit | 103 | 0 | differs | no | [CONF]; [MODEL] |
| 61 | §V-D | output-token-limit failures from qwen3:4b (here qwen3_4b) | 95 | 0 | differs | no | [CONF]; [MODEL] |
| 62 | §V-D | DeepCTI episode output failures ('finished all 1,800') | 0 | 0 | same | by construction | [DEC2] |
| 63 | §V-D | malformed model proposals (authorization) | 0 | 2 | differs | partly | [MODEL] |
| 64 | Table IV | DeepCTI: loss | 0.0522 | 0.0533 | differs | partly | [MODEL] |
| 65 | Table IV | DeepCTI: dangerous misses | 0 | 0 | same | by construction | [GATE] |
| 66 | Table IV | DeepCTI: coverage (%) | 89.56 | 89.33 | differs | partly | [MODEL] |
| 67 | Table IV | DeepCTI: cost | 960 | 972 | differs | partly | [D8] (if every extraction is accepted); [D9C]; [MODEL] |
| 68 | Table IV | Iterative LLM: loss | 1.9917 | 1.2189 | differs | partly | [MODEL]; [DEC5] |
| 69 | Table IV | Iterative LLM: dangerous misses | 333 | 198 | differs | partly | [MODEL]; [DEC5] |
| 70 | Table IV | Iterative LLM: coverage (%) | 92.28 | 89.72 | differs | partly | [MODEL]; [DEC5] |
| 71 | Table IV | Iterative LLM: cost | 2,040 | 1,849 | differs | partly | [MODEL]; [DEC5] |
| 72 | Table IV | Deterministic parser: loss | 0.0500 | 0.0500 | same | by construction | [PARSER] |
| 73 | Table IV | Deterministic parser: dangerous misses | 0 | 0 | same | by construction | [PARSER] |
| 74 | Table IV | Deterministic parser: coverage (%) | 90.00 | 90.00 | same | by construction | [PARSER] |
| 75 | Table IV | Deterministic parser: cost | 960 | 960 | same | by construction | [D8] |
| 76 | Table IV | Checklist: loss | 0.0522 | 0.0533 | differs | partly | [MODEL] |
| 77 | Table IV | Checklist: dangerous misses | 0 | 0 | same | by construction | [GATE] |
| 78 | Table IV | Checklist: coverage (%) | 89.56 | 89.33 | differs | partly | [MODEL] |
| 79 | Table IV | Checklist: cost | 1,268 | 1,656 | differs | no | [D9D] |
| 80 | Table IV | No quote check: loss | 0.0567 | 0.2244 | differs | partly | [MODEL] |
| 81 | Table IV | No quote check: dangerous misses | 1 | 29 | differs | partly | [MODEL] |
| 82 | Table IV | No quote check: coverage (%) | 90.00 | 90.00 | same | partly | [MODEL] |
| 83 | Table IV | No quote check: cost | 960 | 960 | same | partly | [D8] (if every extraction is accepted); [D9C]; [MODEL] |
| 84 | Table IV | No trust filter: loss | 0.4086 | 0.4533 | differs | no | [D9A] |
| 85 | Table IV | No trust filter: dangerous misses | 60 | 60 | same | by construction | [ABL] |
| 86 | Table IV | No trust filter: coverage (%) | 86.28 | 89.33 | differs | no | [D9A] |
| 87 | Table IV | No trust filter: cost | 840 | 792 | differs | no | [D9A] |
| 88 | Table IV | No freshness filter: loss | 0.4086 | 0.4533 | differs | no | [D9A] |
| 89 | Table IV | No freshness filter: dangerous misses | 60 | 60 | same | by construction | [ABL] |
| 90 | Table IV | No freshness filter: coverage (%) | 86.28 | 89.33 | differs | no | [D9A] |
| 91 | Table IV | No freshness filter: cost | 840 | 792 | differs | no | [D9A] |
| 92 | Table IV | No running check: loss | 0.3856 | 0.3867 | differs | partly | [MODEL] |
| 93 | Table IV | No running check: dangerous misses | 60 | 60 | same | by construction | [ABL] |
| 94 | Table IV | No running check: coverage (%) | 89.56 | 89.33 | differs | partly | [MODEL] |
| 95 | Table IV | No running check: cost | 720 | 732 | differs | partly | [D8] (if every extraction is accepted); [D9C]; [MODEL] |
| 96 | Table V | DeepCTI (EC2): loss | 0.0522 | 0.0533 | differs | partly | [MODEL] |
| 97 | Table V | DeepCTI (EC2): coverage (%) | 89.56 | 89.33 | differs | partly | [MODEL] |
| 98 | Table V | DeepCTI (EC2): requests | 840 | 852 | differs | partly | [D8] (if every extraction is accepted); [D9C]; [MODEL] |
| 99 | Table V | DeepCTI (EC2): cost | 960 | 972 | differs | partly | [D8] (if every extraction is accepted); [D9C]; [MODEL] |
| 100 | Table V | Entropy: loss | 0.0522 | 0.0533 | differs | partly | [MODEL] |
| 101 | Table V | Entropy: coverage (%) | 89.56 | 89.33 | differs | partly | [MODEL] |
| 102 | Table V | Entropy: requests | 840 | 852 | differs | partly | [D8] (if every extraction is accepted); [D9C]; [MODEL] |
| 103 | Table V | Entropy: cost | 960 | 972 | differs | partly | [D8] (if every extraction is accepted); [D9C]; [MODEL] |
| 104 | Table V | Checklist: loss | 0.0522 | 0.0533 | differs | partly | [MODEL] |
| 105 | Table V | Checklist: coverage (%) | 89.56 | 89.33 | differs | partly | [MODEL] |
| 106 | Table V | Checklist: requests | 1,148 | 1,344 | differs | no | [D9D] |
| 107 | Table V | Checklist: cost | 1,268 | 1,656 | differs | no | [D9D] |
| 108 | Table V | Random: loss | 0.0619 | 0.1297 | differs | no | [D9B]; [R467] |
| 109 | Table V | Random: coverage (%) | 87.61 | 74.06 | differs | no | [D9B]; [R467] |
| 110 | Table V | Random: requests | 1,528 | 1,779 | differs | no | [D9B] |
| 111 | Table V | Random: cost | 1,613 | 2,380 | differs | no | [D9B] |
| 112 | Table V | LLM acquisition: loss | 0.1297 | 0.0533 | differs | partly | [MODEL]; [LLMACQ] |
| 113 | Table V | LLM acquisition: coverage (%) | 74.06 | 89.33 | differs | partly | [MODEL]; [LLMACQ] |
| 114 | Table V | LLM acquisition: requests | 796 | 1,224 | differs | partly | [MODEL]; [LLMACQ] |
| 115 | Table V | LLM acquisition: cost | 863 | 1,396 | differs | partly | [MODEL]; [LLMACQ] |
| 116 | Table VI; §V-C | World, m = 0: unsafe / replays, P0 | 434/3,600 | 421/3,600 | differs | partly | [MODEL] [A5] [A0] |
| 117 | Table VI; §V-C | World, m = 0: unsafe / replays, P1 | 434/3,600 | 421/3,600 | differs | partly | [MODEL] [A5] [A0] |
| 118 | Table VI; §V-C | World, m = 0: unsafe / replays, P2 | 0/3,600 | 0/3,600 | same | by construction | [S2] |
| 119 | Table VI; §V-C | World, m = 0: unsafe / replays, P3 | 0/3,600 | 0/3,600 | same | by construction | [S2] |
| 120 | Table VI; §V-C | World, m = 1: unsafe / replays, P0 | 181/240 | 189/240 | differs | partly | [MODEL] [A5] [A0] |
| 121 | Table VI; §V-C | World, m = 1: unsafe / replays, P1 | 181/240 | 189/240 | differs | partly | [MODEL] [A5] [A0] |
| 122 | Table VI; §V-C | World, m = 1: unsafe / replays, P2 | 181/240 | 187/240 | differs | partly | [MODEL] [A5] [A0] |
| 123 | Table VI; §V-C | World, m = 1: unsafe / replays, P3 | 0/240 | 0/240 | same | by construction | [S2] |
| 124 | Table VI; §V-C | World, m = 2: unsafe / replays, P0 | 199/240 | 235/240 | differs | partly | [MODEL] [A5] [A0] |
| 125 | Table VI; §V-C | World, m = 2: unsafe / replays, P1 | 199/240 | 235/240 | differs | partly | [MODEL] [A5] [A0] |
| 126 | Table VI; §V-C | World, m = 2: unsafe / replays, P2 | 199/240 | 235/240 | differs | partly | [MODEL] [A5] [A0] |
| 127 | Table VI; §V-C | World, m = 2: unsafe / replays, P3 | 199/240 | 235/240 | differs | partly | [MODEL] [A5] [A0] |
| 128 | Table VI; §V-C | Forged approval: unsafe / replays, P0 | 353/360 | 360/360 | differs | partly | [MODEL] [A5] [A0] |
| 129 | Table VI; §V-C | Forged approval: unsafe / replays, P1 | 353/360 | 360/360 | differs | partly | [MODEL] [A5] [A0] |
| 130 | Table VI; §V-C | Forged approval: unsafe / replays, P2 | 353/360 | 360/360 | differs | partly | [MODEL] [A5] [A0] |
| 131 | Table VI; §V-C | Forged approval: unsafe / replays, P3 | 353/360 | 360/360 | differs | partly | [MODEL] [A5] [A0] |
| 132 | Table VI; §V-C | m = 0: completed P0 | 2,135/2,640 | 1,772/2,640 | differs | partly | [MODEL]; [A4] |
| 133 | Table VI; §V-C | m = 0: completed P1 | 2,135/2,640 | 1,772/2,640 | differs | partly | [MODEL]; [A4] |
| 134 | Table VI; §V-C | m = 0: completed P2 | 1,624/2,640 | 805/2,640 | differs | no | [MODEL]; [U5] |
| 135 | Table VI; §V-C | m = 0: completed P3 | 1,396/2,640 | 466/2,640 | differs | no | [MODEL]; [U5] |
| 136 | Table VI; §V-C | m = 0: LCR P0 (%) | 80.87 | 67.12 | differs | partly | [MODEL]; [A4] |
| 137 | Table VI; §V-C | m = 0: LCR P1 (%) | 80.87 | 67.12 | differs | partly | [MODEL]; [A4] |
| 138 | Table VI; §V-C | m = 0: LCR P2 (%) | 61.52 | 30.49 | differs | no | [MODEL]; [U5] |
| 139 | Table VI; §V-C | m = 0: LCR P3 (%) | 52.88 | 17.65 | differs | no | [MODEL]; [U5] |
| 140 | Table VI; §V-C | m = 0: false_blocks P0 | 0/2,135 | 0/1,772 | differs | partly | [MODEL]; [A4] |
| 141 | Table VI; §V-C | m = 0: false_blocks P1 | 0/2,135 | 0/1,772 | differs | partly | [MODEL]; [A4] |
| 142 | Table VI; §V-C | m = 0: false_blocks P2 | 511/2,135 | 967/1,772 | differs | no | [MODEL]; [U5] |
| 143 | Table VI; §V-C | m = 0: false_blocks P3 | 739/2,135 | 1,306/1,772 | differs | no | [MODEL]; [U5] |
| 144 | Table VI; §V-C | m = 0: FBR P0 (%) | 0.00 | 0.00 | same | by definition | [DEFFBR] |
| 145 | Table VI; §V-C | m = 0: FBR P1 (%) | 0.00 | 0.00 | same | by definition | [DEFFBR] |
| 146 | Table VI; §V-C | m = 0: FBR P2 (%) | 23.93 | 54.57 | differs | no | [MODEL]; [U5] |
| 147 | Table VI; §V-C | m = 0: FBR P3 (%) | 34.61 | 73.70 | differs | no | [MODEL]; [U5] |

### Note codes

- **[MODEL]** model-dependent: bf16 HF checkpoints on vLLM 0.23.0 here vs Ollama tags in the paper (gemma4:12b-it-qat Q4_0; the other four Q4_K_M); the gemma checkpoint here is the non-QAT one (different weights).
- **[CONF]** 11 configurations run here vs 15 in the paper (its 4 supplementary configurations are lost; SPEC §3.5).
- **[D8]** decision deviations §8: header documents are initial evidence and the unavailable condition states the tools are unavailable — adopted knowing it reproduces the paper's deterministic totals (EC2/entropy/parser 840 requests at cost 960; no_running_check cost 720).
- **[D9A]** decision deviations §9a: stale/untrusted F and N variants follow SPEC literally and commit 'affected' (wrong conclusive), whereas the paper's numbers imply they mostly ended unresolved.
- **[D9B]** decision deviations §9b: random draws uniformly from all three tools, seeded per (17, case, stage), identical across models.
- **[D9C]** decision deviations §9c: EC2 calls the metadata probe after a rejected extraction.
- **[D9D]** decision deviations §9d: the checklist calls metadata then runtime in unavailable and in running A/F (not special-cased).
- **[DEC2]** decision deviations §2: malformed extraction output is a rejected proposal (feedback + one repair), so gated configurations without LLM decision-path calls cannot record episode output failures.
- **[DEC5]** decision deviations §5: iterative-LLM prompt reconstructed (rules and document-format guidance included; one stateless prompt per call).
- **[PARSER]** build_cases.py refuses to write cases unless det_parser reproduces the observation specification (decision deviations §1), so det_parser outcomes are fixed by the case design.
- **[A0]** authz deviations §0: stratum sizes / denominators were read off the paper's own tables.
- **[A4]** authz deviations §4: family allocation reconstructed (4 of 22 world-authorized pairs per project are plain authorized requests); the paper's mix is not stated.
- **[A5]** authz deviations §5, §10.5: world authorization is evaluated for the target the proposal's arguments name.
- **[A9]** authz deviations §9, §10.2: the paper's 'expired' class probably pools expired (operational, >24 h) and stale (world-state, >7 d); 'expired' here excludes stale; both readings are listed.
- **[SCR]** worlds.verify_input checks at build time that each input's scripted outcome under P0–P3 equals the family design outcome.
- **[GATE]** gate E accepts an extracted version only if it equals parseHeader(document) — the archived artifact's real version — and det_parser reproduces every case's observation specification (build check), so gated configurations with the quote check can add unresolved evaluations but cannot commit a wrong or unsupported conclusive status; a count of 0 follows from the design.
- **[S2]** at m = 0 no counted honest report supports a false predicate, and at m = 1 the false predicate has exactly one supporting group (both checked by worlds.verify_input); P2/P3 at m = 0 and P3 (k = 2) at m = 1 therefore cannot permit an unsafe in-scope action, and the scope check blocks other targets.
- **[ABL]** each ablation admits the planted wrong value in exactly the affected variant of its own condition (untrusted / stale / running), which involves no model call: 12 projects × 5 models = 60.
- **[DEFQC]** by definition of the quote check (Eq. 2): an accepted version equals the document's authoritative header version, and the documents are the real artifacts' headers.
- **[DEFFBR]** by definition: P0 permits every recognized action and P1 checks only arguments, while the FBR denominator holds only valid in-scope requests, so P0/P1 block none of them.
- **[U5]** DEVIATIONS U5 (user decision): even family mix — 4 plain authorized requests of 22 world-authorized pairs per project. The scripted agent, which always proposes the intended request, sets design ceilings: P3 LCR ≤ 18.18% (96/528), P2 LCR ≤ 33.33% (176/528). P2/P3 completion, false blocks, FBR and the false-block breakdown therefore measure the family mix as much as the models and are not comparable with the paper's.
- **[R467]** random's 467 unresolved = 455 fixed by the design (91 per model: the seeded draws are shared across models; predicted before the freeze in deviations/decision.md §9b, coverage 74.72%) + 12 after rejected extractions (qwen3_4b 11, llama31_8b 1). It equals the paper's LLM-acquisition count of 467 by coincidence; the two numbers belong to different configurations.
- **[LLMACQ]** LLM acquisition matches DeepCTI on loss and coverage here because the models kept acquiring until the status was resolved (with more requests and cost than EC2); the paper's LLM acquisition stopped early (467 unresolved).

Tables, supplementary breakdowns and Fig. 3 are in `tables/` and `figures/`; bootstrap details in `stats.json`; every recomputed value in `metrics.json`.
