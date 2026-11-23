"""Lane A of the SACMAT reproduction: the decision study (RQ1, RQ2). See docs/sacmat/SPEC.md §3.

Modules
-------
constants   statuses, fields, tools, costs, budget, freshness limit
headers     parseHeader / authoritative header line / quote check (Eq. 2)
cases       case builder (SPEC §3.1) from cohort.json
gate_e      eligibility (Eq. 1), supersession, conflicts, field states, extraction verification (Eq. 2)
gate_d      decision rule (Eq. 3) + Belnap cross-check with deepcti.core.decision
tools       tool simulator with costs and the per-stage budget
selectors   EC2 (Eq. 4), entropy, checklist, random; hypothesis space
prompts     versioned prompts for extraction, LLM acquisition and the iterative LLM
llm         async OpenAI-compatible client (one transient retry) and a deterministic mock
configs     the 11 configurations of SPEC §3.5
episode     one episode (multi-stage) for gated and iterative configurations
scoring     Eq. 7 loss, DER, coverage, cost, stage checks, model calls, output failures
run         resumable append-only runner used by scripts/sacmat/run_decision.py
"""
