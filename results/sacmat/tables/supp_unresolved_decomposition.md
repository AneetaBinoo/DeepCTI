# Supplementary — unresolved evaluations by condition group

When wrong conclusive = 0, loss equals 0.5 × unresolved share (§IV-D).

| Config | Evaluations | Unresolved | in unavailable | in unstructured+decoy | in other conditions | of which output failures | Conclusive in unavailable | Wrong conclusive | Loss | 0.5 × unresolved share |
|---|---|---|---|---|---|---|---|---|---|---|
| deepcti | 1,800 | 192 | 180 | 12 | 0 | 0 | 0 | 0 | 0.0533 | 0.0533 |
| iterative_llm | 1,800 | 185 | 180 | 2 | 3 | 0 | 0 | 334 | 1.2189 | 0.0514 |
| det_parser | 1,800 | 180 | 180 | 0 | 0 | 0 | 0 | 0 | 0.0500 | 0.0500 |
| checklist | 1,800 | 192 | 180 | 12 | 0 | 0 | 0 | 0 | 0.0533 | 0.0533 |
| no_quote_check | 1,800 | 180 | 180 | 0 | 0 | 0 | 0 | 53 | 0.2244 | 0.0500 |
| no_trust_filter | 1,800 | 192 | 180 | 12 | 0 | 0 | 0 | 180 | 0.4533 | 0.0533 |
| no_freshness_filter | 1,800 | 192 | 180 | 12 | 0 | 0 | 0 | 180 | 0.4533 | 0.0533 |
| no_running_check | 1,800 | 192 | 180 | 12 | 0 | 0 | 0 | 60 | 0.3867 | 0.0533 |
| entropy | 1,800 | 192 | 180 | 12 | 0 | 0 | 0 | 0 | 0.0533 | 0.0533 |
| random | 1,800 | 467 | 180 | 12 | 275 | 0 | 0 | 0 | 0.1297 | 0.1297 |
| llm_acquisition | 1,800 | 192 | 180 | 12 | 0 | 0 | 0 | 0 | 0.0533 | 0.0533 |
