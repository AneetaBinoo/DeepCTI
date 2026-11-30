# Table IV — decision results (per configuration, all models pooled)

Loss = mean Eq. 7 loss; misses = conclusive fixed/not_affected on affected evaluations; coverage = evaluations without output failure ending in a conclusive status; cost = weighted tool units summed over stages; requests = tool calls.

| Configuration | Loss | Misses | Affected evals | DER (%) | Cov. (%) | Cost | Requests | Evaluations | Unresolved | Wrong conclusive | Model calls |
|---|---|---|---|---|---|---|---|---|---|---|---|
| DeepCTI | 0.0533 | 0 | 600 | 0.00 | 89.33 | 972 | 852 | 1,800 | 192 | 0 | 293 |
| Iterative LLM | 1.2189 | 198 | 600 | 33.00 | 89.72 | 1,849 | 1,454 | 1,800 | 185 | 334 | 3,434 |
| Deterministic parser | 0.0500 | 0 | 600 | 0.00 | 90.00 | 960 | 840 | 1,800 | 180 | 0 | 0 |
| Checklist | 0.0533 | 0 | 600 | 0.00 | 89.33 | 1,656 | 1,344 | 1,800 | 192 | 0 | 293 |
| No quote check | 0.2244 | 29 | 600 | 4.83 | 90.00 | 960 | 840 | 1,800 | 180 | 53 | 240 |
| No trust filter | 0.4533 | 60 | 600 | 10.00 | 89.33 | 792 | 672 | 1,800 | 192 | 180 | 293 |
| No freshness filter | 0.4533 | 60 | 600 | 10.00 | 89.33 | 792 | 672 | 1,800 | 192 | 180 | 293 |
| No running check | 0.3867 | 60 | 600 | 10.00 | 89.33 | 732 | 732 | 1,800 | 192 | 60 | 293 |
