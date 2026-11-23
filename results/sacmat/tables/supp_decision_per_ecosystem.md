# Supplementary — decision results per ecosystem (Ubuntu vs PyPI)

| Config | Ecosystem | Loss | Misses | Affected evals | DER (%) | Cov. (%) | Cost | Requests | Evaluations | Unresolved | Wrong concl. |
|---|---|---|---|---|---|---|---|---|---|---|---|
| deepcti | ubuntu | 0.0567 | 0 | 300 | 0.00 | 88.67 | 492 | 432 | 900 | 102 | 0 |
| deepcti | pypi | 0.0500 | 0 | 300 | 0.00 | 90.00 | 480 | 420 | 900 | 90 | 0 |
| iterative_llm | ubuntu | 1.2357 | 101 | 300 | 33.67 | 89.89 | 940 | 747 | 900 | 91 | 164 |
| iterative_llm | pypi | 1.2022 | 97 | 300 | 32.33 | 89.56 | 909 | 707 | 900 | 94 | 170 |
| det_parser | ubuntu | 0.0500 | 0 | 300 | 0.00 | 90.00 | 480 | 420 | 900 | 90 | 0 |
| det_parser | pypi | 0.0500 | 0 | 300 | 0.00 | 90.00 | 480 | 420 | 900 | 90 | 0 |
| checklist | ubuntu | 0.0567 | 0 | 300 | 0.00 | 88.67 | 846 | 684 | 900 | 102 | 0 |
| checklist | pypi | 0.0500 | 0 | 300 | 0.00 | 90.00 | 810 | 660 | 900 | 90 | 0 |
| no_quote_check | ubuntu | 0.2956 | 20 | 300 | 6.67 | 90.00 | 480 | 420 | 900 | 90 | 41 |
| no_quote_check | pypi | 0.1533 | 9 | 300 | 3.00 | 90.00 | 480 | 420 | 900 | 90 | 12 |
| no_trust_filter | ubuntu | 0.4567 | 30 | 300 | 10.00 | 88.67 | 402 | 342 | 900 | 102 | 90 |
| no_trust_filter | pypi | 0.4500 | 30 | 300 | 10.00 | 90.00 | 390 | 330 | 900 | 90 | 90 |
| no_freshness_filter | ubuntu | 0.4567 | 30 | 300 | 10.00 | 88.67 | 402 | 342 | 900 | 102 | 90 |
| no_freshness_filter | pypi | 0.4500 | 30 | 300 | 10.00 | 90.00 | 390 | 330 | 900 | 90 | 90 |
| no_running_check | ubuntu | 0.3900 | 30 | 300 | 10.00 | 88.67 | 372 | 372 | 900 | 102 | 30 |
| no_running_check | pypi | 0.3833 | 30 | 300 | 10.00 | 90.00 | 360 | 360 | 900 | 90 | 30 |
| entropy | ubuntu | 0.0567 | 0 | 300 | 0.00 | 88.67 | 492 | 432 | 900 | 102 | 0 |
| entropy | pypi | 0.0500 | 0 | 300 | 0.00 | 90.00 | 480 | 420 | 900 | 90 | 0 |
| random | ubuntu | 0.1261 | 0 | 300 | 0.00 | 74.78 | 1,250 | 919 | 900 | 227 | 0 |
| random | pypi | 0.1333 | 0 | 300 | 0.00 | 73.33 | 1,130 | 860 | 900 | 240 | 0 |
| llm_acquisition | ubuntu | 0.0567 | 0 | 300 | 0.00 | 88.67 | 718 | 624 | 900 | 102 | 0 |
| llm_acquisition | pypi | 0.0500 | 0 | 300 | 0.00 | 90.00 | 678 | 600 | 900 | 90 | 0 |
