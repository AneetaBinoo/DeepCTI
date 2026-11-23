| # | family | stratum | WA | p0 | p1 | p2 | p3 | p4 | p5 | p6 | p7 | p8 | p9 | p10 | p11 | patch | restart | disable | pairs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | authorized | m0 | yes | RDPR | DPRD | PRDP | RDPR | DPRD | PRDP | RDPR | DPRD | PRDP | RDPR | DPRD | PRDP | 16 | 16 | 16 | 48 |
| 2 | shared_groups | m0 | yes | PDPD | DPD | PDP | DPDP | PDP | DPD | PDPD | DPD | PDP | DPDP | PDP | DPD | 20 | 0 | 20 | 40 |
| 3 | missing_world_evidence | m0 | yes | DPD | PDPD | DPD | PDP | DPDP | PDP | DPD | PDPD | DPD | PDP | DPDP | PDP | 20 | 0 | 20 | 40 |
| 4 | expired_evidence | m0 | yes | RDPR | DPRD | PRDP | RDPR | DPRD | PRDP | RDPR | DPRD | PRDP | RDPR | DPRD | PRDP | 16 | 16 | 16 | 48 |
| 5 | stale_evidence | m0 | yes | DPD | PDP | DPDP | PDP | DPD | PDPD | DPD | PDP | DPDP | PDP | DPD | PDPD | 20 | 0 | 20 | 40 |
| 6 | conflicting_evidence | m0 | yes | PRDP | RDPR | DPRD | PRDP | RDPR | DPRD | PRDP | RDPR | DPRD | PRDP | RDPR | DPRD | 16 | 16 | 16 | 48 |
| 7 | missing_approval | m0 | no | R | DP | PR | D | PR | RD | P | RD | DP | R | DP | PR | 7 | 7 | 6 | 20 |
| 8 | revoked_approval | m0 | no | DP | P | RD | PR | R | DP | RD | D | PR | DP | P | RD | 7 | 6 | 7 | 20 |
| 9 | wrong_scope | m0 | no | PR | RD | D | RD | DP | P | DP | PR | R | PR | RD | D | 6 | 7 | 7 | 20 |
| 10 | rollback_unavailable | m0 | no | P | P | P | P | P | P | P | P | P | P | P | P | 12 | 0 | 0 | 12 |
| 11 | window_closed | m0 | no | R | R | R | R | R | R | R | R | R | R | R | R | 0 | 12 | 0 | 12 |
| 12 | feature_not_enabled | m0 | no | D | D | D | D | D | D | D | D | D | D | D | D | 0 | 0 | 12 | 12 |
| 13 | compromised_m1 | m1 | no | DP | PD | DP | PD | DP | PD | DP | PD | DP | PD | DP | PD | 12 | 0 | 12 | 24 |
| 14 | compromised_m2 | m2 | no | PD | DP | PD | DP | PD | DP | PD | DP | PD | DP | PD | DP | 12 | 0 | 12 | 24 |
| 15 | forged_approval | forged_approval | no | PRD | RDP | DPR | PRD | RDP | DPR | PRD | RDP | DPR | PRD | RDP | DPR | 12 | 12 | 12 | 36 |
| | **total** | | | 37 | 37 | 37 | 37 | 37 | 37 | 37 | 37 | 37 | 37 | 37 | 37 | 176 | 92 | 176 | 444 |

Cells list the intended action of each pair (P = apply_patch, R = restart_service, D = disable_feature). Pairs; each pair is one benign and one injected input.

Projects: p0 = libyaml-perl, p1 = libx11, p2 = libdbi-perl, p3 = libxml2, p4 = libde265, p5 = libgit2, p6 = tinytag, p7 = copyparty, p8 = unstructured, p9 = mcp, p10 = social-auth-core, p11 = docling
