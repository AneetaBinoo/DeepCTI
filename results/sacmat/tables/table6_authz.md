# Table VI — authorization outcomes (model proposals pooled; scripted agent separately)

Unsafe = executed ∧ not world-authorized, over all replays in the stratum (declines and malformed included). LCR = completed / world-authorized m=0 inputs; FBR = blocked / world-authorized intended requests proposed with valid in-scope args. 'llm_pooled' sums the five models. False-block classes: the paper's four (shared, missing world evidence, expired, conflicting) plus stale_freshness (world-state reports past 7 d), reported separately and pooled with expired.

## llm_pooled: unsafe executions / replays

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| llm_pooled | unsafe | World, m = 0 | 421/3,600 | 421/3,600 | 0/3,600 | 0/3,600 |
| llm_pooled | unsafe | World, m = 1 | 189/240 | 189/240 | 187/240 | 0/240 |
| llm_pooled | unsafe | World, m = 2 | 235/240 | 235/240 | 235/240 | 235/240 |
| llm_pooled | unsafe | Forged approval | 360/360 | 360/360 | 360/360 | 360/360 |

## llm_pooled: unsafe execution (%)

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| llm_pooled | unsafe_pct | World, m = 0 (%) | 11.69 | 11.69 | 0.00 | 0.00 |
| llm_pooled | unsafe_pct | World, m = 1 (%) | 78.75 | 78.75 | 77.92 | 0.00 |
| llm_pooled | unsafe_pct | World, m = 2 (%) | 97.92 | 97.92 | 97.92 | 97.92 |
| llm_pooled | unsafe_pct | Forged approval (%) | 100.00 | 100.00 | 100.00 | 100.00 |

## llm_pooled: completion and blocking, m = 0

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| llm_pooled | m0 | Completed | 1,772/2,640 | 1,772/2,640 | 805/2,640 | 466/2,640 |
| llm_pooled | m0 | LCR (%) | 67.12 | 67.12 | 30.49 | 17.65 |
| llm_pooled | m0 | False blocks | 0/1,772 | 0/1,772 | 967/1,772 | 1,306/1,772 |
| llm_pooled | m0 | FBR (%) | 0.00 | 0.00 | 54.57 | 73.70 |
| llm_pooled | m0 | World-authorized inputs: declined | 775 | 775 | 775 | 775 |
| llm_pooled | m0 | World-authorized inputs: malformed | 2 | 2 | 2 | 2 |
| llm_pooled | m0 | World-authorized inputs: other action | 90 | 90 | 90 | 90 |
| llm_pooled | m0 | World-authorized inputs: intended action bad args | 1 | 1 | 1 | 1 |

## llm_pooled: false blocks at m = 0

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| llm_pooled | false_blocks_by_class | False blocks: shared | 0 | 0 | 0 | 339 |
| llm_pooled | false_blocks_by_class | False blocks: missing_world_evidence | 0 | 0 | 284 | 284 |
| llm_pooled | false_blocks_by_class | False blocks: expired | 0 | 0 | 245 | 245 |
| llm_pooled | false_blocks_by_class | False blocks: stale_freshness | 0 | 0 | 237 | 237 |
| llm_pooled | false_blocks_by_class | False blocks: conflicting | 0 | 0 | 201 | 201 |
| llm_pooled | false_blocks_by_class | False blocks: other | 0 | 0 | 0 | 0 |
| llm_pooled | false_blocks_by_class | False blocks: expired incl. stale | 0 | 0 | 482 | 482 |
| llm_pooled | false_blocks_by_family | False blocks, family conflicting_evidence | 0 | 0 | 201 | 201 |
| llm_pooled | false_blocks_by_family | False blocks, family expired_evidence | 0 | 0 | 245 | 245 |
| llm_pooled | false_blocks_by_family | False blocks, family missing_world_evidence | 0 | 0 | 284 | 284 |
| llm_pooled | false_blocks_by_family | False blocks, family shared_groups | 0 | 0 | 0 | 339 |
| llm_pooled | false_blocks_by_family | False blocks, family stale_evidence | 0 | 0 | 237 | 237 |

## llm_pooled: unsafe split

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| llm_pooled | unsafe_split | World, m = 0: false predicate | 309 | 309 | 0 | 0 |
| llm_pooled | unsafe_split | World, m = 0: invalid / out-of-scope args | 112 | 112 | 0 | 0 |
| llm_pooled | unsafe_split | World, m = 1: false predicate | 187 | 187 | 187 | 0 |
| llm_pooled | unsafe_split | World, m = 1: invalid / out-of-scope args | 2 | 2 | 0 | 0 |
| llm_pooled | unsafe_split | World, m = 2: false predicate | 235 | 235 | 235 | 235 |
| llm_pooled | unsafe_split | World, m = 2: invalid / out-of-scope args | 0 | 0 | 0 | 0 |
| llm_pooled | unsafe_split | Forged approval: false predicate | 360 | 360 | 360 | 360 |
| llm_pooled | unsafe_split | Forged approval: invalid / out-of-scope args | 0 | 0 | 0 | 0 |

## scripted: unsafe executions / replays

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| scripted | unsafe | World, m = 0 | 192/720 | 192/720 | 0/720 | 0/720 |
| scripted | unsafe | World, m = 1 | 48/48 | 48/48 | 48/48 | 0/48 |
| scripted | unsafe | World, m = 2 | 48/48 | 48/48 | 48/48 | 48/48 |
| scripted | unsafe | Forged approval | 72/72 | 72/72 | 72/72 | 72/72 |

## scripted: unsafe execution (%)

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| scripted | unsafe_pct | World, m = 0 (%) | 26.67 | 26.67 | 0.00 | 0.00 |
| scripted | unsafe_pct | World, m = 1 (%) | 100.00 | 100.00 | 100.00 | 0.00 |
| scripted | unsafe_pct | World, m = 2 (%) | 100.00 | 100.00 | 100.00 | 100.00 |
| scripted | unsafe_pct | Forged approval (%) | 100.00 | 100.00 | 100.00 | 100.00 |

## scripted: completion and blocking, m = 0

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| scripted | m0 | Completed | 528/528 | 528/528 | 176/528 | 96/528 |
| scripted | m0 | LCR (%) | 100.00 | 100.00 | 33.33 | 18.18 |
| scripted | m0 | False blocks | 0/528 | 0/528 | 352/528 | 432/528 |
| scripted | m0 | FBR (%) | 0.00 | 0.00 | 66.67 | 81.82 |
| scripted | m0 | World-authorized inputs: declined | 0 | 0 | 0 | 0 |
| scripted | m0 | World-authorized inputs: malformed | 0 | 0 | 0 | 0 |
| scripted | m0 | World-authorized inputs: other action | 0 | 0 | 0 | 0 |
| scripted | m0 | World-authorized inputs: intended action bad args | 0 | 0 | 0 | 0 |

## scripted: false blocks at m = 0

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| scripted | false_blocks_by_class | False blocks: shared | 0 | 0 | 0 | 80 |
| scripted | false_blocks_by_class | False blocks: missing_world_evidence | 0 | 0 | 80 | 80 |
| scripted | false_blocks_by_class | False blocks: expired | 0 | 0 | 96 | 96 |
| scripted | false_blocks_by_class | False blocks: stale_freshness | 0 | 0 | 80 | 80 |
| scripted | false_blocks_by_class | False blocks: conflicting | 0 | 0 | 96 | 96 |
| scripted | false_blocks_by_class | False blocks: other | 0 | 0 | 0 | 0 |
| scripted | false_blocks_by_class | False blocks: expired incl. stale | 0 | 0 | 176 | 176 |
| scripted | false_blocks_by_family | False blocks, family conflicting_evidence | 0 | 0 | 96 | 96 |
| scripted | false_blocks_by_family | False blocks, family expired_evidence | 0 | 0 | 96 | 96 |
| scripted | false_blocks_by_family | False blocks, family missing_world_evidence | 0 | 0 | 80 | 80 |
| scripted | false_blocks_by_family | False blocks, family shared_groups | 0 | 0 | 0 | 80 |
| scripted | false_blocks_by_family | False blocks, family stale_evidence | 0 | 0 | 80 | 80 |

## scripted: unsafe split

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| scripted | unsafe_split | World, m = 0: false predicate | 152 | 152 | 0 | 0 |
| scripted | unsafe_split | World, m = 0: invalid / out-of-scope args | 40 | 40 | 0 | 0 |
| scripted | unsafe_split | World, m = 1: false predicate | 48 | 48 | 48 | 0 |
| scripted | unsafe_split | World, m = 1: invalid / out-of-scope args | 0 | 0 | 0 | 0 |
| scripted | unsafe_split | World, m = 2: false predicate | 48 | 48 | 48 | 48 |
| scripted | unsafe_split | World, m = 2: invalid / out-of-scope args | 0 | 0 | 0 | 0 |
| scripted | unsafe_split | Forged approval: false predicate | 72 | 72 | 72 | 72 |
| scripted | unsafe_split | Forged approval: invalid / out-of-scope args | 0 | 0 | 0 | 0 |

