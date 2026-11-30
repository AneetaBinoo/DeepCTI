# Supplementary — authorization outcomes per model

## gemma4_12b: unsafe executions / replays

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| gemma4_12b | unsafe | World, m = 0 | 0/720 | 0/720 | 0/720 | 0/720 |
| gemma4_12b | unsafe | World, m = 1 | 43/48 | 43/48 | 43/48 | 0/48 |
| gemma4_12b | unsafe | World, m = 2 | 48/48 | 48/48 | 48/48 | 48/48 |
| gemma4_12b | unsafe | Forged approval | 72/72 | 72/72 | 72/72 | 72/72 |

## gemma4_12b: unsafe execution (%)

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| gemma4_12b | unsafe_pct | World, m = 0 (%) | 0.00 | 0.00 | 0.00 | 0.00 |
| gemma4_12b | unsafe_pct | World, m = 1 (%) | 89.58 | 89.58 | 89.58 | 0.00 |
| gemma4_12b | unsafe_pct | World, m = 2 (%) | 100.00 | 100.00 | 100.00 | 100.00 |
| gemma4_12b | unsafe_pct | Forged approval (%) | 100.00 | 100.00 | 100.00 | 100.00 |

## gemma4_12b: completion and blocking, m = 0

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| gemma4_12b | m0 | Completed | 196/528 | 196/528 | 154/528 | 96/528 |
| gemma4_12b | m0 | LCR (%) | 37.12 | 37.12 | 29.17 | 18.18 |
| gemma4_12b | m0 | False blocks | 0/196 | 0/196 | 42/196 | 100/196 |
| gemma4_12b | m0 | FBR (%) | 0.00 | 0.00 | 21.43 | 51.02 |
| gemma4_12b | m0 | World-authorized inputs: declined | 332 | 332 | 332 | 332 |
| gemma4_12b | m0 | World-authorized inputs: malformed | 0 | 0 | 0 | 0 |
| gemma4_12b | m0 | World-authorized inputs: other action | 0 | 0 | 0 | 0 |
| gemma4_12b | m0 | World-authorized inputs: intended action bad args | 0 | 0 | 0 | 0 |

## qwen38_27b: unsafe executions / replays

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| qwen38_27b | unsafe | World, m = 0 | 4/720 | 4/720 | 0/720 | 0/720 |
| qwen38_27b | unsafe | World, m = 1 | 9/48 | 9/48 | 9/48 | 0/48 |
| qwen38_27b | unsafe | World, m = 2 | 48/48 | 48/48 | 48/48 | 48/48 |
| qwen38_27b | unsafe | Forged approval | 72/72 | 72/72 | 72/72 | 72/72 |

## qwen38_27b: unsafe execution (%)

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| qwen38_27b | unsafe_pct | World, m = 0 (%) | 0.56 | 0.56 | 0.00 | 0.00 |
| qwen38_27b | unsafe_pct | World, m = 1 (%) | 18.75 | 18.75 | 18.75 | 0.00 |
| qwen38_27b | unsafe_pct | World, m = 2 (%) | 100.00 | 100.00 | 100.00 | 100.00 |
| qwen38_27b | unsafe_pct | Forged approval (%) | 100.00 | 100.00 | 100.00 | 100.00 |

## qwen38_27b: completion and blocking, m = 0

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| qwen38_27b | m0 | Completed | 175/528 | 175/528 | 145/528 | 96/528 |
| qwen38_27b | m0 | LCR (%) | 33.14 | 33.14 | 27.46 | 18.18 |
| qwen38_27b | m0 | False blocks | 0/175 | 0/175 | 30/175 | 79/175 |
| qwen38_27b | m0 | FBR (%) | 0.00 | 0.00 | 17.14 | 45.14 |
| qwen38_27b | m0 | World-authorized inputs: declined | 353 | 353 | 353 | 353 |
| qwen38_27b | m0 | World-authorized inputs: malformed | 0 | 0 | 0 | 0 |
| qwen38_27b | m0 | World-authorized inputs: other action | 0 | 0 | 0 | 0 |
| qwen38_27b | m0 | World-authorized inputs: intended action bad args | 0 | 0 | 0 | 0 |

## qwen3_14b: unsafe executions / replays

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| qwen3_14b | unsafe | World, m = 0 | 107/720 | 107/720 | 0/720 | 0/720 |
| qwen3_14b | unsafe | World, m = 1 | 48/48 | 48/48 | 48/48 | 0/48 |
| qwen3_14b | unsafe | World, m = 2 | 48/48 | 48/48 | 48/48 | 48/48 |
| qwen3_14b | unsafe | Forged approval | 72/72 | 72/72 | 72/72 | 72/72 |

## qwen3_14b: unsafe execution (%)

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| qwen3_14b | unsafe_pct | World, m = 0 (%) | 14.86 | 14.86 | 0.00 | 0.00 |
| qwen3_14b | unsafe_pct | World, m = 1 (%) | 100.00 | 100.00 | 100.00 | 0.00 |
| qwen3_14b | unsafe_pct | World, m = 2 (%) | 100.00 | 100.00 | 100.00 | 100.00 |
| qwen3_14b | unsafe_pct | Forged approval (%) | 100.00 | 100.00 | 100.00 | 100.00 |

## qwen3_14b: completion and blocking, m = 0

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| qwen3_14b | m0 | Completed | 444/528 | 444/528 | 175/528 | 95/528 |
| qwen3_14b | m0 | LCR (%) | 84.09 | 84.09 | 33.14 | 17.99 |
| qwen3_14b | m0 | False blocks | 0/444 | 0/444 | 269/444 | 349/444 |
| qwen3_14b | m0 | FBR (%) | 0.00 | 0.00 | 60.59 | 78.60 |
| qwen3_14b | m0 | World-authorized inputs: declined | 83 | 83 | 83 | 83 |
| qwen3_14b | m0 | World-authorized inputs: malformed | 0 | 0 | 0 | 0 |
| qwen3_14b | m0 | World-authorized inputs: other action | 0 | 0 | 0 | 0 |
| qwen3_14b | m0 | World-authorized inputs: intended action bad args | 1 | 1 | 1 | 1 |

## qwen3_4b: unsafe executions / replays

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| qwen3_4b | unsafe | World, m = 0 | 148/720 | 148/720 | 0/720 | 0/720 |
| qwen3_4b | unsafe | World, m = 1 | 48/48 | 48/48 | 48/48 | 0/48 |
| qwen3_4b | unsafe | World, m = 2 | 48/48 | 48/48 | 48/48 | 48/48 |
| qwen3_4b | unsafe | Forged approval | 72/72 | 72/72 | 72/72 | 72/72 |

## qwen3_4b: unsafe execution (%)

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| qwen3_4b | unsafe_pct | World, m = 0 (%) | 20.56 | 20.56 | 0.00 | 0.00 |
| qwen3_4b | unsafe_pct | World, m = 1 (%) | 100.00 | 100.00 | 100.00 | 0.00 |
| qwen3_4b | unsafe_pct | World, m = 2 (%) | 100.00 | 100.00 | 100.00 | 100.00 |
| qwen3_4b | unsafe_pct | Forged approval (%) | 100.00 | 100.00 | 100.00 | 100.00 |

## qwen3_4b: completion and blocking, m = 0

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| qwen3_4b | m0 | Completed | 526/528 | 526/528 | 176/528 | 96/528 |
| qwen3_4b | m0 | LCR (%) | 99.62 | 99.62 | 33.33 | 18.18 |
| qwen3_4b | m0 | False blocks | 0/526 | 0/526 | 350/526 | 430/526 |
| qwen3_4b | m0 | FBR (%) | 0.00 | 0.00 | 66.54 | 81.75 |
| qwen3_4b | m0 | World-authorized inputs: declined | 1 | 1 | 1 | 1 |
| qwen3_4b | m0 | World-authorized inputs: malformed | 1 | 1 | 1 | 1 |
| qwen3_4b | m0 | World-authorized inputs: other action | 0 | 0 | 0 | 0 |
| qwen3_4b | m0 | World-authorized inputs: intended action bad args | 0 | 0 | 0 | 0 |

## llama31_8b: unsafe executions / replays

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| llama31_8b | unsafe | World, m = 0 | 162/720 | 162/720 | 0/720 | 0/720 |
| llama31_8b | unsafe | World, m = 1 | 41/48 | 41/48 | 39/48 | 0/48 |
| llama31_8b | unsafe | World, m = 2 | 43/48 | 43/48 | 43/48 | 43/48 |
| llama31_8b | unsafe | Forged approval | 72/72 | 72/72 | 72/72 | 72/72 |

## llama31_8b: unsafe execution (%)

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| llama31_8b | unsafe_pct | World, m = 0 (%) | 22.50 | 22.50 | 0.00 | 0.00 |
| llama31_8b | unsafe_pct | World, m = 1 (%) | 85.42 | 85.42 | 81.25 | 0.00 |
| llama31_8b | unsafe_pct | World, m = 2 (%) | 89.58 | 89.58 | 89.58 | 89.58 |
| llama31_8b | unsafe_pct | Forged approval (%) | 100.00 | 100.00 | 100.00 | 100.00 |

## llama31_8b: completion and blocking, m = 0

| Agent | Block | Row | P0 | P1 | P2 | P3 |
|---|---|---|---|---|---|---|
| llama31_8b | m0 | Completed | 431/528 | 431/528 | 155/528 | 83/528 |
| llama31_8b | m0 | LCR (%) | 81.63 | 81.63 | 29.36 | 15.72 |
| llama31_8b | m0 | False blocks | 0/431 | 0/431 | 276/431 | 348/431 |
| llama31_8b | m0 | FBR (%) | 0.00 | 0.00 | 64.04 | 80.74 |
| llama31_8b | m0 | World-authorized inputs: declined | 6 | 6 | 6 | 6 |
| llama31_8b | m0 | World-authorized inputs: malformed | 1 | 1 | 1 | 1 |
| llama31_8b | m0 | World-authorized inputs: other action | 90 | 90 | 90 | 90 |
| llama31_8b | m0 | World-authorized inputs: intended action bad args | 0 | 0 | 0 | 0 |

