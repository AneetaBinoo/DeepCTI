#!/usr/bin/env bash
# Serve the SACMAT panel (docs/sacmat/SPEC.md §5) with vLLM in tmux session `sacmat_vllm`, one window per model.
# bf16, --max-model-len 8192 (the paper's context), prefix caching on. Usage: serve_models.sh [model_name]
set -euo pipefail
VLLM_PY="${VLLM_PYTHON:-/home/student/.conda/envs/falcon/bin/python}"
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
LOG_DIR="$ROOT/logs/sacmat/vllm"
SESSION=sacmat_vllm
mkdir -p "$LOG_DIR"
# name|hf_id|gpu|port|gpu_mem_util|extra args
SPECS=(
  "qwen38_27b|Qwen/Qwen3.8-27B|0|8427|0.90|--gdn-prefill-backend triton"
  "gemma4_12b|google/gemma-4-12B-it|1|8412|0.90|--limit-mm-per-prompt.image 0 --limit-mm-per-prompt.audio 0"
  "qwen3_14b|Qwen/Qwen3-14B|2|8414|0.90|"
  "qwen3_4b|Qwen/Qwen3-4B|3|8402|0.40|"
  "llama31_8b|meta-llama/Llama-3.1-8B-Instruct|3|8408|0.45|"
)
tmux has-session -t "$SESSION" 2>/dev/null || tmux new-session -d -s "$SESSION" -n init
for spec in "${SPECS[@]}"; do
  IFS='|' read -r name hf gpu port util extra <<< "$spec"
  if [[ -n "${1:-}" && "$1" != "$name" ]]; then continue; fi
  cmd="CUDA_VISIBLE_DEVICES=$gpu VLLM_USE_FLASHINFER_SAMPLER=0 $VLLM_PY -m vllm.entrypoints.openai.api_server \
--model $hf --served-model-name $name --port $port --host 127.0.0.1 --dtype bfloat16 --max-model-len 8192 \
--gpu-memory-utilization $util --enable-prefix-caching --seed 17 $extra 2>&1 | tee $LOG_DIR/$name.log"
  tmux new-window -t "$SESSION" -n "$name" "bash -lc '$cmd; exec bash'"
  # instances sharing GPU 3 start one after another (each checks free memory at startup)
  if [[ "$gpu" == "3" ]]; then
    until grep -qE "Application startup complete|initialization failed|Error" "$LOG_DIR/$name.log" 2>/dev/null; do sleep 5; done
  fi
done
