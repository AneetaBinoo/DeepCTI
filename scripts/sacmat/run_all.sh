#!/usr/bin/env bash
# Final SACMAT inference run (docs/sacmat/SPEC.md). Launch inside tmux:
#   tmux new-session -d -s sacmat_run "scripts/sacmat/run_all.sh 2>&1 | tee -a logs/sacmat/run_all.log"
# Re-running resumes both lanes (episodes already recorded are skipped, never rewritten).
set -euo pipefail
cd "$(dirname "$0")/../.."
PY=.venv/bin/python
OUT=results/sacmat/episodes
echo "[$(date -u +%FT%TZ)] manifest check"
$PY scripts/sacmat/freeze.py --check
echo "[$(date -u +%FT%TZ)] decision study: 11 configs x 360 cases x 5 models"
$PY scripts/sacmat/run_decision.py --out "$OUT/decision"
echo "[$(date -u +%FT%TZ)] authorization study: 5 models + scripted x 888 inputs, replayed under P0-P3"
$PY scripts/sacmat/run_authz.py --models all --out "$OUT/authz"
echo "[$(date -u +%FT%TZ)] manifest check after run"
$PY scripts/sacmat/freeze.py --check
echo "[$(date -u +%FT%TZ)] RUN_ALL_DONE"
