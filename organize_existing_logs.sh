#!/usr/bin/env bash
set -euo pipefail

# Safely organizes any older flat logs sitting directly inside:
#   /Users/jose/Documents/Scripts and settings/MultiFX_audit_logs/
# into the dedicated approach subdirectories (including lms/ and memory/ telemetry folders):
#   - logs_pipeline/{latest_stages,runs,lms,memory}
#   - logs_aider/{runs,lms,memory,legacy_commands_backup}
#   - logs_cloud/

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_ROOT="${MULTIFX_AUDIT_ROOT:-$SCRIPT_DIR}"

mkdir -p \
  "$AUDIT_ROOT/logs_pipeline/latest_stages" \
  "$AUDIT_ROOT/logs_pipeline/runs" \
  "$AUDIT_ROOT/logs_pipeline/lms" \
  "$AUDIT_ROOT/logs_pipeline/memory" \
  "$AUDIT_ROOT/logs_aider/runs" \
  "$AUDIT_ROOT/logs_aider/lms" \
  "$AUDIT_ROOT/logs_aider/memory" \
  "$AUDIT_ROOT/logs_aider/legacy_commands_backup" \
  "$AUDIT_ROOT/logs_cloud" \
  "$AUDIT_ROOT/logs_static_triage/latest_batches" \
  "$AUDIT_ROOT/logs_static_triage/runs" \
  "$AUDIT_ROOT/logs_static_triage/lms" \
  "$AUDIT_ROOT/logs_static_triage/memory" \
  "$AUDIT_ROOT/logs_adversarial/runs" \
  "$AUDIT_ROOT/logs_adversarial/lms" \
  "$AUDIT_ROOT/logs_adversarial/memory"

moved_count=0

shopt -s nullglob

# 1. Move root stage_*.json -> logs_pipeline/latest_stages/
for f in "$AUDIT_ROOT"/stage_*.json; do
  mv "$f" "$AUDIT_ROOT/logs_pipeline/latest_stages/"
  echo "[Pipeline] Moved $(basename "$f") -> logs_pipeline/latest_stages/"
  moved_count=$((moved_count + 1))
done

# 2. Move root full_audit_report*.md -> logs_pipeline/
for f in "$AUDIT_ROOT"/full_audit_report*.md; do
  mv "$f" "$AUDIT_ROOT/logs_pipeline/"
  echo "[Pipeline] Moved $(basename "$f") -> logs_pipeline/"
  moved_count=$((moved_count + 1))
done

# 3. Move root aider_stage_*.md -> logs_aider/
for f in "$AUDIT_ROOT"/aider_stage_*.md; do
  mv "$f" "$AUDIT_ROOT/logs_aider/"
  echo "[Aider]    Moved $(basename "$f") -> logs_aider/"
  moved_count=$((moved_count + 1))
done

# 4. Move root .aider.chat.history.md / .aider.input.history -> logs_aider/
for f in "$AUDIT_ROOT"/.aider.chat.history.md "$AUDIT_ROOT"/.aider.input.history; do
  if [[ -f "$f" ]]; then
    mv "$f" "$AUDIT_ROOT/logs_aider/"
    echo "[Aider]    Moved $(basename "$f") -> logs_aider/"
    moved_count=$((moved_count + 1))
  fi
done

# 5. Archive legacy root stage_0*.md & stage*command files into logs_aider/legacy_commands_backup/
for f in "$AUDIT_ROOT"/stage_0*.md "$AUDIT_ROOT"/stage*command; do
  if [[ -f "$f" ]]; then
    mv "$f" "$AUDIT_ROOT/logs_aider/legacy_commands_backup/"
    echo "[Legacy]   Archived $(basename "$f") -> logs_aider/legacy_commands_backup/"
    moved_count=$((moved_count + 1))
  fi
done

shopt -u nullglob

echo ""
echo "[OK] Log directory organization complete ($moved_count item(s) relocated)."
echo "     Approach 1 (Pipeline): $AUDIT_ROOT/logs_pipeline/ (+ lms/ & memory/)"
echo "     Approach 2 (Aider):    $AUDIT_ROOT/logs_aider/ (+ lms/ & memory/)"
echo "     Approach 3 (Cloud):         $AUDIT_ROOT/logs_cloud/"
echo "     Mode A (Static Triage):     $AUDIT_ROOT/logs_static_triage/ (+ lms/ & memory/)"
echo "     Mode B (Adversarial):       $AUDIT_ROOT/logs_adversarial/ (+ lms/ & memory/)"
