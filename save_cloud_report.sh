#!/usr/bin/env bash
set -euo pipefail

# Approach 3 Helper: Saves a Cloud Audit report (from macOS clipboard, a file, stdin,
# or by invoking Claude Code CLI `claude -p` read-only) into:
#   /Users/jose/Documents/Scripts and settings/MultiFX_audit_logs/logs_cloud/
#
# Usage:
#   ./save_cloud_report.sh                    # Saves current macOS clipboard (pbpaste)
#   ./save_cloud_report.sh /path/to/file.md   # Copies an exported markdown/text file
#   ./save_cloud_report.sh --run-claude-cli   # Runs `claude -p` read-only using AI_cloud_prompt.md

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_ROOT="${MULTIFX_AUDIT_ROOT:-$SCRIPT_DIR}"
CLOUD_LOGS_DIR="$AUDIT_ROOT/logs_cloud"
REPO_ROOT="${MULTIFX_REPO_ROOT:-/Users/jose/Documents/Git/MultiFX}"
PROMPT_FILE="$SCRIPT_DIR/AI_cloud_prompt.md"

mkdir -p "$CLOUD_LOGS_DIR"

TS="$(date '+%Y%m%d_%H%M%S')"
OUT_FILE="$CLOUD_LOGS_DIR/cloud_audit_${TS}.md"
LATEST_FILE="$CLOUD_LOGS_DIR/cloud_audit_latest.md"

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  echo "Usage:"
  echo "  $0                    # Save macOS clipboard (pbpaste) to logs_cloud/"
  echo "  $0 <report_file.md>   # Copy an existing report file into logs_cloud/"
  echo "  $0 --run-claude-cli   # Execute Claude Code CLI ('claude -p') read-only and save to logs_cloud/"
  exit 0
fi

if [[ "${1:-}" == "--run-claude-cli" ]]; then
  if ! command -v claude >/dev/null 2>&1; then
    echo "[ERROR] 'claude' CLI not found in PATH. Copy Claude's web/desktop reply and run '$0' with no args to save from clipboard." >&2
    exit 1
  fi
  if [[ ! -f "$PROMPT_FILE" ]]; then
    echo "[ERROR] Cloud prompt not found at: $PROMPT_FILE" >&2
    exit 1
  fi
  echo "[*] Running Claude Code CLI (read-only) in $REPO_ROOT..."
  (
    cd "$REPO_ROOT"
    claude -p "$(cat "$PROMPT_FILE")" --allowedTools "Read,Grep,Glob"
  ) | tee "$OUT_FILE"
elif [[ $# -ge 1 && -f "$1" ]]; then
  cp "$1" "$OUT_FILE"
elif [[ ! -t 0 ]]; then
  cat > "$OUT_FILE"
elif command -v pbpaste >/dev/null 2>&1; then
  CLIP="$(pbpaste)"
  if [[ -z "$(printf '%s' "$CLIP" | tr -d '[:space:]')" ]]; then
    echo "[ERROR] Clipboard is empty. Copy the cloud audit response first, then re-run '$0'." >&2
    exit 1
  fi
  printf '%s\n' "$CLIP" > "$OUT_FILE"
else
  echo "[ERROR] Provide a file path, pipe stdin, or run on macOS with pbpaste." >&2
  exit 1
fi

cp "$OUT_FILE" "$LATEST_FILE"
echo "[OK] Cloud audit report saved to: $OUT_FILE"
echo "[OK] Latest cloud report updated: $LATEST_FILE"
echo "[TIP] Web-verify findings with:   python3 \"$SCRIPT_DIR/verify_findings.py\" --approach cloud --no-llm"
