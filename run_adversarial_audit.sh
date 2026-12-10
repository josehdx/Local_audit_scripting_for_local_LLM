#!/usr/bin/env bash
set -euo pipefail

# Mode B Launcher: Adversarial Verification (Hunter vs. Fresh-Context Skeptic on port 1235).
# Stores ALL audit outputs, SARIF, LM Studio server logs, and macOS memory telemetry under:
#   /Users/jose/Documents/Scripts and settings/MultiFX_audit_logs/logs_adversarial/
#
# Usage:
#   ./run_adversarial_audit.sh --seed-from static_triage --model qwen2.5-coder-14b-instruct-mlx
#   ./run_adversarial_audit.sh --seed-from pipeline --model qwen2.5-coder-14b-instruct-mlx
#   ./run_adversarial_audit.sh --files src/core/SystemActions.h,src/dsp/LUTManager.h
#   ./run_adversarial_audit.sh --dry-run --seed-from static_triage
#   ./run_adversarial_audit.sh --fixture

USER_HOME="${HOME:-/Users/jose}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_ROOT="${MULTIFX_AUDIT_ROOT:-$SCRIPT_DIR}"
MODE_LOGS_DIR="$AUDIT_ROOT/logs_adversarial"
LMS_LOGS_DIR="$MODE_LOGS_DIR/lms"
MEM_LOGS_DIR="$MODE_LOGS_DIR/memory"

ENGINE="$SCRIPT_DIR/adversarial_verify.py"
LMS="${LMS_CLI:-$USER_HOME/.lmstudio/bin/lms}"
MODELS_ROOT="${LMS_MODELS_DIR:-$USER_HOME/.lmstudio/models}"
LMS_PORT="${LMS_PORT:-1235}"
API_BASE="${LMS_API_BASE:-http://127.0.0.1:${LMS_PORT}}"
REPO_ROOT="${MULTIFX_REPO_ROOT:-/Users/jose/Documents/Git/MultiFX}"
RULES_FILE="${MULTIFX_AUDIT_RULES:-$REPO_ROOT/AUDIT_RULES.md}"
HW_REF_FILE="${MULTIFX_HW_REF:-$REPO_ROOT/HARDWARE_REF.md}"

REQ_MODEL="${LMS_MODEL_ID:-}"
CTX_OVERRIDE=""
RELOAD_EVERY="${LMS_RELOAD_EVERY:-4}"
MEM_LOG_INTERVAL="${MULTIFX_MEM_INTERVAL:-5}"
STAGE_TIMEOUT="${LMS_STAGE_TIMEOUT:-900}"
DEFAULT_UNATTENDED_MODEL="qwen2.5-coder-14b-instruct-mlx"
UNATTENDED="${MULTIFX_UNATTENDED:-0}"
INTERACTIVE_MENU=0
NO_PREFLIGHT="${MULTIFX_NO_PREFLIGHT:-0}"
PREFLIGHT_VRAM="${MULTIFX_VRAM_LIMIT:-15.5g}"
PROMPT_TIMEOUT="${MULTIFX_PROMPT_TIMEOUT:-15}"
REUSE_LOADED=0
KEEP_LOADED=0
NO_LMS_NEEDED=0
PASSTHROUGH_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --model)
      REQ_MODEL="${2:-}"
      shift 2
      ;;
    --context-length)
      CTX_OVERRIDE="${2:-}"
      shift 2
      ;;
    --reload-every)
      RELOAD_EVERY="${2:-4}"
      shift 2
      ;;
    --mem-interval)
      MEM_LOG_INTERVAL="${2:-5}"
      shift 2
      ;;
    --timeout)
      STAGE_TIMEOUT="${2:-900}"
      shift 2
      ;;
    --reuse-loaded)
      REUSE_LOADED=1
      shift
      ;;
    --keep-loaded)
      KEEP_LOADED=1
      shift
      ;;
    --no-preflight)
      NO_PREFLIGHT=1
      shift
      ;;
    --vram)
      PREFLIGHT_VRAM="${2:-15.5g}"
      shift 2
      ;;
    -y|--yes|--unattended)
      UNATTENDED=1
      shift
      ;;
    --interactive)
      INTERACTIVE_MENU=1
      shift
      ;;
    --dry-run|--fixture)
      NO_LMS_NEEDED=1
      PASSTHROUGH_ARGS+=("$1")
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--seed-from <none|static_triage|pipeline|aider|path>] [--model <id>] [--dry-run|--fixture] [adversarial_verify.py flags...]"
      python3 "$ENGINE" --help
      exit 0
      ;;
    *)
      PASSTHROUGH_ARGS+=("$1")
      shift
      ;;
  esac
done

if [[ ! -f "$ENGINE" ]]; then
  echo "[ERROR] Mode B engine not found at: $ENGINE" >&2
  exit 1
fi

mkdir -p "$MODE_LOGS_DIR/runs" "$LMS_LOGS_DIR" "$MEM_LOGS_DIR"

# [ORACLE-ENGINE-HOOK] ModeB-BashFastCache
if [[ -f "$AUDIT_ROOT/.oracle_state/autotune_profile.env" ]]; then
  # shellcheck disable=SC1090
  source "$AUDIT_ROOT/.oracle_state/autotune_profile.env" 2>/dev/null || true
  RELOAD_EVERY="${LMS_RELOAD_EVERY:-${ORACLE_MODE_B_RELOAD_EVERY:-$RELOAD_EVERY}}"
fi
if (( NO_LMS_NEEDED == 0 )) && [[ " ${PASSTHROUGH_ARGS[*]-} " != *" --no-cache "* && "${MULTIFX_NO_CACHE:-0}" != "1" ]]; then
  _SEED_ARG="none"
  for (( _i=0; _i<${#PASSTHROUGH_ARGS[@]}; _i++ )); do
    if [[ "${PASSTHROUGH_ARGS[$_i]}" == "--seed-from" ]]; then _SEED_ARG="${PASSTHROUGH_ARGS[$((_i+1))]:-none}"; fi
  done
  if python3 "$SCRIPT_DIR/oracle_engine.py" can-skip-lms --mode adversarial --seed-from "$_SEED_ARG" --audit-root "$AUDIT_ROOT" --repo-root "$REPO_ROOT" --model "${REQ_MODEL:-$DEFAULT_UNATTENDED_MODEL}" >/dev/null 2>&1; then
    echo "[ORACLE AST-CACHE] 100% of Mode B cross-file slices unchanged — skipping 9 GB LM Studio load!"
    _FAST_TS="$(date +%Y%m%d_%H%M%S)"
    printf ">>> [%s] AST-CACHE FAST-PATH (Mode B: 100%% cache hit — 0 LLM calls, LM Studio not started, VRAM untouched)
" "$(date "+%Y-%m-%d %H:%M:%S")" > "$LMS_LOGS_DIR/lms_server_${_FAST_TS}_cached.log"
    { printf ">>> [%s] AST-CACHE FAST-PATH (Mode B: 100%% cache hit — 0 LLM calls, VRAM untouched)
" "$(date "+%Y-%m-%d %H:%M:%S")"; sysctl kern.memorystatus_level kern.memorystatus_vm_pressure_level vm.swapusage 2>&1 || true; } > "$MEM_LOGS_DIR/memory_${_FAST_TS}_cached.log"
    [[ ! -f "$LMS_LOGS_DIR/lms_server_latest.log" ]] && cp "$LMS_LOGS_DIR/lms_server_${_FAST_TS}_cached.log" "$LMS_LOGS_DIR/lms_server_latest.log" || true
    [[ ! -f "$MEM_LOGS_DIR/memory_latest.log" ]] && cp "$MEM_LOGS_DIR/memory_${_FAST_TS}_cached.log" "$MEM_LOGS_DIR/memory_latest.log" || true
    python3 "$ENGINE" --repo-root "$REPO_ROOT" --audit-root "$AUDIT_ROOT" --rules "$RULES_FILE" --hw-ref "$HW_REF_FILE" --model "${REQ_MODEL:-$DEFAULT_UNATTENDED_MODEL}" --out-dir "$MODE_LOGS_DIR" ${PASSTHROUGH_ARGS[@]+"${PASSTHROUGH_ARGS[@]}"}
    exit 0
  fi
fi
if (( NO_LMS_NEEDED == 1 )); then
  python3 "$ENGINE" \
    --repo-root "$REPO_ROOT" \
    --audit-root "$AUDIT_ROOT" \
    --out-dir "$MODE_LOGS_DIR" \
    ${PASSTHROUGH_ARGS[@]+"${PASSTHROUGH_ARGS[@]}"}
  exit 0
fi

if (( REUSE_LOADED == 0 )) && [[ ! -x "$LMS" ]]; then
  echo "[ERROR] LM Studio CLI not found at: $LMS" >&2
  exit 1
fi

if [[ ! -f "$RULES_FILE" ]]; then
  echo "[ERROR] Canonical AUDIT_RULES.md not found at: $RULES_FILE" >&2
  exit 1
fi

if (( UNATTENDED == 1 )) || [[ ! -t 0 ]]; then
  REQ_MODEL="${REQ_MODEL:-$DEFAULT_UNATTENDED_MODEL}"
  CTX_OVERRIDE="${CTX_OVERRIDE:-24576}"
fi

# --- v12 Automatic Preflight & Revert Lifecycle (100% unattended via /etc/sudoers.d/multifx_vram) ---
PREFLIGHT_STATE_FILE="${MULTIFX_PREFLIGHT_STATE:-$USER_HOME/.multifx_preflight_state.env}"
OWNED_PREFLIGHT=0

resolve_preflight_script() {
  local cand
  for cand in \
    "${MULTIFX_PREFLIGHT_SCRIPT:-}" \
    "$USER_HOME/Documents/audit_preflight.sh" \
    "$AUDIT_ROOT/audit_preflight.sh" \
    "$AUDIT_ROOT/../host_scripts/audit_preflight.sh"; do
    if [[ -n "$cand" && -x "$cand" ]]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  return 1
}

is_outer_preflight_active() {
  [[ "${MULTIFX_OUTER_PREFLIGHT:-0}" == "1" ]] && return 0
  [[ -f "$PREFLIGHT_STATE_FILE" ]] || return 1
  local PREFLIGHT_ACTIVE=0 CAFFEINATE_PID=""
  # shellcheck disable=SC1090
  source "$PREFLIGHT_STATE_FILE" 2>/dev/null || return 1
  if [[ "$PREFLIGHT_ACTIVE" == "1" && -n "$CAFFEINATE_PID" && "$CAFFEINATE_PID" =~ ^[0-9]+$ ]] && kill -0 "$CAFFEINATE_PID" 2>/dev/null; then
    local cmdline
    cmdline="$(ps -p "$CAFFEINATE_PID" -o args= 2>/dev/null || ps -p "$CAFFEINATE_PID" -o comm= 2>/dev/null || true)"
    [[ "$cmdline" == *caffeinate* ]] && return 0
  fi
  return 1
}

start_auto_preflight() {
  if (( NO_PREFLIGHT == 1 || REUSE_LOADED == 1 )); then
    return 0
  fi
  if is_outer_preflight_active; then
    echo "[PREFLIGHT] Active outer preflight session detected — reusing wired VRAM & screen stay-awake lock."
    OWNED_PREFLIGHT=0
    return 0
  fi
  local pf_bin
  if pf_bin="$(resolve_preflight_script)"; then
    OWNED_PREFLIGHT=1
    "$pf_bin" apply --vram "$PREFLIGHT_VRAM" --owner-pid "$$"
  else
    echo "[WARN] ~/Documents/audit_preflight.sh not found; continuing without preflight wrapper." >&2
  fi
}

revert_auto_preflight() {
  if (( OWNED_PREFLIGHT == 1 && KEEP_LOADED == 0 )); then
    local pf_bin
    if pf_bin="$(resolve_preflight_script)"; then
      "$pf_bin" revert || true
    fi
    OWNED_PREFLIGHT=0
  fi
}
# ----------------------------------------------------------------------------------------------------

TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
LMS_LOG_FILE="$LMS_LOGS_DIR/lms_server_${TIMESTAMP}.log"
LMS_LATEST_LOG="$LMS_LOGS_DIR/lms_server_latest.log"
MEM_LOG_FILE="$MEM_LOGS_DIR/memory_${TIMESTAMP}.log"
MEM_LATEST_LOG="$MEM_LOGS_DIR/memory_latest.log"

CLEANED_UP=0
SERVER_STARTED=0
MEM_LOGGER_PID=""
LMS_LOGGER_PID=""

log_mem_marker() {
  local label="$1"
  {
    printf ">>> [%s] %s\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$label"
    sysctl kern.memorystatus_level kern.memorystatus_vm_pressure_level vm.swapusage 2>&1 || true
  } >> "$MEM_LOG_FILE"
}

start_telemetry_loggers() {
  : > "$MEM_LOG_FILE"
  : > "$LMS_LOG_FILE"
  (
    while true; do
      printf "=== %s ===\n" "$(date '+%Y-%m-%d %H:%M:%S')"
      sysctl kern.memorystatus_level kern.memorystatus_vm_pressure_level vm.swapusage 2>&1 || true
      sleep "$MEM_LOG_INTERVAL"
    done
  ) < /dev/null >> "$MEM_LOG_FILE" 2>&1 &
  MEM_LOGGER_PID=$!

  if [[ -x "$LMS" ]]; then
    "$LMS" log stream --source server < /dev/null >> "$LMS_LOG_FILE" 2>&1 &
    LMS_LOGGER_PID=$!
  fi
}

stop_telemetry_loggers() {
  if [[ -n "$MEM_LOGGER_PID" ]]; then
    pkill -P "$MEM_LOGGER_PID" 2>/dev/null || true
    kill "$MEM_LOGGER_PID" 2>/dev/null || true
    wait "$MEM_LOGGER_PID" 2>/dev/null || true
    MEM_LOGGER_PID=""
  fi
  if [[ -n "$LMS_LOGGER_PID" ]]; then
    pkill -P "$LMS_LOGGER_PID" 2>/dev/null || true
    kill "$LMS_LOGGER_PID" 2>/dev/null || true
    wait "$LMS_LOGGER_PID" 2>/dev/null || true
    LMS_LOGGER_PID=""
  fi
  [[ -f "$MEM_LOG_FILE" ]] && cp "$MEM_LOG_FILE" "$MEM_LATEST_LOG" 2>/dev/null || true
  [[ -f "$LMS_LOG_FILE" ]] && cp "$LMS_LOG_FILE" "$LMS_LATEST_LOG" 2>/dev/null || true
}

cleanup() {
  local exit_rc=$?
  if (( CLEANED_UP == 1 )); then
    return "$exit_rc"
  fi
  CLEANED_UP=1

  if (( SERVER_STARTED == 1 )); then
    if (( KEEP_LOADED == 1 )); then
      echo "[INFO] --keep-loaded active: leaving headless LM Studio running on ${API_BASE}/v1."
    else
      echo ""
      echo "Unloading models and stopping headless LM Studio daemon..."
      log_mem_marker "CLEANUP / UNLOAD"
      "$LMS" unload --all 2>/dev/null || true
      "$LMS" server stop 2>/dev/null || pkill -f "$LMS server" 2>/dev/null || true
      "$LMS" daemon down 2>/dev/null || pkill -f "$LMS daemon" 2>/dev/null || true
      sleep 1
      echo "LM Studio unloaded and stopped."
    fi
  fi

  stop_telemetry_loggers
  if [[ -f "$LMS_LOG_FILE" || -f "$MEM_LOG_FILE" ]]; then
    echo "Mode B Telemetry saved:"
    [[ -f "$LMS_LOG_FILE" ]] && echo "  LMS Server Log: $LMS_LOG_FILE"
    [[ -f "$MEM_LOG_FILE" ]] && echo "  Memory Log:     $MEM_LOG_FILE"
  fi

  revert_auto_preflight
  return "$exit_rc"
}

trap cleanup EXIT INT TERM

# Step 1: Run preflight FIRST (sets wired VRAM via passwordless sudoers, starts caffeinate -di, closes LMS GUI)
start_auto_preflight

WIRED_MB="$(sysctl -n iogpu.wired_limit_mb 2>/dev/null || echo 0)"
echo "------------------------------------------------------------"
SUITE_VER="$(cat "$SCRIPT_DIR/SUITE_VERSION.txt" 2>/dev/null || echo v17)"
echo "[Mode B: Adversarial Verification (${SUITE_VER})] Wired VRAM limit: ${WIRED_MB} MB"
echo "------------------------------------------------------------"

SELECTED_KEY=""
SELECTED_FMT="MLX"
CTX_USED="${CTX_OVERRIDE:-24576}"
EFFECTIVE_MODEL_ID="$REQ_MODEL"

if (( REUSE_LOADED == 0 )); then
  if pgrep -f "Bionic Helper|LM Studio Helper" >/dev/null 2>&1; then
    echo "Closing open LM Studio / Bionic GUI window to run strictly headless..."
    "$LMS" unload --all >/dev/null 2>&1 || true
    osascript -e 'tell application "Bionic" to quit' >/dev/null 2>&1 || true
    osascript -e 'tell application "LM Studio" to quit' >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5; do
      pgrep -f "Bionic Helper|LM Studio Helper" >/dev/null 2>&1 || break
      sleep 1
    done
    "$LMS" daemon down >/dev/null 2>&1 || true
    sleep 1
  fi

  echo "Starting headless LM Studio daemon and scanning downloaded models..."
  "$LMS" daemon up >/dev/null 2>&1 || true
  LMS_JSON="$("$LMS" ls --llm --json 2>/dev/null || true)"

  MODEL_KEYS=()
  MODEL_FMTS=()
  MODEL_LABELS=()
  model_count=0
  while IFS=$'\t' read -r key fmt label; do
    [[ -z "$key" ]] && continue
    MODEL_KEYS+=("$key")
    MODEL_FMTS+=("$fmt")
    MODEL_LABELS+=("$label")
    model_count=$((model_count + 1))
  done < <(
    LMS_RAW_JSON="$LMS_JSON" LMS_SCAN_DIR="$MODELS_ROOT" USER_HOME_DIR="$USER_HOME" python3 - <<'PY'
import json, os, sys
raw = (os.environ.get("LMS_RAW_JSON") or "").strip()
items = []
if raw:
    try:
        parsed = json.loads(raw)
        items = parsed if isinstance(parsed, list) else (parsed.get("models") or parsed.get("llms") or [])
    except Exception:
        items = []
if items:
    for m in items:
        if not isinstance(m, dict) or str(m.get("type") or "").lower() == "embedding":
            continue
        key = m.get("modelKey") or m.get("path") or m.get("indexedModelIdentifier") or m.get("key") or m.get("id")
        if not key:
            continue
        hint = f"{m.get('format','')} {m.get('path','')} {key}".lower()
        fmt = "MLX" if "mlx" in hint else "GGUF"
        sb = m.get("sizeBytes")
        size = f"{sb / 1e9:.1f} GB" if isinstance(sb, (int, float)) else ""
        meta = " · ".join([x for x in (fmt, str(m.get("paramsString") or "").strip(), size) if x])
        print(f"{key}\t{fmt}\t{key}  [{meta}]")
    sys.exit(0)
home = os.environ.get("USER_HOME_DIR") or os.path.expanduser("~")
root = next((r for r in [os.environ.get("LMS_SCAN_DIR") or "", os.path.join(home, ".lmstudio", "models")] if r and os.path.isdir(r)), "")
if root:
    for cur, dirs, files in os.walk(root):
        dirs[:] = [d for d in sorted(dirs) if not d.startswith(".")]
        if "config.json" in files and any(f.endswith(".safetensors") for f in files):
            rel = os.path.relpath(cur, root)
            print(f"{rel}\tMLX\t{rel}  [MLX]")
            dirs[:] = []
PY
  )

  if [[ -n "$REQ_MODEL" ]]; then
    SELECTED_KEY="$REQ_MODEL"
    for (( i = 0; i < model_count; i++ )); do
      if [[ "${MODEL_KEYS[$i]}" == "$REQ_MODEL" || "${MODEL_KEYS[$i]}" == *"$REQ_MODEL"* ]]; then
        SELECTED_KEY="${MODEL_KEYS[$i]}"
        SELECTED_FMT="${MODEL_FMTS[$i]}"
        break
      fi
    done
    EFFECTIVE_MODEL_ID="$SELECTED_KEY"
  else
    if (( model_count == 0 )); then
      echo "[ERROR] No downloaded LLMs found via 'lms ls' or in $MODELS_ROOT" >&2
      exit 1
    fi
    echo ""
    echo "Available LM Studio Models:"
    echo "------------------------------------------------------------"
    for (( i = 0; i < model_count; i++ )); do
      printf "  %2d) %s\n" "$((i + 1))" "${MODEL_LABELS[$i]}"
    done
    echo "------------------------------------------------------------"
    choice=""
    if (( INTERACTIVE_MENU == 1 )); then
      read -r -p "Select a model [1-${model_count}, or q to quit]: " choice
    else
      if ! read -r -t "$PROMPT_TIMEOUT" -p "Select a model [1-${model_count}, Enter/wait ${PROMPT_TIMEOUT}s for ${DEFAULT_UNATTENDED_MODEL}, or q]: " choice; then
        echo ""
        choice=""
      fi
    fi
    [[ "$choice" == "q" || "$choice" == "Q" ]] && exit 0
    if [[ -z "$choice" ]]; then
      SELECTED_KEY="$DEFAULT_UNATTENDED_MODEL"
      for (( i = 0; i < model_count; i++ )); do
        if [[ "${MODEL_KEYS[$i]}" == *"$DEFAULT_UNATTENDED_MODEL"* ]]; then
          SELECTED_KEY="${MODEL_KEYS[$i]}"
          SELECTED_FMT="${MODEL_FMTS[$i]}"
          break
        fi
      done
      echo "[AUTO] Using model: ${SELECTED_KEY} (context: ${CTX_OVERRIDE:-24576})"
      CTX_USED="${CTX_OVERRIDE:-24576}"
    else
      idx=$((choice - 1))
      SELECTED_KEY="${MODEL_KEYS[$idx]}"
      SELECTED_FMT="${MODEL_FMTS[$idx]}"
      if [[ -z "$CTX_OVERRIDE" ]]; then
        ctx_in=""
        if (( INTERACTIVE_MENU == 1 )); then
          read -r -p "Context length [default: 24576]: " ctx_in
        else
          read -r -t "$PROMPT_TIMEOUT" -p "Context length [default: 24576]: " ctx_in || { echo ""; ctx_in=""; }
        fi
        CTX_USED="${ctx_in:-24576}"
      fi
    fi
    EFFECTIVE_MODEL_ID="$SELECTED_KEY"
  fi

  start_telemetry_loggers
  sleep 1

  SERVER_STARTED=1
  "$LMS" server start --port "$LMS_PORT"
  "$LMS" unload --all 2>/dev/null || true

  LOAD_ARGS=("$SELECTED_KEY" --context-length "$CTX_USED")
  [[ "$SELECTED_FMT" == "GGUF" ]] && LOAD_ARGS+=(--gpu max)
  log_mem_marker "INITIAL MODEL LOAD (${SELECTED_KEY})"
  "$LMS" load "${LOAD_ARGS[@]}"
  "$LMS" ps
else
  start_telemetry_loggers
  sleep 1
fi

log_mem_marker "START Mode B adversarial_verify.py [${SUITE_VER:-v17}]"
python3 "$ENGINE" \
  --repo-root "$REPO_ROOT" \
  --audit-root "$AUDIT_ROOT" \
  --rules "$RULES_FILE" \
  --hw-ref "$HW_REF_FILE" \
  --api-base "$API_BASE" \
  --model "$EFFECTIVE_MODEL_ID" \
  --context-length "$CTX_USED" \
  --lms-cli "$LMS" \
  --reload-every "$RELOAD_EVERY" \
  --timeout "$STAGE_TIMEOUT" \
  --out-dir "$MODE_LOGS_DIR" \
  ${PASSTHROUGH_ARGS[@]+"${PASSTHROUGH_ARGS[@]}"}
log_mem_marker "END Mode B adversarial_verify.py"

echo "============================================================"
echo "[OK] Mode B (Adversarial Verification) complete."
echo "     Hunter JSON:    $MODE_LOGS_DIR/hunter_candidates_latest.json"
echo "     Skeptic JSON:   $MODE_LOGS_DIR/skeptic_verdicts_latest.json"
echo "     SARIF 2.1.0:    $MODE_LOGS_DIR/adversarial_findings_latest.sarif.json"
echo "     Report MD:      $MODE_LOGS_DIR/adversarial_report_latest.md"
echo "     LMS Server Log: $LMS_LOG_FILE"
echo "     Memory Log:     $MEM_LOG_FILE"
<<<<<<< HEAD
echo "     Web Verify:     python3 \"$SCRIPT_DIR/verify_findings.py\" --approach adversarial"
echo "============================================================"
=======
echo "     Web Verify:     python3 \"$SCRIPT_DIR/verify_findings.py\" --approach adversarial --no-llm"
echo "============================================================"
>>>>>>> 6508096 (File structure added)
