#!/usr/bin/env bash
set -euo pipefail

# Approach 1: Automated 15-stage local ESP32-S3 audit pipeline (Headless LM Studio / MLX).
# v7 upgrades:
#   - Splits Stage 4a -> 4a1 (DSPEngine.h) + 4a2 (AudioPipeline.h)
#     and Stage 4b -> 4b1 (MonoPolyTracker.h) + 4b2 (10 FX_*.h files)
#   - Proactively reloads the headless MLX model every N stages (default: 3) to flush Metal buffers
#   - Detects empty/aborted SSE Metal OOM streams and automatically reloads + retries once
#   - Streams LM Studio server logs into logs_pipeline/lms/
#   - Samples macOS memory pressure & swap into logs_pipeline/memory/ every 5s with stage markers
#
# Usage:
#   ./run_full_audit.sh                         # Full 15-stage sweep (Stage 1 -> 9b)
#   ./run_full_audit.sh --from-stage 4a1        # Resume from Stage 4a1 (alias: 4a -> 4a1, 4b -> 4b1)
#   ./run_full_audit.sh --reload-every 3        # Flush MLX Metal pool every 3 stages (0 = disable)
#   ./run_full_audit.sh --mem-interval 5        # Memory telemetry sample interval in seconds

USER_HOME="${HOME:-/Users/jose}"
FROM_STAGE="1"
ONLY_STAGES_RAW=""
FREQ_PENALTY="${LMS_FREQ_PENALTY:-0.15}"
STAGE_TIMEOUT="${LMS_STAGE_TIMEOUT:-900}"
RELOAD_EVERY="${LMS_RELOAD_EVERY:-2}"
MEM_LOG_INTERVAL="${MULTIFX_MEM_INTERVAL:-5}"
DEFAULT_UNATTENDED_MODEL="qwen2.5-coder-14b-instruct-mlx"
REQ_MODEL="${LMS_MODEL_ID:-}"
CTX_OVERRIDE=""
UNATTENDED="${MULTIFX_UNATTENDED:-0}"
INTERACTIVE_MENU=0
NO_PREFLIGHT="${MULTIFX_NO_PREFLIGHT:-0}"
PREFLIGHT_VRAM="${MULTIFX_VRAM_LIMIT:-15.5g}"
PROMPT_TIMEOUT="${MULTIFX_PROMPT_TIMEOUT:-15}"
REUSE_LOADED=0
KEEP_LOADED=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-stage)
      FROM_STAGE="${2:-}"
      shift 2
      ;;
    --only-stage|--stage)
      ONLY_STAGES_RAW="${2:-}"
      shift 2
      ;;
    --frequency-penalty)
      FREQ_PENALTY="${2:-0.15}"
      shift 2
      ;;
    --model)
      REQ_MODEL="${2:-}"
      shift 2
      ;;
    --context-length)
      CTX_OVERRIDE="${2:-}"
      shift 2
      ;;
    --timeout)
      STAGE_TIMEOUT="${2:-900}"
      shift 2
      ;;
    --reload-every)
      RELOAD_EVERY="${2:-3}"
      shift 2
      ;;
    --mem-interval)
      MEM_LOG_INTERVAL="${2:-5}"
      shift 2
      ;;
    --no-preflight)
      NO_PREFLIGHT=1
      shift
      ;;
    --vram)
      PREFLIGHT_VRAM="${2:-15.5g}"
      shift 2
      ;;
    --keep-loaded)
      KEEP_LOADED=1
      shift
      ;;
    -y|--yes|--unattended)
      UNATTENDED=1
      shift
      ;;
    --interactive)
      INTERACTIVE_MENU=1
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--from-stage <stage>] [--only-stage <s1[,s2]>] [--frequency-penalty <float>] [--model <id>] [--context-length <int>] [--reload-every <N>] [--mem-interval <sec>] [--timeout <sec>]"
      echo "Valid stages: 1, 2a, 2b, 3, 4a1, 4a2, 4b1, 4b2, 5, 6, 7a, 7b, 8, 9a, 9b (aliases: 4a->4a1, 4b->4b1)"
      echo "Example single-stage refresh: $0 --only-stage 6,9a --model qwen2.5-coder-14b-instruct-mlx"
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: '$1'. Run '$0 --help' for usage." >&2
      exit 1
      ;;
  esac
done

FROM_STAGE="$(printf '%s' "$FROM_STAGE" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
case "$FROM_STAGE" in
  01) FROM_STAGE="1" ;;
  02a) FROM_STAGE="2a" ;;
  02b) FROM_STAGE="2b" ;;
  03) FROM_STAGE="3" ;;
  4a|04a|04a1) FROM_STAGE="4a1" ;;
  04a2) FROM_STAGE="4a2" ;;
  4b|04b|04b1) FROM_STAGE="4b1" ;;
  04b2) FROM_STAGE="4b2" ;;
  05) FROM_STAGE="5" ;;
  06) FROM_STAGE="6" ;;
  07a) FROM_STAGE="7a" ;;
  07b) FROM_STAGE="7b" ;;
  08) FROM_STAGE="8" ;;
  09a) FROM_STAGE="9a" ;;
  09b) FROM_STAGE="9b" ;;
esac

VALID_STAGES=("1" "2a" "2b" "3" "4a1" "4a2" "4b1" "4b2" "5" "6" "7a" "7b" "8" "9a" "9b")

normalize_pipeline_stage() {
  local raw
  raw="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  case "$raw" in
    01) echo "1" ;;
    02a) echo "2a" ;;
    02b) echo "2b" ;;
    03) echo "3" ;;
    04a1) echo "4a1" ;;
    04a2) echo "4a2" ;;
    04b1) echo "4b1" ;;
    04b2) echo "4b2" ;;
    05) echo "5" ;;
    06) echo "6" ;;
    07a) echo "7a" ;;
    07b) echo "7b" ;;
    08) echo "8" ;;
    09a) echo "9a" ;;
    09b) echo "9b" ;;
    *) echo "$raw" ;;
  esac
}

ONLY_STAGES_LIST=()
if [[ -n "$ONLY_STAGES_RAW" ]]; then
  IFS=',' read -r -a _raw_only <<< "$ONLY_STAGES_RAW"
  for tok in "${_raw_only[@]}"; do
    norm_t="$(normalize_pipeline_stage "$tok")"
    [[ -z "$norm_t" ]] && continue
    if [[ "$norm_t" == "4a" || "$norm_t" == "04a" ]]; then
      ONLY_STAGES_LIST+=("4a1" "4a2")
    elif [[ "$norm_t" == "4b" || "$norm_t" == "04b" ]]; then
      ONLY_STAGES_LIST+=("4b1" "4b2")
    else
      ok_one=0
      for vs in "${VALID_STAGES[@]}"; do
        [[ "$vs" == "$norm_t" ]] && ok_one=1 && break
      done
      if (( ok_one == 0 )); then
        echo "[ERROR] Invalid stage '$tok' in --only-stage. Valid stages: ${VALID_STAGES[*]}" >&2
        exit 1
      fi
      ONLY_STAGES_LIST+=("$norm_t")
    fi
  done
fi

STAGE_VALID=0
for s in "${VALID_STAGES[@]}"; do
  if [[ "$s" == "$FROM_STAGE" ]]; then
    STAGE_VALID=1
    break
  fi
done
if (( STAGE_VALID == 0 )); then
  echo "[ERROR] Invalid --from-stage '$FROM_STAGE'. Valid stages: ${VALID_STAGES[*]}" >&2
  exit 1
fi

if [[ ! "$RELOAD_EVERY" =~ ^[0-9]+$ ]]; then
  echo "[ERROR] Invalid --reload-every value: '$RELOAD_EVERY' (expected integer >= 0)." >&2
  exit 1
fi
if [[ ! "$MEM_LOG_INTERVAL" =~ ^[0-9]+$ ]] || (( MEM_LOG_INTERVAL < 1 )); then
  echo "[ERROR] Invalid --mem-interval value: '$MEM_LOG_INTERVAL' (expected integer >= 1)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_ROOT="${MULTIFX_AUDIT_ROOT:-$SCRIPT_DIR}"
PIPELINE_LOGS_DIR="$AUDIT_ROOT/logs_pipeline"
LATEST_STAGES_DIR="$PIPELINE_LOGS_DIR/latest_stages"
LMS_LOGS_DIR="$PIPELINE_LOGS_DIR/lms"
MEM_LOGS_DIR="$PIPELINE_LOGS_DIR/memory"

RUNNER="$SCRIPT_DIR/run_stage.py"
LMS="${LMS_CLI:-$USER_HOME/.lmstudio/bin/lms}"
MODELS_ROOT="${LMS_MODELS_DIR:-$USER_HOME/.lmstudio/models}"
LMS_PORT="${LMS_PORT:-1235}"
API_BASE="http://127.0.0.1:${LMS_PORT}"
REPO_ROOT="${MULTIFX_REPO_ROOT:-/Users/jose/Documents/Git/MultiFX}"
RULES_FILE="${MULTIFX_AUDIT_RULES:-$REPO_ROOT/AUDIT_RULES.md}"
HW_REF_FILE="${MULTIFX_HW_REF:-$REPO_ROOT/HARDWARE_REF.md}"

if [[ ! -x "$LMS" ]]; then
  echo "[ERROR] LM Studio CLI not found at: $LMS" >&2
  exit 1
fi

if [[ ! -f "$RUNNER" ]]; then
  echo "[ERROR] Stage runner script not found at: $RUNNER" >&2
  exit 1
fi

if [[ ! -f "$RULES_FILE" ]]; then
  echo "[ERROR] Canonical audit rules file not found at: $RULES_FILE" >&2
  echo "        Copy AUDIT_RULES.md into $REPO_ROOT first." >&2
  exit 1
fi

mkdir -p \
  "$PIPELINE_LOGS_DIR/runs" \
  "$LATEST_STAGES_DIR" \
  "$LMS_LOGS_DIR" \
  "$MEM_LOGS_DIR" \
  "$AUDIT_ROOT/logs_aider/lms" \
  "$AUDIT_ROOT/logs_aider/memory" \
  "$AUDIT_ROOT/logs_cloud"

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
  if [[ -n "$MEM_LOG_FILE" ]]; then
    {
      printf ">>> [%s] %s\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$label"
      sysctl kern.memorystatus_level kern.memorystatus_vm_pressure_level vm.swapusage 2>&1 || true
    } >> "$MEM_LOG_FILE"
  fi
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

  "$LMS" log stream --source server < /dev/null >> "$LMS_LOG_FILE" 2>&1 &
  LMS_LOGGER_PID=$!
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
    echo "Telemetry logs saved:"
    [[ -f "$LMS_LOG_FILE" ]] && echo "  LMS Server Log: $LMS_LOG_FILE"
    [[ -f "$MEM_LOG_FILE" ]] && echo "  Memory Log:     $MEM_LOG_FILE"
  fi

  revert_auto_preflight
  return "$exit_rc"
}

trap cleanup EXIT INT TERM

# Step 1: Run preflight FIRST (sets wired VRAM via passwordless sudoers, starts caffeinate -di, closes LMS GUI)
start_auto_preflight

# Check macOS Metal GPU wired limit
WIRED_MB="$(sysctl -n iogpu.wired_limit_mb 2>/dev/null || echo 0)"
echo "------------------------------------------------------------"
if (( WIRED_MB == 0 )); then
  echo "[VRAM] iogpu.wired_limit_mb = 0 (macOS default ~13.5 GB cap)."
elif (( WIRED_MB < 15360 )); then
  echo "[VRAM] iogpu.wired_limit_mb = ${WIRED_MB} MB (< 15360 MB; 15.5g / 15872 MB recommended for 14B)."
else
  echo "[VRAM] iogpu.wired_limit_mb = ${WIRED_MB} MB (high-headroom 14B mode active)."
fi
echo "------------------------------------------------------------"

# Enforce true headless mode: close LM Studio / Bionic GUI window if open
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
        if not isinstance(m, dict):
            continue
        if str(m.get("type") or "").lower() == "embedding":
            continue
        key = m.get("modelKey") or m.get("path") or m.get("indexedModelIdentifier") or m.get("key") or m.get("id")
        if not key:
            continue
        hint = f"{m.get('format','')} {m.get('architecture','')} {m.get('path','')} {key}".lower()
        fmt = "MLX" if "mlx" in hint else "GGUF"
        sb = m.get("sizeBytes")
        size = f"{sb / 1e9:.1f} GB" if isinstance(sb, (int, float)) else ""
        params = str(m.get("paramsString") or m.get("params") or "").strip()
        meta = " · ".join([x for x in (fmt, params, size) if x])
        print(f"{key}\t{fmt}\t{key}  [{meta}]")
    sys.exit(0)

home = os.environ.get("USER_HOME_DIR") or os.path.expanduser("~")
roots = [
    os.environ.get("LMS_SCAN_DIR") or "",
    os.path.join(home, ".lmstudio", "models"),
    os.path.join(home, ".cache", "lm-studio", "models"),
]
root = next((r for r in roots if r and os.path.isdir(r)), "")
if not root:
    sys.exit(0)

seen = set()
for cur_dir, dirs, files in os.walk(root):
    dirs[:] = [d for d in sorted(dirs) if not d.startswith(".")]
    files_sorted = sorted(files)
    if "config.json" in files_sorted and any(f.endswith(".safetensors") for f in files_sorted):
        rel = os.path.relpath(cur_dir, root)
        if rel and rel != "." and rel not in seen:
            seen.add(rel)
            print(f"{rel}\tMLX\t{rel}  [MLX]")
        dirs[:] = []
        continue
    for f in files_sorted:
        fl = f.lower()
        if fl.endswith(".gguf") and "mmproj" not in fl:
            rel = os.path.relpath(os.path.join(cur_dir, f), root)
            if rel not in seen:
                seen.add(rel)
                print(f"{rel}\tGGUF\t{rel}  [GGUF]")
PY
)

if (( model_count == 0 )); then
  echo "[ERROR] No downloaded LLMs found via 'lms ls' or in $MODELS_ROOT" >&2
  "$LMS" daemon down 2>/dev/null || true
  exit 1
fi

SELECTED_KEY=""
SELECTED_FMT=""
custom_id=""

if [[ -n "$REQ_MODEL" ]]; then
  req_norm="$(printf '%s' "$REQ_MODEL" | tr '[:upper:]' '[:lower:]' | tr -cd '[:alnum:]')"
  for (( i = 0; i < model_count; i++ )); do
    k="${MODEL_KEYS[$i]}"
    k_norm="$(printf '%s' "$k" | tr '[:upper:]' '[:lower:]' | tr -cd '[:alnum:]')"
    if [[ "$k" == "$REQ_MODEL" || "$k_norm" == "$req_norm" || "$k_norm" == *"$req_norm"* ]]; then
      SELECTED_KEY="$k"
      SELECTED_FMT="${MODEL_FMTS[$i]}"
      break
    fi
  done
  if [[ -z "$SELECTED_KEY" ]]; then
    SELECTED_KEY="$REQ_MODEL"
    if [[ "$(printf '%s' "$REQ_MODEL" | tr '[:upper:]' '[:lower:]')" == *"mlx"* ]]; then
      SELECTED_FMT="MLX"
    else
      SELECTED_FMT="GGUF"
    fi
  fi
  ctx_input="${CTX_OVERRIDE:-24576}"
  EFFECTIVE_MODEL_ID="$SELECTED_KEY"
else
  echo ""
  echo "Available LM Studio Models:"
  echo "------------------------------------------------------------"
  for (( i = 0; i < model_count; i++ )); do
    printf "  %2d) %s\n" "$((i + 1))" "${MODEL_LABELS[$i]}"
  done
  echo "------------------------------------------------------------"

  auto_picked=0
  while true; do
    choice=""
    if (( INTERACTIVE_MENU == 1 )); then
      read -r -p "Select a model [1-${model_count}, or q to quit]: " choice
    else
      if ! read -r -t "$PROMPT_TIMEOUT" -p "Select a model [1-${model_count}, Enter/wait ${PROMPT_TIMEOUT}s for ${DEFAULT_UNATTENDED_MODEL}, or q]: " choice; then
        echo ""
        choice=""
      fi
    fi
    choice="$(printf '%s' "$choice" | tr -d '[:space:]')"
    if [[ "$choice" == "q" || "$choice" == "Q" ]]; then
      "$LMS" daemon down 2>/dev/null || true
      echo "Cancelled."
      exit 0
    fi
    if [[ -z "$choice" && "$INTERACTIVE_MENU" == "0" ]]; then
      SELECTED_KEY="$DEFAULT_UNATTENDED_MODEL"
      SELECTED_FMT="MLX"
      for (( i = 0; i < model_count; i++ )); do
        if [[ "${MODEL_KEYS[$i]}" == *"$DEFAULT_UNATTENDED_MODEL"* ]]; then
          SELECTED_KEY="${MODEL_KEYS[$i]}"
          SELECTED_FMT="${MODEL_FMTS[$i]}"
          break
        fi
      done
      echo "[AUTO] Using model: ${SELECTED_KEY} (context: ${CTX_OVERRIDE:-24576})"
      auto_picked=1
      break
    fi
    if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= model_count )); then
      idx=$((choice - 1))
      SELECTED_KEY="${MODEL_KEYS[$idx]}"
      SELECTED_FMT="${MODEL_FMTS[$idx]}"
      break
    fi
    echo "Invalid choice. Enter a number between 1 and ${model_count}."
  done

  if (( auto_picked == 1 )); then
    ctx_input="${CTX_OVERRIDE:-24576}"
    EFFECTIVE_MODEL_ID="$SELECTED_KEY"
  else
    if [[ -n "$CTX_OVERRIDE" ]]; then
      ctx_input="$CTX_OVERRIDE"
    else
      if (( INTERACTIVE_MENU == 1 )); then
        read -r -p "Context length [default: 24576]: " ctx_input
      else
        read -r -t "$PROMPT_TIMEOUT" -p "Context length [default: 24576]: " ctx_input || { echo ""; ctx_input=""; }
      fi
      ctx_input="$(printf '%s' "${ctx_input:-24576}" | tr -d '[:space:]')"
    fi

    if (( INTERACTIVE_MENU == 1 )); then
      read -r -p "Custom API identifier [Enter to keep default '${SELECTED_KEY}']: " custom_id
    else
      read -r -t "$PROMPT_TIMEOUT" -p "Custom API identifier [Enter to keep default '${SELECTED_KEY}']: " custom_id || { echo ""; custom_id=""; }
    fi
    custom_id="$(printf '%s' "${custom_id:-}" | tr -d '[:space:]')"
    EFFECTIVE_MODEL_ID="${custom_id:-$SELECTED_KEY}"
  fi
fi

if [[ ! "$ctx_input" =~ ^[0-9]+$ ]] || (( ctx_input < 512 )); then
  echo "[ERROR] Invalid context length: '$ctx_input'" >&2
  "$LMS" daemon down 2>/dev/null || true
  exit 1
fi

LOAD_ARGS=("$SELECTED_KEY" --context-length "$ctx_input")
if [[ "$SELECTED_FMT" == "GGUF" ]]; then
  LOAD_ARGS+=(--gpu max)
fi
if [[ -n "$custom_id" ]]; then
  LOAD_ARGS+=(--identifier "$custom_id")
fi

# Start LMS server log stream & macOS memory pressure logger BEFORE server start/load
start_telemetry_loggers
sleep 1

SERVER_STARTED=1
"$LMS" server start --port "$LMS_PORT"
"$LMS" unload --all 2>/dev/null || true

echo ""
echo "Loading headless ${SELECTED_KEY} (${SELECTED_FMT}, context=${ctx_input}, port=${LMS_PORT})..."
log_mem_marker "INITIAL MODEL LOAD (${SELECTED_KEY})"
"$LMS" load "${LOAD_ARGS[@]}"

echo ""
"$LMS" ps
echo ""
echo "Model ready headless on ${API_BASE}/v1 (requested ID: ${EFFECTIVE_MODEL_ID})."
echo "Using canonical rules: ${RULES_FILE}"
if [[ -f "$HW_REF_FILE" ]]; then
  echo "Using hardware ref:    ${HW_REF_FILE}"
  HW_REF_ARG="$HW_REF_FILE"
else
  echo "[WARN] HARDWARE_REF.md not found at ${HW_REF_FILE} (running without hardware reference)"
  HW_REF_ARG="none"
fi
echo "Logs output folder:    ${PIPELINE_LOGS_DIR}"
echo "LMS server log:        ${LMS_LOG_FILE}"
echo "Memory telemetry log:  ${MEM_LOG_FILE} (every ${MEM_LOG_INTERVAL}s)"
if (( ${#ONLY_STAGES_LIST[@]} > 0 )); then
  echo "Selected stage(s):     ${ONLY_STAGES_LIST[*]} (importing other stages from latest_stages) | freq_penalty=${FREQ_PENALTY}"
else
  echo "Starting stage:        ${FROM_STAGE} | MLX auto-flush every: ${RELOAD_EVERY} stage(s) | freq_penalty=${FREQ_PENALTY} | timeout=${STAGE_TIMEOUT}s"
fi

RUN_STAGES_DIR="$PIPELINE_LOGS_DIR/runs/run_${TIMESTAMP}"
mkdir -p "$RUN_STAGES_DIR"

REPORT_PATH="$PIPELINE_LOGS_DIR/full_audit_report_${TIMESTAMP}.md"
LATEST_REPORT_PATH="$PIPELINE_LOGS_DIR/full_audit_report_latest.md"

cat > "$REPORT_PATH" <<EOF
# MultiFX LilyGO T-Display-S3 Full Local Audit Report (Pipeline $(cat "$SCRIPT_DIR/SUITE_VERSION.txt" 2>/dev/null || echo v17) — 15 Stages, Source-Verified)

- **Suite Version:** `$(cat "$SCRIPT_DIR/SUITE_VERSION.txt" 2>/dev/null || echo v17)` | **Date:** $(date '+%Y-%m-%d %H:%M:%S')
- **Model:** \`${SELECTED_KEY}\` (${SELECTED_FMT}, identifier: \`${EFFECTIVE_MODEL_ID}\`, headless)
- **Context Length:** ${ctx_input}
- **VRAM Wired Limit:** ${WIRED_MB} MB
- **MLX Proactive Flush:** Every ${RELOAD_EVERY} stage(s)
- **Endpoint:** \`${API_BASE}/v1\`
- **Repository:** \`${REPO_ROOT}\`
- **Rules File:** \`${RULES_FILE}\`
- **Hardware Ref:** \`${HW_REF_FILE}\`
- **Stage JSON Folder:** \`${RUN_STAGES_DIR}\`
- **LMS Server Log:** \`${LMS_LOG_FILE}\`
- **Memory Telemetry Log:** \`${MEM_LOG_FILE}\`

---
EOF

reload_model() {
  local reason="$1"
  echo "------------------------------------------------------------"
  echo "[MLX-FLUSH] Reloading ${SELECTED_KEY} (${reason}) to release Metal buffer pool..."
  log_mem_marker "MLX RELOAD START (${reason})"
  "$LMS" unload --all 2>/dev/null || true
  sleep 2
  "$LMS" load "${LOAD_ARGS[@]}"
  sleep 1
  log_mem_marker "MLX RELOAD DONE (${reason})"
  echo "[MLX-FLUSH] Model reloaded cleanly."
  echo "------------------------------------------------------------"
}

STARTED_RUNNING=0
if [[ "$FROM_STAGE" == "1" ]]; then
  STARTED_RUNNING=1
fi
STAGES_SINCE_RELOAD=0

append_cached_stage() {
  local stage="$1"
  local cached_json="$LATEST_STAGES_DIR/stage_${stage}.json"
  if [[ -f "$cached_json" ]]; then
    cp "$cached_json" "$RUN_STAGES_DIR/stage_${stage}.json"
    CACHED_JSON="$cached_json" REPORT_PATH="$REPORT_PATH" python3 - <<'PY'
import json, os
with open(os.environ["CACHED_JSON"], "r", encoding="utf-8") as f:
    d = json.load(f)
resp_txt = (d.get("response") or "").strip()
if not resp_txt:
    raise SystemExit(0)
usage = d.get("usage", {})
targets = ", ".join(d.get("files") or d.get("symbols") or [])
with open(os.environ["REPORT_PATH"], "a", encoding="utf-8") as out:
    out.write(f"\n## Stage {d.get('stage')} (Imported from latest_stages)\n\n")
    out.write(f"- **Targets:** `{targets}`\n")
    out.write(
        f"- **Model:** `{d.get('model')}` | **Tokens:** {usage.get('total_tokens', '?')}/{d.get('context_length', '?')} "
        f"(prompt={usage.get('prompt_tokens', '?')}, completion={usage.get('completion_tokens', '?')}) | "
        f"**Time:** {d.get('duration_ms', '?')} ms\n\n"
    )
    out.write(resp_txt + "\n\n---\n")
PY
    echo "[SKIP] Stage $stage imported from $cached_json"
  else
    echo "[SKIP] Stage $stage skipped (no cached stage_${stage}.json found in latest_stages)"
  fi
}

run_stage() {
  local stage="$1"
  local files="$2"
  local focus="$3"

  if (( ${#ONLY_STAGES_LIST[@]} > 0 )); then
    local match_only=0
    local os_item
    for os_item in "${ONLY_STAGES_LIST[@]}"; do
      if [[ "$os_item" == "$stage" ]]; then
        match_only=1
        break
      fi
    done
    if (( match_only == 0 )); then
      append_cached_stage "$stage"
      return 0
    fi
  elif (( STARTED_RUNNING == 0 )); then
    if [[ "$stage" == "$FROM_STAGE" ]]; then
      STARTED_RUNNING=1
    else
      append_cached_stage "$stage"
      return 0
    fi
  fi

  if (( RELOAD_EVERY > 0 && STAGES_SINCE_RELOAD >= RELOAD_EVERY )); then
    reload_model "proactive flush after ${STAGES_SINCE_RELOAD} stages"
    STAGES_SINCE_RELOAD=0
  fi

  local attempt=1
  local max_attempts=2
  while (( attempt <= max_attempts )); do
    echo "============================================================"
    echo "[*] Running Stage ${stage} (attempt ${attempt}/${max_attempts})..."
    echo "============================================================"
    log_mem_marker "START Stage ${stage} (attempt ${attempt})"

    local rc=0
    set +e
    python3 "$RUNNER" \
      --stage "$stage" \
      --files "$files" \
      --focus "$focus" \
      --rules "$RULES_FILE" \
      --hw-ref "$HW_REF_ARG" \
      --api-base "$API_BASE" \
      --model "$EFFECTIVE_MODEL_ID" \
      --context-length "$ctx_input" \
      --frequency-penalty "$FREQ_PENALTY" \
      --timeout "$STAGE_TIMEOUT" \
      --repo-root "$REPO_ROOT" \
      --out-dir "$RUN_STAGES_DIR" \
      --latest-dir "$LATEST_STAGES_DIR" \
      --report "$REPORT_PATH"
    rc=$?
    set -e

    log_mem_marker "END Stage ${stage} (attempt ${attempt}, rc=${rc})"

    if (( rc == 0 )); then
      STAGES_SINCE_RELOAD=$((STAGES_SINCE_RELOAD + 1))
      sleep 2
      return 0
    fi

    if (( attempt < max_attempts )); then
      echo "[WARN] Stage ${stage} failed (rc=${rc}, possible Metal OOM or empty SSE stream)." >&2
      echo "[WARN] Flushing MLX model and retrying Stage ${stage} once..." >&2
      reload_model "recovery after Stage ${stage} failure rc=${rc}"
      STAGES_SINCE_RELOAD=0
      attempt=$((attempt + 1))
      sleep 2
    else
      echo "[ERROR] Stage ${stage} failed after ${max_attempts} attempts (rc=${rc}). Aborting pipeline cleanly." >&2
      echo "        Resume later with: \"$0\" --from-stage ${stage}" >&2
      return "$rc"
    fi
  done
}

run_stage "1" \
  "platformio.ini:53-116,partitions_16MB.csv:1-7,include/tft_setup.h,src/core/SpinlockGuard.h" \
  "Check LilyGO T-Display-S3 core pinning, stack sizes, PSRAM/Flash flags, partition sizes/overflows, reserved GPIO 26-37 collisions, TFT pins vs HARDWARE_REF.md, and spinlock/ISR safety."

run_stage "2a" \
  "src/core/main.cpp,src/core/SystemBootloader.h,src/core/SystemState.h,src/core/SystemState.cpp" \
  "Check boot sequence, GPIO 15 PWR_EN latch, unchecked nullptr allocations, task priorities/core starvation (TWDT), startup flag races, and cross-core atomic/struct state."

run_stage "2b" \
  "src/core/SystemActions.h,src/core/SystemState.h" \
  "Check commitDSPState() handshakes, DSP parking/unparking deadlocks, executeSampleRateCycle() teardown/re-init safety, panic reset flags, and turnScreenOff()/turnScreenOn()/goToLightSleep() GPIO 15 PWR_EN vs GPIO 38 ESP_LCD_BLK & wake resume safety per HARDWARE_REF.md."

run_stage "3" \
  "src/dsp/AudioTask.h,src/hardware/I2SManager.h,src/dsp/AudioBufferManager.h,src/dsp/LUTManager.h,src/dsp/LUTTask.h" \
  "Check AudioDSPTask loop, I2S DMA error/partial-read/init paths, 16-byte SIMD alignment, PSRAM/DMA allocations and null checks (including LUTManager), and LUTUpdateTask cross-core races."

run_stage "4a1" \
  "src/dsp/DSPEngine.h" \
  "Check DSPEngine.h for DSP buffer bounds, esp-dsp 16-byte SIMD alignment/lengths, NaN/Inf/div-by-zero risks, unchecked pointers, and cross-core state safety."

run_stage "4a2" \
  "src/dsp/AudioPipeline.h" \
  "Check AudioPipeline.h for block/ring-buffer bounds, esp-dsp alignment/lengths, cross-core DSPCoreState parameter reads, reset handlers, and active-mode dispatch safety."

run_stage "4b1" \
  "src/dsp/effects/MonoPolyTracker.h" \
  "Check MonoPolyTracker.h for PSRAM/heap allocation null checks, ring-buffer/window OOB indexing, NaN/Inf propagation, division by zero, and cross-core atomic/state races."

run_stage "4b2" \
  "src/dsp/effects/FX_Capo.h,src/dsp/effects/FX_Chorus.h,src/dsp/effects/FX_Feedback.h,src/dsp/effects/FX_Freeze.h,src/dsp/effects/FX_Harmony.h,src/dsp/effects/FX_Pad.h,src/dsp/effects/FX_Swell.h,src/dsp/effects/FX_Synth.h,src/dsp/effects/FX_Vibrato.h,src/dsp/effects/FX_Whammy.h" \
  "Check all 10 FX modules for OOB array/ring-buffer access, NaN/Inf propagation, division by zero, or unsafe pointer/buffer access."

run_stage "5" \
  "src/hardware/BoardHAL.h,src/hardware/PowerManager.h,src/hardware/USBMscManager.h" \
  "Check GPIO/ADC1 locks, Serial0/UART0 detachment vs I2S GPIO 43/44, BAT_ADC (GPIO 4) behavior when GPIO 15 is LOW, light-sleep/wake safety, and TinyUSB MSC cache/flash synchronization with Core 0 DSP."

run_stage "6" \
  "src/hardware/BluetoothManager.h" \
  "Check NimBLE callbacks, Core 1 pinning, TOCTOU pointer dereferences, String/heap allocations, and cross-task races."

run_stage "7a" \
  "src/control/InputManager.h,src/control/PedalManager.h" \
  "Check BOOT_SENSE_PIN (GPIO 0) / BLE_TOGGLE_PIN (GPIO 14) / pot handling, DSP parking loops, array bounds, and Knob Edit Mode restart paths."

run_stage "7b" \
  "src/control/MidiHandler.h,src/control/MidiRouter.h" \
  "Check MIDI parsing, buffer bounds, heap allocations in rapid CC handling, and cross-core dispatch."

run_stage "8" \
  "src/system/DisplayManager.h" \
  "Check TFT_eSPI 8-bit parallel bus contention, PSRAM sprite null checks, and GPIO 15 (PWR_EN) vs GPIO 38 (TFT_BL) sleep/wake display handling per HARDWARE_REF.md."

run_stage "9a" \
  "src/system/SettingsManager.h,src/system/FirmwareManager.h,src/system/SerialMonitor.h" \
  "Check NVS/FATFS flash writes vs DSP parking/cache, OTA binary parsing/bounds, and serial buffer safety."

run_stage "9b" \
  "src/system/TelemetryManager.h,src/system/StressTester.h" \
  "Check telemetry atomics, stack/heap usage, and stress-test safety."

cp "$REPORT_PATH" "$LATEST_REPORT_PATH"

echo "============================================================"
echo "[OK] Full 15-stage local pipeline audit complete."
echo "     Run JSONs:      $RUN_STAGES_DIR/stage_*.json"
echo "     Latest JSONs:   $LATEST_STAGES_DIR/stage_*.json"
echo "     Report:         $REPORT_PATH"
echo "     Latest Report:  $LATEST_REPORT_PATH"
echo "     LMS Server Log: $LMS_LOG_FILE"
echo "     Memory Log:     $MEM_LOG_FILE"
echo "     Web Verify:     python3 \"$SCRIPT_DIR/verify_findings.py\" --approach pipeline"
echo "============================================================"
