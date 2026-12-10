#!/usr/bin/env bash
set -euo pipefail

# Approach 2: Automated / Single-Stage Headless Aider Audit Runner (v7 — 15 Stages, LM Studio on port 1235).
# v7 upgrades:
#   - Splits Stage 4a -> 4a1 (DSPEngine.h) + 4a2 (AudioPipeline.h)
#     and Stage 4b -> 4b1 (MonoPolyTracker.h) + 4b2 (10 FX_*.h files)
#   - Proactively reloads the headless MLX model every N stages (default: 3) to flush Metal buffers
#   - Detects empty/OOM Aider outputs and automatically reloads MLX + retries the stage once
#   - Streams LM Studio server logs into logs_aider/lms/
#   - Samples macOS memory pressure & swap into logs_aider/memory/ every 5s with stage markers
#
# Usage:
#   ./run_aider_stage.sh                              # Interactive: pick stage (default: all) + model + context
#   ./run_aider_stage.sh all                          # Interactive model picker -> run all 15 stages (1..9b)
#   ./run_aider_stage.sh 4a1                          # Run Stage 4a1 only (4a runs 4a1+4a2; 4b runs 4b1+4b2)
#   ./run_aider_stage.sh --from-stage 4a1             # Resume from Stage 4a1 through 9b (alias: 4a->4a1, 4b->4b1)
#   ./run_aider_stage.sh --reload-every 3             # Flush MLX Metal pool every 3 stages (0 = disable)
#   ./run_aider_stage.sh 1 --keep-loaded              # Leave headless LM Studio loaded after exit
#   ./run_aider_stage.sh 2b --reuse-loaded            # Attach to an already-running LM Studio server on port 1235
#   ./run_aider_stage.sh list

USER_HOME="${HOME:-/Users/jose}"
AIDER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_ROOT="${MULTIFX_AUDIT_ROOT:-$(cd "$AIDER_DIR/.." && pwd)}"
AIDER_LOGS_DIR="$AUDIT_ROOT/logs_aider"
AIDER_HISTORY_DIR="$AIDER_LOGS_DIR/runs"
LMS_LOGS_DIR="$AIDER_LOGS_DIR/lms"
MEM_LOGS_DIR="$AIDER_LOGS_DIR/memory"

REPO_ROOT="${MULTIFX_REPO_ROOT:-/Users/jose/Documents/Git/MultiFX}"
RULES_FILE="${MULTIFX_AUDIT_RULES:-$REPO_ROOT/AUDIT_RULES.md}"
HW_REF_FILE="${MULTIFX_HW_REF:-$REPO_ROOT/HARDWARE_REF.md}"

LMS="${LMS_CLI:-$USER_HOME/.lmstudio/bin/lms}"
MODELS_ROOT="${LMS_MODELS_DIR:-$USER_HOME/.lmstudio/models}"
LMS_PORT="${LMS_PORT:-1235}"
API_BASE="${LMS_API_BASE:-http://127.0.0.1:${LMS_PORT}}"
if [[ -z "${AIDER_BIN:-}" ]]; then
  AIDER_BIN="$(command -v aider 2>/dev/null || true)"
  if [[ -z "$AIDER_BIN" ]]; then
    for _ac in "$USER_HOME/.local/bin/aider" "/opt/homebrew/bin/aider" "/usr/local/bin/aider" "$USER_HOME/.local/pipx/venvs/aider-chat/bin/aider" "$USER_HOME"/Library/Python/*/bin/aider; do
      [[ -x "$_ac" ]] && AIDER_BIN="$_ac" && break
    done
  fi
  AIDER_BIN="${AIDER_BIN:-$USER_HOME/.local/bin/aider}"
fi
STAGE_TIMEOUT="${LMS_STAGE_TIMEOUT:-900}"
FREQ_PENALTY="${LMS_FREQ_PENALTY:-0.15}"
RELOAD_EVERY="${LMS_RELOAD_EVERY:-2}"
MEM_LOG_INTERVAL="${MULTIFX_MEM_INTERVAL:-5}"

ALL_STAGES=("1" "2a" "2b" "3" "4a1" "4a2" "4b1" "4b2" "5" "6" "7a" "7b" "8" "9a" "9b")
ALL_STAGE_PADS=("01" "02a" "02b" "03" "04a1" "04a2" "04b1" "04b2" "05" "06" "07a" "07b" "08" "09a" "09b")

STAGE_REQ=""
FROM_STAGE=""
REQ_MODEL="${LMS_MODEL_ID:-}"
CTX_OVERRIDE=""
DEFAULT_UNATTENDED_MODEL="qwen2.5-coder-14b-instruct-mlx"
UNATTENDED="${MULTIFX_UNATTENDED:-0}"
INTERACTIVE_MENU=0
NO_PREFLIGHT="${MULTIFX_NO_PREFLIGHT:-0}"
PREFLIGHT_VRAM="${MULTIFX_VRAM_LIMIT:-15.5g}"
PROMPT_TIMEOUT="${MULTIFX_PROMPT_TIMEOUT:-15}"
KEEP_LOADED=0
REUSE_LOADED=0

print_usage() {
  cat <<EOF
Usage:
  $0 [stage|all] [optional_model_id] [options]
  $0 --from-stage <stage> [options]
  $0 list

Available stages (15 total):
  1, 2a, 2b, 3, 4a1, 4a2, 4b1, 4b2, 5, 6, 7a, 7b, 8, 9a, 9b, all
  (Shortcuts: 4a runs 4a1+4a2, 4b runs 4b1+4b2; --from-stage 4a -> 4a1, 4b -> 4b1)

Options:
  --from-stage <stage>     Resume multi-stage Aider sweep from <stage> through 9b
  --model <model_id>       Preselect LM Studio model key/ID (skips interactive model menu)
  --context-length <int>   Context length when loading model (default prompt: 24576)
  --reload-every <N>       Proactively reload headless MLX model every N stages (default: 3, 0=off)
  --mem-interval <sec>     Memory sysctl sample interval in seconds (default: 5)
  --frequency-penalty <f>  Frequency penalty via Aider model-settings (default: 0.15)
  --timeout <sec>          Per-stage API request timeout in seconds (default: 900)
  --keep-loaded            Keep headless LM Studio model & server loaded after script exits
  --reuse-loaded           Attach to an already-running LM Studio server without restarting/unloading
  -h, --help, list         Show this help and log directory info

Logs folders:
  Aider reports:  $AIDER_LOGS_DIR
  LMS server log: $LMS_LOGS_DIR
  Memory log:     $MEM_LOGS_DIR
EOF
}

POS_COUNT=0
POS_1=""
POS_2=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help|list)
      print_usage
      exit 0
      ;;
    --from-stage)
      FROM_STAGE="${2:-}"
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
    --reload-every)
      RELOAD_EVERY="${2:-3}"
      shift 2
      ;;
    --mem-interval)
      MEM_LOG_INTERVAL="${2:-5}"
      shift 2
      ;;
    --frequency-penalty)
      FREQ_PENALTY="${2:-0.15}"
      shift 2
      ;;
    --timeout)
      STAGE_TIMEOUT="${2:-900}"
      shift 2
      ;;
    --keep-loaded)
      KEEP_LOADED=1
      shift
      ;;
    --reuse-loaded)
      REUSE_LOADED=1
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
    -*)
      echo "[ERROR] Unknown option: '$1'. Run '$0 --help' for usage." >&2
      exit 1
      ;;
    *)
      POS_COUNT=$((POS_COUNT + 1))
      if (( POS_COUNT == 1 )); then
        POS_1="$1"
      elif (( POS_COUNT == 2 )); then
        POS_2="$1"
      else
        echo "[ERROR] Too many positional arguments. Run '$0 --help' for usage." >&2
        exit 1
      fi
      shift
      ;;
  esac
done

if (( POS_COUNT >= 1 )); then
  STAGE_REQ="$POS_1"
fi
if (( POS_COUNT >= 2 )) && [[ -z "$REQ_MODEL" ]]; then
  REQ_MODEL="$POS_2"
fi

is_valid_single_stage() {
  local cand="$1"
  local s
  for s in "${ALL_STAGES[@]}"; do
    if [[ "$s" == "$cand" || "0$s" == "$cand" ]]; then
      return 0
    fi
  done
  return 1
}

normalize_stage_key() {
  local raw
  raw="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  case "$raw" in
    01) echo "1" ;;
    02a) echo "2a" ;;
    02b) echo "2b" ;;
    03) echo "3" ;;
    04a) echo "4a" ;;
    04a1) echo "4a1" ;;
    04a2) echo "4a2" ;;
    04b) echo "4b" ;;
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

if [[ ! "$RELOAD_EVERY" =~ ^[0-9]+$ ]]; then
  echo "[ERROR] Invalid --reload-every value: '$RELOAD_EVERY' (expected integer >= 0)." >&2
  exit 1
fi
if [[ ! "$MEM_LOG_INTERVAL" =~ ^[0-9]+$ ]] || (( MEM_LOG_INTERVAL < 1 )); then
  echo "[ERROR] Invalid --mem-interval value: '$MEM_LOG_INTERVAL' (expected integer >= 1)." >&2
  exit 1
fi

if [[ ! -x "$AIDER_BIN" ]]; then
  echo "[ERROR] aider not found at '$AIDER_BIN'. Install aider or export AIDER_BIN=/path/to/aider." >&2
  exit 1
fi

if (( REUSE_LOADED == 0 )) && [[ ! -x "$LMS" ]]; then
  echo "[ERROR] LM Studio CLI not found at: $LMS" >&2
  exit 1
fi

if [[ ! -f "$RULES_FILE" ]]; then
  echo "[ERROR] Missing canonical rules file: $RULES_FILE" >&2
  echo "        Copy AUDIT_RULES.md into $REPO_ROOT first." >&2
  exit 1
fi

mkdir -p \
  "$AIDER_LOGS_DIR" \
  "$AIDER_HISTORY_DIR" \
  "$LMS_LOGS_DIR" \
  "$MEM_LOGS_DIR" \
  "$AUDIT_ROOT/logs_pipeline/lms" \
  "$AUDIT_ROOT/logs_pipeline/memory" \
  "$AUDIT_ROOT/logs_cloud"

if (( UNATTENDED == 1 )) || [[ ! -t 0 ]]; then
  STAGE_REQ="${STAGE_REQ:-all}"
  REQ_MODEL="${REQ_MODEL:-$DEFAULT_UNATTENDED_MODEL}"
  CTX_OVERRIDE="${CTX_OVERRIDE:-24576}"
fi

# Resolve stage selection before starting preflight/LM Studio
if [[ -n "$FROM_STAGE" ]]; then
  FROM_STAGE="$(normalize_stage_key "$FROM_STAGE")"
  [[ "$FROM_STAGE" == "4a" ]] && FROM_STAGE="4a1"
  [[ "$FROM_STAGE" == "4b" ]] && FROM_STAGE="4b1"
  if ! is_valid_single_stage "$FROM_STAGE"; then
    echo "[ERROR] Invalid --from-stage '$FROM_STAGE'. Valid stages: ${ALL_STAGES[*]}" >&2
    exit 1
  fi
  STAGE_REQ="from:${FROM_STAGE}"
elif [[ -n "$STAGE_REQ" ]]; then
  STAGE_REQ="$(normalize_stage_key "$STAGE_REQ")"
  if [[ "$STAGE_REQ" != "all" && "$STAGE_REQ" != "4a" && "$STAGE_REQ" != "4b" ]] && ! is_valid_single_stage "$STAGE_REQ"; then
    echo "[ERROR] Invalid stage '$STAGE_REQ'. Valid: ${ALL_STAGES[*]}, 4a, 4b, all" >&2
    exit 1
  fi
else
  while true; do
    st_in=""
    if (( INTERACTIVE_MENU == 1 )); then
      read -r -p "Stage to audit [default: all, or 1/2a/2b/3/4a1/4a2/4b1/4b2/5/6/7a/7b/8/9a/9b, or q to quit]: " st_in
    else
      if ! read -r -t "$PROMPT_TIMEOUT" -p "Stage to audit [Enter/wait ${PROMPT_TIMEOUT}s for all, or 1..9b, or q]: " st_in; then
        echo ""
        st_in="all"
      fi
    fi
    st_in="$(normalize_stage_key "${st_in:-all}")"
    if [[ "$st_in" == "q" ]]; then
      echo "Cancelled."
      exit 0
    fi
    if [[ "$st_in" == "all" || "$st_in" == "4a" || "$st_in" == "4b" ]] || is_valid_single_stage "$st_in"; then
      STAGE_REQ="$st_in"
      break
    fi
    echo "Invalid stage. Enter 'all', '4a', '4b', or one of: ${ALL_STAGES[*]}"
  done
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

RUN_TIMESTAMP="$(date '+%Y%m%d_%H%M%S')"
LMS_LOG_FILE="$LMS_LOGS_DIR/lms_server_${RUN_TIMESTAMP}.log"
LMS_LATEST_LOG="$LMS_LOGS_DIR/lms_server_latest.log"
MEM_LOG_FILE="$MEM_LOGS_DIR/memory_${RUN_TIMESTAMP}.log"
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
      echo ""
      echo "[INFO] --keep-loaded active: leaving headless LM Studio model loaded on ${API_BASE}/v1."
      echo "       When finished, unload with: \"$LMS\" unload --all && \"$LMS\" server stop && \"$LMS\" daemon down"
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

SELECTED_KEY=""
SELECTED_FMT=""
EFFECTIVE_MODEL_ID="$REQ_MODEL"
CTX_USED="${CTX_OVERRIDE:-24576}"
LOAD_ARGS=()

if (( REUSE_LOADED == 0 )); then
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
    if [[ -z "$CTX_OVERRIDE" ]]; then
      CTX_USED="24576"
    fi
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
      CTX_USED="${CTX_OVERRIDE:-24576}"
      EFFECTIVE_MODEL_ID="$SELECTED_KEY"
    else
      if [[ -n "$CTX_OVERRIDE" ]]; then
        CTX_USED="$CTX_OVERRIDE"
      else
        if (( INTERACTIVE_MENU == 1 )); then
          read -r -p "Context length [default: 24576]: " ctx_input
        else
          read -r -t "$PROMPT_TIMEOUT" -p "Context length [default: 24576]: " ctx_input || { echo ""; ctx_input=""; }
        fi
        CTX_USED="$(printf '%s' "${ctx_input:-24576}" | tr -d '[:space:]')"
      fi
      if [[ ! "$CTX_USED" =~ ^[0-9]+$ ]] || (( CTX_USED < 512 )); then
        echo "[ERROR] Invalid context length: '$CTX_USED'" >&2
        "$LMS" daemon down 2>/dev/null || true
        exit 1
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

  if [[ ! "$CTX_USED" =~ ^[0-9]+$ ]] || (( CTX_USED < 512 )); then
    echo "[ERROR] Invalid context length: '$CTX_USED'" >&2
    "$LMS" daemon down 2>/dev/null || true
    exit 1
  fi

  LOAD_ARGS=("$SELECTED_KEY" --context-length "$CTX_USED")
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
  echo "Loading headless ${SELECTED_KEY} (${SELECTED_FMT}, context=${CTX_USED}, port=${LMS_PORT})..."
  log_mem_marker "INITIAL MODEL LOAD (${SELECTED_KEY})"
  "$LMS" load "${LOAD_ARGS[@]}"

  echo ""
  "$LMS" ps
  echo ""
else
  # Even when attaching to an already-loaded server, capture LMS & memory logs into logs_aider/
  start_telemetry_loggers
  sleep 1
fi

# Auto-resolve exact OpenAI API model ID from LM Studio /v1/models on port 1235
RESOLVED_MODEL="$(
  API_BASE="$API_BASE" REQ_MODEL="$EFFECTIVE_MODEL_ID" python3 - <<'PY'
import json, os, sys, urllib.request

def norm_id(s):
    return "".join(ch for ch in str(s).lower() if ch.isalnum())

api_base = os.environ["API_BASE"].rstrip("/")
req_model = os.environ.get("REQ_MODEL", "").strip()

try:
    with urllib.request.urlopen(f"{api_base}/v1/models", timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
except Exception as exc:
    print(f"ERROR: Could not reach LM Studio at {api_base}/v1/models ({exc})", file=sys.stderr)
    sys.exit(1)

models = []
for m in data.get("data", data.get("models", [])):
    if not isinstance(m, dict):
        continue
    mid = m.get("id") or m.get("key")
    if not mid:
        continue
    if "embed" in str(mid).lower() and str(m.get("type", "")).lower() == "embedding":
        continue
    models.append(str(mid))

if not models:
    print(f"ERROR: No LLM found at {api_base}/v1/models", file=sys.stderr)
    sys.exit(1)

if req_model:
    for m in models:
        if m == req_model:
            print(m)
            sys.exit(0)
    req_lower = req_model.lower()
    req_base = req_model.rsplit("/", 1)[-1].lower()
    req_norm = norm_id(req_base)
    matches = []
    for m in models:
        ml = m.lower()
        mbase = m.rsplit("/", 1)[-1].lower()
        mnorm = norm_id(mbase)
        if ml == req_lower or mbase == req_base or mnorm == req_norm or req_norm in mnorm or mnorm in req_norm:
            matches.append(m)
    if len(matches) == 1:
        print(matches[0])
        sys.exit(0)
    if len(models) == 1:
        print(models[0])
        sys.exit(0)
    print(f"ERROR: Requested model '{req_model}' did not uniquely match /v1/models: {models}", file=sys.stderr)
    sys.exit(1)

try:
    with urllib.request.urlopen(f"{api_base}/api/v1/models", timeout=10) as resp2:
        d2 = json.loads(resp2.read().decode("utf-8"))
    items = d2 if isinstance(d2, list) else d2.get("data", d2.get("models", []))
    loaded_ids = [
        str(it.get("id") or it.get("key"))
        for it in items
        if isinstance(it, dict)
        and str(it.get("state", "")).lower() == "loaded"
        and "embed" not in str(it.get("type", "")).lower()
        and (it.get("id") or it.get("key"))
    ]
    if len(loaded_ids) == 1:
        print(loaded_ids[0])
        sys.exit(0)
except Exception:
    pass

if len(models) == 1:
    print(models[0])
    sys.exit(0)

print(f"ERROR: Multiple models listed at {api_base}/v1/models ({models}); pass --model <id>.", file=sys.stderr)
sys.exit(1)
PY
)"

echo "Model ready on ${API_BASE}/v1 (OpenAI ID: openai/${RESOLVED_MODEL})."
echo "Using canonical rules: ${RULES_FILE}"
if [[ -f "$HW_REF_FILE" ]]; then
  echo "Using hardware ref:    ${HW_REF_FILE}"
else
  echo "[WARN] HARDWARE_REF.md not found at ${HW_REF_FILE} (running without hardware reference)"
fi
echo "Logs output folder:    ${AIDER_LOGS_DIR}"
echo "LMS server log:        ${LMS_LOG_FILE}"
echo "Memory telemetry log:  ${MEM_LOG_FILE} (every ${MEM_LOG_INTERVAL}s)"
echo "Target stage(s):       ${STAGE_REQ} | MLX auto-flush every: ${RELOAD_EVERY} stage(s) | timeout=${STAGE_TIMEOUT}s"

# Feature-detect optional Aider CLI flags safely without SIGPIPE under pipefail
AIDER_HELP_TEXT="$("$AIDER_BIN" --help 2>&1 || true)"
AIDER_EXTRA_ARGS=()
if [[ "$AIDER_HELP_TEXT" == *"--no-pretty"* || "$AIDER_HELP_TEXT" == *"--pretty"* ]]; then
  AIDER_EXTRA_ARGS+=(--no-pretty)
fi
if [[ "$AIDER_HELP_TEXT" == *"--timeout"* ]]; then
  AIDER_EXTRA_ARGS+=(--timeout "$STAGE_TIMEOUT")
fi
if [[ "$AIDER_HELP_TEXT" == *"--restore-chat-history"* ]]; then
  AIDER_EXTRA_ARGS+=(--no-restore-chat-history)
fi
if [[ "$AIDER_HELP_TEXT" == *"--stream"* ]]; then
  AIDER_EXTRA_ARGS+=(--stream)
fi
if [[ "$AIDER_HELP_TEXT" == *"--model-settings-file"* ]]; then
  MODEL_SETTINGS_FILE="$AIDER_LOGS_DIR/.aider.model.settings.yml"
  cat > "$MODEL_SETTINGS_FILE" <<EOF
- name: openai/${RESOLVED_MODEL}
  extra_params:
    frequency_penalty: ${FREQ_PENALTY}
EOF
  AIDER_EXTRA_ARGS+=(--model-settings-file "$MODEL_SETTINGS_FILE")
fi

reload_model() {
  local reason="$1"
  if (( REUSE_LOADED == 1 || ${#LOAD_ARGS[@]} == 0 )); then
    echo "[WARN] --reuse-loaded active; skipping automatic MLX reload (${reason})." >&2
    return 0
  fi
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

validate_aider_output() {
  local file_path="$1"
  FILE_PATH="$file_path" python3 - <<'PY'
import os, re, sys
p = os.environ["FILE_PATH"]
if not os.path.isfile(p):
    sys.exit(1)
txt = open(p, "r", encoding="utf-8", errors="replace").read()
bad_patterns = [
    "kIOGPUCommandBufferCallbackErrorOutOfMemory",
    "Insufficient Memory",
    "Channel Error",
    "APIConnectionError",
    "InternalServerError",
    "ServiceUnavailableError",
    "Empty response",
]
for pat in bad_patterns:
    if pat.lower() in txt.lower():
        print(f"Detected error pattern in Aider output: {pat}", file=sys.stderr)
        sys.exit(2)

# Verify Section 2 was reached, code fences are balanced, and no Section-1 P-tag / Section-2 repetition loop occurred
has_sec2 = bool(re.search(r"(Confirmed\s+Live-Crash|NONE\s+CONFIRMED|\[P[012]-(?:Crash|Freeze|Risk)\]|\*\*P[012]-(?:Crash|Freeze|Risk)\*\*)", txt, re.IGNORECASE))
if not has_sec2 or len(txt.strip()) < 120:
    print(f"Aider output missing Section 2 verdict or truncated ({len(txt.strip())} chars)", file=sys.stderr)
    sys.exit(2)

if txt.count("```") % 2 != 0:
    print("Aider output truncated mid-code-fence (unbalanced ```)", file=sys.stderr)
    sys.exit(2)

in_s2 = False
s1_ptags = 0
title_counts = {}
for ln in txt.splitlines():
    s = ln.strip()
    if re.match(r"^(?:#{1,4}\s*)?2\.\s*Confirmed\s+Live-Crash", s, re.IGNORECASE):
        in_s2 = True
        continue
    m = re.match(r"^[-*+•]\s*(?:[`*_]+)?\[(P[012]-(?:Crash|Freeze|Risk))\]\s*([^|\n]+)", s, re.IGNORECASE)
    if m:
        if not in_s2:
            s1_ptags += 1
        else:
            tn = re.sub(r"[^a-z0-9]+", " ", m.group(2).lower()).strip()
            title_counts[tn] = title_counts.get(tn, 0) + 1

if s1_ptags >= 3:
    print(f"Aider output emitted {s1_ptags} severity tags inside Section 1 (Stage-01 safe-item tagging loop)", file=sys.stderr)
    sys.exit(2)
if any(c >= 5 for c in title_counts.values()):
    print(f"Aider output hit Section-2 repetition loop: {max(title_counts.values())}x identical finding title", file=sys.stderr)
    sys.exit(2)
sys.exit(0)
PY
}

rebuild_combined_aider_report() {
  local combined="$AIDER_LOGS_DIR/full_aider_report_latest.md"
  {
    local sver
    sver="$(cat "$AUDIT_ROOT/SUITE_VERSION.txt" 2>/dev/null || echo v17)"
    echo "# MultiFX LilyGO T-Display-S3 Consolidated Aider Audit Report (${sver} — 15 Stages, Source-Verified)"
    echo ""
    echo "- **Suite Version:** \`${sver}\` | **Updated:** $(date '+%Y-%m-%d %H:%M:%S')"
    echo "- **Model:** \`openai/${RESOLVED_MODEL}\` (context: ${CTX_USED})"
    echo "- **VRAM Wired Limit:** ${WIRED_MB} MB"
    echo "- **MLX Proactive Flush:** Every ${RELOAD_EVERY} stage(s)"
    echo "- **Rules File:** \`${RULES_FILE}\`"
    echo "- **Hardware Ref:** \`${HW_REF_FILE}\`"
    echo "- **Logs Directory:** \`${AIDER_LOGS_DIR}\`"
    echo "- **LMS Server Log:** \`${LMS_LOG_FILE}\`"
    echo "- **Memory Telemetry Log:** \`${MEM_LOG_FILE}\`"
    echo ""
    echo "---"
    local pad f
    for pad in "${ALL_STAGE_PADS[@]}"; do
      f="$AIDER_LOGS_DIR/aider_stage_${pad}.md"
      [[ -f "$f" ]] || continue
      echo ""
      echo "## Stage ${pad}"
      echo ""
      cat "$f"
      echo ""
      echo "---"
    done
  } > "$combined"

  if [[ "$STAGE_REQ" == "all" || "$STAGE_REQ" == from:* ]]; then
    cp "$combined" "$AIDER_LOGS_DIR/full_aider_report_${RUN_TIMESTAMP}.md"
  fi
}

STAGES_SINCE_RELOAD=0

run_one_stage() {
  local stage_key="$1"
  local STAGE_PAD=""
  local STAGE_FILES=()

  case "$stage_key" in
    1|01)
      STAGE_PAD="01"
      STAGE_FILES=("platformio.ini" "partitions_16MB.csv" "include/tft_setup.h" "src/core/SpinlockGuard.h")
      ;;
    2a|02a)
      STAGE_PAD="02a"
      STAGE_FILES=("src/core/main.cpp" "src/core/SystemBootloader.h" "src/core/SystemState.h" "src/core/SystemState.cpp")
      ;;
    2b|02b)
      STAGE_PAD="02b"
      STAGE_FILES=("src/core/SystemActions.h" "src/core/SystemState.h")
      ;;
    3|03)
      STAGE_PAD="03"
      STAGE_FILES=("src/dsp/AudioTask.h" "src/hardware/I2SManager.h" "src/dsp/AudioBufferManager.h" "src/dsp/LUTManager.h" "src/dsp/LUTTask.h")
      ;;
    4a1|04a1)
      STAGE_PAD="04a1"
      STAGE_FILES=("src/dsp/DSPEngine.h")
      ;;
    4a2|04a2)
      STAGE_PAD="04a2"
      STAGE_FILES=("src/dsp/AudioPipeline.h")
      ;;
    4b1|04b1)
      STAGE_PAD="04b1"
      STAGE_FILES=("src/dsp/effects/MonoPolyTracker.h")
      ;;
    4b2|04b2)
      STAGE_PAD="04b2"
      STAGE_FILES=("src/dsp/effects/FX_Capo.h" "src/dsp/effects/FX_Chorus.h" "src/dsp/effects/FX_Feedback.h" "src/dsp/effects/FX_Freeze.h" "src/dsp/effects/FX_Harmony.h" "src/dsp/effects/FX_Pad.h" "src/dsp/effects/FX_Swell.h" "src/dsp/effects/FX_Synth.h" "src/dsp/effects/FX_Vibrato.h" "src/dsp/effects/FX_Whammy.h")
      ;;
    5|05)
      STAGE_PAD="05"
      STAGE_FILES=("src/hardware/BoardHAL.h" "src/hardware/PowerManager.h" "src/hardware/USBMscManager.h")
      ;;
    6|06)
      STAGE_PAD="06"
      STAGE_FILES=("src/hardware/BluetoothManager.h")
      ;;
    7a|07a)
      STAGE_PAD="07a"
      STAGE_FILES=("src/control/InputManager.h" "src/control/PedalManager.h")
      ;;
    7b|07b)
      STAGE_PAD="07b"
      STAGE_FILES=("src/control/MidiHandler.h" "src/control/MidiRouter.h")
      ;;
    8|08)
      STAGE_PAD="08"
      STAGE_FILES=("src/system/DisplayManager.h")
      ;;
    9a|09a)
      STAGE_PAD="09a"
      STAGE_FILES=("src/system/SettingsManager.h" "src/system/FirmwareManager.h" "src/system/SerialMonitor.h")
      ;;
    9b|09b)
      STAGE_PAD="09b"
      STAGE_FILES=("src/system/TelemetryManager.h" "src/system/StressTester.h")
      ;;
    *)
      echo "[ERROR] Unknown stage: '$stage_key'. Valid: ${ALL_STAGES[*]}, 4a, 4b, all" >&2
      exit 1
      ;;
  esac

  local prompt_file="$AIDER_DIR/stage_${STAGE_PAD}.md"
  if [[ ! -f "$prompt_file" ]]; then
    echo "[ERROR] Stage prompt file not found: $prompt_file" >&2
    exit 1
  fi

  if (( REUSE_LOADED == 0 && RELOAD_EVERY > 0 && STAGES_SINCE_RELOAD >= RELOAD_EVERY )); then
    reload_model "proactive flush after ${STAGES_SINCE_RELOAD} stages"
    STAGES_SINCE_RELOAD=0
  fi

  local out_latest="$AIDER_LOGS_DIR/aider_stage_${STAGE_PAD}.md"
  local read_args=(--read "AUDIT_RULES.md")
  if [[ -f "$HW_REF_FILE" ]]; then
    read_args+=(--read "HARDWARE_REF.md")
  fi
  local f
  for f in "${STAGE_FILES[@]}"; do
    read_args+=(--read "$f")
  done

  local attempt=1
  local max_attempts=2
  (( REUSE_LOADED == 1 )) && max_attempts=1

  while (( attempt <= max_attempts )); do
    local ts
    ts="$(date '+%Y%m%d_%H%M%S')"
    local out_tmp="$AIDER_HISTORY_DIR/.tmp_aider_stage_${STAGE_PAD}_${ts}.md"
    local out_archive="$AIDER_HISTORY_DIR/aider_stage_${STAGE_PAD}_${ts}.md"

    echo "============================================================"
    echo "[*] Running Aider Stage ${STAGE_PAD} (attempt ${attempt}/${max_attempts}) | model: openai/${RESOLVED_MODEL}"
    echo "[*] Saving to: ${out_latest}"
    echo "============================================================"
    log_mem_marker "START Aider Stage ${STAGE_PAD} (attempt ${attempt})"

    local aider_rc=0
    set +e
    MASKED_MIRROR_DIR="$AIDER_LOGS_DIR/.masked_lilygo_mirror"
    if [[ ! -d "$MASKED_MIRROR_DIR/src" ]]; then
      python3 "$AUDIT_ROOT/audit_source_verifier.py" --repo-root "$REPO_ROOT" --create-masked-mirror "$MASKED_MIRROR_DIR" 2>/dev/null || true
    fi
    AIDER_WORKDIR="$REPO_ROOT"
    AIDER_GIT_ARGS=()
    if [[ -d "$MASKED_MIRROR_DIR/src" ]]; then
      AIDER_WORKDIR="$MASKED_MIRROR_DIR"
      [[ "$AIDER_HELP_TEXT" == *"--git"* ]] && AIDER_GIT_ARGS+=(--no-git)
    fi
    (
      cd "$AIDER_WORKDIR"
      OPENAI_TIMEOUT="$STAGE_TIMEOUT" LITELLM_REQUEST_TIMEOUT="$STAGE_TIMEOUT" \
        "$AIDER_BIN" \
        --openai-api-base "${API_BASE}/v1" \
        --openai-api-key lm-studio \
        --model "openai/${RESOLVED_MODEL}" \
        --chat-mode ask \
        --map-tokens 0 \
        --no-auto-commits \
        --no-show-model-warnings \
        --chat-history-file "$AIDER_LOGS_DIR/.aider.chat.history.md" \
        --input-history-file "$AIDER_LOGS_DIR/.aider.input.history" \
        --yes \
        ${AIDER_GIT_ARGS[@]+"${AIDER_GIT_ARGS[@]}"} \
        ${AIDER_EXTRA_ARGS[@]+"${AIDER_EXTRA_ARGS[@]}"} \
        "${read_args[@]}" \
        --message-file "$prompt_file"
    ) 2>&1 | tee "$out_tmp"
    aider_rc=${PIPESTATUS[0]}
    set -e

    local valid_rc=0
    if (( aider_rc == 0 )); then
      set +e
      validate_aider_output "$out_tmp"
      valid_rc=$?
      set -e
    else
      valid_rc=$aider_rc
    fi

    log_mem_marker "END Aider Stage ${STAGE_PAD} (attempt ${attempt}, aider_rc=${aider_rc}, valid_rc=${valid_rc})"

    if (( aider_rc == 0 && valid_rc == 0 )); then
      python3 "$AUDIT_ROOT/audit_source_verifier.py" --repo-root "$REPO_ROOT" --filter-markdown "$out_tmp" || true
      mv "$out_tmp" "$out_latest"
      cp "$out_latest" "$out_archive"
      STAGES_SINCE_RELOAD=$((STAGES_SINCE_RELOAD + 1))
      return 0
    fi

    # Save failed attempt under runs/ for debugging without overwriting latest good stage output
    mv "$out_tmp" "$AIDER_HISTORY_DIR/FAILED_aider_stage_${STAGE_PAD}_${ts}.md" 2>/dev/null || true

    if (( attempt < max_attempts )); then
      echo "[WARN] Aider Stage ${STAGE_PAD} failed or returned empty/OOM output (rc=${valid_rc})." >&2
      echo "[WARN] Flushing MLX model and retrying Stage ${STAGE_PAD} once..." >&2
      reload_model "recovery after Aider Stage ${STAGE_PAD} failure rc=${valid_rc}"
      STAGES_SINCE_RELOAD=0
      attempt=$((attempt + 1))
      sleep 2
    else
      echo "[ERROR] Aider Stage ${STAGE_PAD} failed after ${max_attempts} attempt(s) (rc=${valid_rc})." >&2
      echo "        Resume later with: \"$0\" --from-stage ${stage_key}" >&2
      return 1
    fi
  done
}

if [[ "$STAGE_REQ" == "all" ]]; then
  for s in "${ALL_STAGES[@]}"; do
    run_one_stage "$s"
    sleep 2
  done
elif [[ "$STAGE_REQ" == "4a" ]]; then
  run_one_stage "4a1"
  sleep 2
  run_one_stage "4a2"
elif [[ "$STAGE_REQ" == "4b" ]]; then
  run_one_stage "4b1"
  sleep 2
  run_one_stage "4b2"
elif [[ "$STAGE_REQ" == from:* ]]; then
  target_from="${STAGE_REQ#from:}"
  started=0
  for s in "${ALL_STAGES[@]}"; do
    if (( started == 0 )); then
      if [[ "$s" == "$target_from" ]]; then
        started=1
      else
        echo "[SKIP] Stage $s skipped (resuming from $target_from)"
        continue
      fi
    fi
    run_one_stage "$s"
    sleep 2
  done
else
  run_one_stage "$STAGE_REQ"
fi

rebuild_combined_aider_report
echo "============================================================"
echo "[OK] Aider audit run complete."
echo "     Aider logs dir:   $AIDER_LOGS_DIR"
if [[ "$STAGE_REQ" == "all" || "$STAGE_REQ" == from:* ]]; then
  echo "     Run Snapshot:     $AIDER_LOGS_DIR/full_aider_report_${RUN_TIMESTAMP}.md"
fi
echo "     Combined Report:  $AIDER_LOGS_DIR/full_aider_report_latest.md"
echo "     LMS Server Log:   $LMS_LOG_FILE"
echo "     Memory Log:       $MEM_LOG_FILE"
echo "     Web Verify:       python3 \"$AUDIT_ROOT/verify_findings.py\" --approach aider"
echo "============================================================"
