#!/usr/bin/env bash
set -euo pipefail

# Zero-VRAM Prerequisites & Environment Doctor (v18)
# Checks Python 3.10+, audit scripts, firmware repository, headless LM Studio CLI,
# downloaded 14B MLX model, passwordless VRAM sudoers scripts, optional scanners,
# and Tavily/SearXNG web-verification readiness without modifying VRAM or loading LLMs.
#
# Usage:
#   ~/Documents/audit_preflight.sh doctor
#   ./check_prereqs.sh

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_ROOT="${MULTIFX_AUDIT_ROOT:-$SCRIPT_DIR}"
REPO_ROOT="${MULTIFX_REPO_ROOT:-$HOME/Documents/Git/MultiFX}"
PREFLIGHT_SH="${MULTIFX_PREFLIGHT_SCRIPT:-$HOME/Documents/audit_preflight.sh}"
SET_VRAM_SH="${SET_VRAM_SH:-$HOME/Documents/set_vram.sh}"
LMS_BIN="${LMS_CLI:-$HOME/.lmstudio/bin/lms}"
TARGET_MODEL="${LMS_MODEL_ID:-qwen2.5-coder-14b-instruct-mlx}"

if [[ -f "$AUDIT_ROOT/.env.local" ]]; then
  # shellcheck disable=SC1090
  source "$AUDIT_ROOT/.env.local" 2>/dev/null || true
fi

SUITE_VER="$(cat "$AUDIT_ROOT/VERSION.txt" 2>/dev/null || echo unknown)"
FAIL_COUNT=0
WARN_COUNT=0

pass_msg() { printf "  [OK]   %s\n" "$1"; }
info_msg() { printf "  [INFO] %s\n" "$1"; }
warn_msg() { printf "  [WARN] %s\n" "$1"; WARN_COUNT=$((WARN_COUNT + 1)); }
fail_msg() { printf "  [FAIL] %s\n" "$1"; FAIL_COUNT=$((FAIL_COUNT + 1)); }

echo "============================================================"
echo "[MultiFX Audit Suite Doctor — ${SUITE_VER}] (0 VRAM, Read-Only)"
echo "============================================================"

# 1. Suite files, root directory map, & Git auto-version hook
if [[ "$SUITE_VER" != "unknown" && -f "$AUDIT_ROOT/Log_dir_structure.txt" && -f "$AUDIT_ROOT/CHANGELOG.md" ]]; then
  pass_msg "Audit root metadata present (VERSION=${SUITE_VER}, Log_dir_structure.txt, CHANGELOG.md)"
else
  fail_msg "Missing VERSION.txt, Log_dir_structure.txt, or CHANGELOG.md in $AUDIT_ROOT"
fi
if [[ -f "$AUDIT_ROOT/bump_version.py" && -x "$AUDIT_ROOT/.githooks/pre-commit" ]]; then
  if [[ -d "$AUDIT_ROOT/.git" ]] && command -v git >/dev/null 2>&1; then
    HOOKS_PATH="$(git -C "$AUDIT_ROOT" config --get core.hooksPath 2>/dev/null || echo unset)"
    if [[ "$HOOKS_PATH" == ".githooks" ]]; then
      pass_msg "Auto-version pre-commit hook active (core.hooksPath=.githooks)"
    else
      warn_msg "Git pre-commit hook not active yet (run: python3 \"$AUDIT_ROOT/bump_version.py\" --install-hook)"
    fi
  else
    pass_msg "Auto-version scripts present (bump_version.py, .githooks/pre-commit)"
  fi
else
  warn_msg "Missing bump_version.py or executable .githooks/pre-commit in $AUDIT_ROOT"
fi
if [[ -x "$AUDIT_ROOT/ensure_deps.sh" ]]; then
  if bash "$AUDIT_ROOT/ensure_deps.sh" --check >/dev/null 2>&1; then
    pass_msg "Required runtime & CLI dependencies verified (ensure_deps.sh)"
  else
    fail_msg "Missing required dependencies (run: $AUDIT_ROOT/ensure_deps.sh)"
  fi
else
  warn_msg "Missing executable ensure_deps.sh in $AUDIT_ROOT"
fi

# 2. Python 3.10+
if command -v python3 >/dev/null 2>&1; then
  PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
  PY_OK="$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 10) else 0)')"
  if [[ "$PY_OK" == "1" ]]; then
    pass_msg "Python 3 runtime: v${PY_VER}"
  else
    fail_msg "Python >= 3.10 required (found v${PY_VER})"
  fi
else
  fail_msg "python3 not found in PATH"
fi

# 3. Target Firmware Repository & Canonical Rules / Hardware Truth
if [[ -d "$REPO_ROOT/src" && -f "$REPO_ROOT/AUDIT_RULES.md" && -f "$REPO_ROOT/HARDWARE_REF.md" ]]; then
  pass_msg "Firmware repo & canonical truth files verified ($REPO_ROOT)"
else
  fail_msg "Missing $REPO_ROOT/src, AUDIT_RULES.md, or HARDWARE_REF.md"
fi

# 4. Host Preflight & Passwordless VRAM Scripts
if [[ -x "$PREFLIGHT_SH" && -x "$SET_VRAM_SH" ]]; then
  CUR_WIRED="$(sysctl -n iogpu.wired_limit_mb 2>/dev/null || echo 'n/a')"
  pass_msg "Host scripts executable ($PREFLIGHT_SH, $SET_VRAM_SH; active wired VRAM=${CUR_WIRED} MB)"
else
  warn_msg "Host scripts missing or non-executable at $PREFLIGHT_SH / $SET_VRAM_SH"
fi

if [[ -f "/etc/sudoers.d/multifx_vram" ]] || sudo -n -l 2>/dev/null | grep -q "iogpu.wired_limit_mb"; then
  pass_msg "Passwordless wired-VRAM sudoers rule detected (/etc/sudoers.d/multifx_vram)"
else
  info_msg "Could not confirm /etc/sudoers.d/multifx_vram read-only (normal in non-macOS sandboxes)"
fi

# 5. Headless LM Studio CLI & 14B Model Check
if [[ -x "$LMS_BIN" ]]; then
  pass_msg "LM Studio CLI found ($LMS_BIN)"
  MODELS_DIR="${LMS_MODELS_DIR:-$HOME/.lmstudio/models}"
  if [[ -d "$MODELS_DIR" ]] && find "$MODELS_DIR" -maxdepth 4 -iname "*${TARGET_MODEL}*" 2>/dev/null | grep -q .; then
    pass_msg "Target model directory detected for '${TARGET_MODEL}'"
  else
    warn_msg "Could not find '${TARGET_MODEL}' under $MODELS_DIR (verify via '$LMS_BIN ls --llm')"
  fi
else
  warn_msg "LM Studio CLI not found at $LMS_BIN (required only for live LLM runs; cached/offline runs still work)"
fi

# 6. Optional Fast Static Scanners & Web Verification Backends
for opt_bin in rg semgrep claude gemini; do
  if command -v "$opt_bin" >/dev/null 2>&1; then
    info_msg "Optional tool available: $opt_bin ($(command -v "$opt_bin"))"
  fi
done

TAV_DETECTED="$(AUDIT_R="$AUDIT_ROOT" REPO_R="$REPO_ROOT" python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["AUDIT_R"])
import verify_findings as vf
k = vf.resolve_tavily_key("", "")
print("yes" if k else "no")
PY
)"
if [[ "$TAV_DETECTED" == "yes" ]]; then
  pass_msg "Web verification backend: Tavily API key detected (ready for 'audit_preflight.sh verify-web')"
else
  SEARX_URL="${SEARXNG_URL:-http://127.0.0.1:8080}"
  if curl -fsS --max-time 2 "${SEARX_URL%/}/search?q=esp32&format=json" >/dev/null 2>&1; then
    pass_msg "Web verification backend: Local SearXNG reachable at ${SEARX_URL}"
  else
    warn_msg "No TAVILY_API_KEY detected and SearXNG (${SEARX_URL}) not running (set TAVILY_API_KEY in $AUDIT_ROOT/.env.local for verify-web)"
  fi
fi

echo "------------------------------------------------------------"
if (( FAIL_COUNT > 0 )); then
  echo "[DOCTOR RESULT] FAILED (${FAIL_COUNT} critical issue(s), ${WARN_COUNT} warning(s))."
  exit 1
fi
echo "[DOCTOR RESULT] READY (0 critical issues, ${WARN_COUNT} warning(s))."
echo "============================================================"
