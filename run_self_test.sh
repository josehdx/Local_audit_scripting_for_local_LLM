#!/usr/bin/env bash
set -euo pipefail

# Unified Zero-VRAM Offline Self-Test Runner (v17)
# Verifies:
#   1. SUITE_VERSION.txt, Log_dir_structure.txt, and CHANGELOG.md version & file-map sync
#   2. Python bytecode compilation (py_compile) & Bash syntax validation (bash -n)
#   3. Deterministic Canary Regression Oracle (100% recall on 2 real bugs, 0 FP, rule-explosion cap)
#   4. Isolated sandbox Mode A (--fixture) + Mode B (--fixture) + verify_findings.py C++ `||` extraction
#   5. Read-only offline replay simulation (replay_simulate.py) if recorded batch logs exist
#
# Usage:
#   ~/Documents/audit_preflight.sh self-test
#   ./run_self_test.sh [--quick]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_ROOT="${MULTIFX_AUDIT_ROOT:-$SCRIPT_DIR}"
REPO_ROOT="${MULTIFX_REPO_ROOT:-/Users/jose/Documents/Git/MultiFX}"
PREFLIGHT_SH="${MULTIFX_PREFLIGHT_SCRIPT:-$HOME/Documents/audit_preflight.sh}"
SET_VRAM_SH="${SET_VRAM_SH:-$HOME/Documents/set_vram.sh}"
QUICK_MODE=0

if [[ "${1:-}" == "--quick" ]]; then
  QUICK_MODE=1
fi

SUITE_VER="$(cat "$AUDIT_ROOT/SUITE_VERSION.txt" 2>/dev/null | tr -d '[:space:]')"
if [[ -z "$SUITE_VER" ]]; then
  echo "[FAIL] Missing or empty $AUDIT_ROOT/SUITE_VERSION.txt" >&2
  exit 1
fi

echo "============================================================"
echo "[MultiFX Self-Test Suite (${SUITE_VER})] Running 0-VRAM Verification..."
echo "============================================================"

# 1. Verify version & root Log_dir_structure.txt / CHANGELOG.md sync
AUDIT_R="$AUDIT_ROOT" S_VER="$SUITE_VER" python3 - <<'PY'
import os, sys

audit_r = os.environ["AUDIT_R"]
s_ver = os.environ["S_VER"]

struct_p = os.path.join(audit_r, "Log_dir_structure.txt")
chg_p = os.path.join(audit_r, "CHANGELOG.md")
assert os.path.isfile(struct_p), f"Missing {struct_p}"
assert os.path.isfile(chg_p), f"Missing {chg_p}"

struct_txt = open(struct_p, "r", encoding="utf-8").read()
chg_txt = open(chg_p, "r", encoding="utf-8").read()

assert f"({s_ver})" in struct_txt or s_ver in struct_txt, f"Log_dir_structure.txt out of sync with {s_ver}"
assert f"## [{s_ver}]" in chg_txt or f"## {s_ver}" in chg_txt, f"CHANGELOG.md missing section for {s_ver}"

required_entries = [
    "SUITE_VERSION.txt",
    "Log_dir_structure.txt",
    "CHANGELOG.md",
    ".env.example",
    ".gitignore",
    "ORACLE_AUDIT_DASHBOARD.md",
    "audit_common.py",
    "audit_source_verifier.py",
    "oracle_engine.py",
    "replay_simulate.py",
    "static_triage.py",
    "run_static_triage.sh",
    "adversarial_verify.py",
    "run_adversarial_audit.sh",
    "verify_findings.py",
    "check_prereqs.sh",
    "package_cloud_verify.sh",
    "run_self_test.sh",
]
for req in required_entries:
    assert req in struct_txt, f"Required entry '{req}' missing from Log_dir_structure.txt"

print(f"  [PASS] Version & Log_dir_structure.txt sync verified ({s_ver}, {len(required_entries)} core entries checked)")
PY

# 2. Syntax check all Python & Bash files
for py_f in "$AUDIT_ROOT"/*.py; do
  python3 -m py_compile "$py_f"
done
for sh_f in "$AUDIT_ROOT"/*.sh "$AUDIT_ROOT"/aider_stages/*.sh; do
  [[ -f "$sh_f" ]] && bash -n "$sh_f"
done
[[ -f "$PREFLIGHT_SH" ]] && bash -n "$PREFLIGHT_SH"
[[ -f "$SET_VRAM_SH" ]] && bash -n "$SET_VRAM_SH"
echo "  [PASS] Python bytecode (py_compile) & Bash syntax (bash -n) clean"

# 3. Deterministic Canary Regression Oracle
python3 "$AUDIT_ROOT/oracle_engine.py" gate-rules   --audit-root "$AUDIT_ROOT"   --repo-root "$REPO_ROOT"   --candidate "$AUDIT_ROOT/static_audit_rules.json" >/dev/null
echo "  [PASS] Canary Regression Oracle passed (100% recall on P0/P2 bugs, 0 false positives)"

if (( QUICK_MODE == 0 )); then
  # 4. Isolated sandbox Mode A + Mode B --fixture + verify_findings.py parser check
  TMP_SANDBOX="$(mktemp -d "${TMPDIR:-/tmp}/multifx_selftest.XXXXXX")"
  trap 'rm -rf "$TMP_SANDBOX"' EXIT
  mkdir -p "$TMP_SANDBOX/logs_static_triage" "$TMP_SANDBOX/logs_adversarial"

  python3 "$AUDIT_ROOT/static_triage.py"     --fixture     --out-dir "$TMP_SANDBOX/logs_static_triage" >/dev/null 2>&1

  python3 "$AUDIT_ROOT/adversarial_verify.py"     --fixture     --audit-root "$TMP_SANDBOX"     --seed-from static_triage     --out-dir "$TMP_SANDBOX/logs_adversarial" >/dev/null 2>&1

  AUDIT_R="$AUDIT_ROOT" SBX="$TMP_SANDBOX" python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["AUDIT_R"])
import verify_findings as vf

adv_md = open(os.path.join(os.environ["SBX"], "logs_adversarial", "adversarial_report_latest.md"), "r", encoding="utf-8").read()
items = vf.extract_findings(adv_md)
assert len(items) == 2, f"Expected 2 surviving fixture findings, got {len(items)}"
assert all("|  |" not in it["body"] for it in items), "C++ || operator corrupted by Markdown pipe splitter"
PY
  echo "  [PASS] Isolated Mode A + Mode B --fixture & verify_findings.py parser checks passed"

  # 5. Read-only offline replay check if recorded batches exist
  if [[ -d "$AUDIT_ROOT/logs_static_triage/latest_batches" ]] && ls "$AUDIT_ROOT/logs_static_triage/latest_batches"/batch_*.json >/dev/null 2>&1; then
    if [[ -d "$REPO_ROOT/src" ]]; then
      python3 "$AUDIT_ROOT/replay_simulate.py" --audit-root "$AUDIT_ROOT" --repo-root "$REPO_ROOT" >/dev/null 2>&1
      echo "  [PASS] Offline replay_simulate.py verified recorded logs against live repo (<1s, read-only)"
    fi
  fi
fi

echo "============================================================"
echo "[OK] All MultiFX ${SUITE_VER} Self-Tests Passed (0 VRAM, 0 LLM calls)!"
echo "============================================================"
