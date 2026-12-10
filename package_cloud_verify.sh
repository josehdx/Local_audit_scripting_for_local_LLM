#!/usr/bin/env bash
set -euo pipefail

# Zero-VRAM Cloud AI Verification Packager (v18)
# Bundles latest Mode A / Mode B / Web-Verified reports, JSONs, telemetry logs,
# canonical AUDIT_RULES.md + HARDWARE_REF.md + platformio.ini, and all flagged
# C++ source files into a single Desktop zip for Gemini or Claude Web verification.
#
# Usage:
#   ~/Documents/audit_preflight.sh package-cloud
#   ./package_cloud_verify.sh [--out /path/to/output.zip]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUDIT_ROOT="${MULTIFX_AUDIT_ROOT:-$SCRIPT_DIR}"
REPO_ROOT="${MULTIFX_REPO_ROOT:-/Users/jose/Documents/Git/MultiFX}"
TS="$(date '+%Y%m%d_%H%M%S')"
OUT_ZIP="${HOME}/Desktop/MultiFX_cloud_verify_${TS}.zip"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out|-o)
      OUT_ZIP="${2:?Missing path after --out}"
      shift 2
      ;;
    -h|--help)
      echo "Usage: $0 [--out <output.zip>]"
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

mkdir -p "$(dirname "$OUT_ZIP")"

AUDIT_ROOT_ENV="$AUDIT_ROOT" REPO_ROOT_ENV="$REPO_ROOT" OUT_ZIP_ENV="$OUT_ZIP" python3 - <<'PY'
import os
import re
import sys
import zipfile

audit_root = os.environ["AUDIT_ROOT_ENV"]
repo_root = os.environ["REPO_ROOT_ENV"]
out_zip = os.environ["OUT_ZIP_ENV"]

candidates = [
    ("audit_logs/SUITE_VERSION.txt", os.path.join(audit_root, "SUITE_VERSION.txt")),
    ("audit_logs/Log_dir_structure.txt", os.path.join(audit_root, "Log_dir_structure.txt")),
    ("audit_logs/ORACLE_AUDIT_DASHBOARD.md", os.path.join(audit_root, "ORACLE_AUDIT_DASHBOARD.md")),
    ("audit_logs/logs_static_triage/triage_report_latest.md", os.path.join(audit_root, "logs_static_triage", "triage_report_latest.md")),
    ("audit_logs/logs_static_triage/triage_results_latest.json", os.path.join(audit_root, "logs_static_triage", "triage_results_latest.json")),
    ("audit_logs/logs_static_triage/verified_audit_report_latest.md", os.path.join(audit_root, "logs_static_triage", "verified_audit_report_latest.md")),
    ("audit_logs/logs_static_triage/lms/lms_server_latest.log", os.path.join(audit_root, "logs_static_triage", "lms", "lms_server_latest.log")),
    ("audit_logs/logs_static_triage/memory/memory_latest.log", os.path.join(audit_root, "logs_static_triage", "memory", "memory_latest.log")),
    ("audit_logs/logs_adversarial/adversarial_report_latest.md", os.path.join(audit_root, "logs_adversarial", "adversarial_report_latest.md")),
    ("audit_logs/logs_adversarial/skeptic_verdicts_latest.json", os.path.join(audit_root, "logs_adversarial", "skeptic_verdicts_latest.json")),
    ("audit_logs/logs_adversarial/verified_audit_report_latest.md", os.path.join(audit_root, "logs_adversarial", "verified_audit_report_latest.md")),
    ("audit_logs/logs_adversarial/lms/lms_server_latest.log", os.path.join(audit_root, "logs_adversarial", "lms", "lms_server_latest.log")),
    ("audit_logs/logs_adversarial/memory/memory_latest.log", os.path.join(audit_root, "logs_adversarial", "memory", "memory_latest.log")),
    ("repo/AUDIT_RULES.md", os.path.join(repo_root, "AUDIT_RULES.md")),
    ("repo/HARDWARE_REF.md", os.path.join(repo_root, "HARDWARE_REF.md")),
    ("repo/CLAUDE.md", os.path.join(repo_root, "CLAUDE.md")),
    ("repo/platformio.ini", os.path.join(repo_root, "platformio.ini")),
]

referenced_rel = {
    "src/dsp/LUTManager.h",
    "src/core/SystemActions.h",
    "src/control/MidiHandler.h",
}
for rpt in [
    os.path.join(audit_root, "logs_adversarial", "adversarial_report_latest.md"),
    os.path.join(audit_root, "logs_adversarial", "skeptic_verdicts_latest.json"),
]:
    if os.path.isfile(rpt):
        txt = open(rpt, "r", encoding="utf-8", errors="replace").read()
        for m in re.finditer(r"\b((?:src|include)/[A-Za-z0-9_./-]+\.(?:h|hpp|cpp|c|ino))\b", txt):
            referenced_rel.add(m.group(1))

for rel_cpp in sorted(referenced_rel):
    candidates.append((f"repo/{rel_cpp}", os.path.join(repo_root, rel_cpp)))

added = []
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for arc_name, fs_path in candidates:
        if os.path.isfile(fs_path):
            zf.write(fs_path, arcname=arc_name)
            added.append(arc_name)

if not added:
    print("[ERROR] No audit reports or repo files found to package.", file=sys.stderr)
    sys.exit(1)

print(f"[OK] Packaged {len(added)} file(s) into Cloud Verification Bundle:")
print(f"     {out_zip}")
print("     Upload this zip to Gemini or Claude Web alongside AI_cloud_prompt.md (or ask it to verify Mode A/B verdicts).")
PY
