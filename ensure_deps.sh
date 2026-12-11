#!/usr/bin/env bash
set -euo pipefail

# Required dependency verifier & installer for Local_audit_scripting_for_local_LLM
# Usage:
#   ./ensure_deps.sh           # Verify and install/update missing dependencies
#   ./ensure_deps.sh --check   # Read-only verification (used by check_prereqs.sh & run_self_test.sh)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHECK_ONLY=0
if [ "${1:-}" = "--check" ]; then
  CHECK_ONLY=1
fi

MISSING=0

# 1. Python 3.10+ runtime
PY_OK=0
if command -v python3 >/dev/null 2>&1; then
  PY_OK="$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 10) else 0)' 2>/dev/null || echo 0)"
fi
if [ "$PY_OK" != "1" ]; then
  if [ "$CHECK_ONLY" -eq 0 ] && command -v brew >/dev/null 2>&1; then
    echo "[SYNC] Installing/upgrading python3 via Homebrew..."
    brew install python@3.12 || true
    PY_OK="$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 10) else 0)' 2>/dev/null || echo 0)"
  fi
fi
if [ "$PY_OK" != "1" ]; then
  echo "[FAIL] Python 3.10+ is required." >&2
  MISSING=$((MISSING + 1))
fi

# 2. Required Python stdlib modules used across suite engines
if [ "$PY_OK" = "1" ]; then
  if ! python3 -c 'import argparse, ast, datetime, hashlib, json, os, pathlib, re, shutil, subprocess, tempfile, urllib.request, zipfile' >/dev/null 2>&1; then
    echo "[FAIL] Required Python 3 standard library modules are incomplete." >&2
    MISSING=$((MISSING + 1))
  fi
fi

# 3. Required CLI tools (bash, git, zip, curl)
for cmd in bash git zip curl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    if [ "$CHECK_ONLY" -eq 0 ] && command -v brew >/dev/null 2>&1; then
      echo "[SYNC] Installing missing CLI dependency: $cmd..."
      brew install "$cmd" || true
    fi
    if ! command -v "$cmd" >/dev/null 2>&1; then
      echo "[FAIL] Missing required CLI tool: $cmd" >&2
      MISSING=$((MISSING + 1))
    fi
  fi
done

# 4. Optional requirements.txt support (if added in future versions)
REQ_FILE="$SCRIPT_DIR/requirements.txt"
if [ -f "$REQ_FILE" ] && [ "$PY_OK" = "1" ]; then
  if [ "$CHECK_ONLY" -eq 1 ]; then
    if ! REQ_P="$REQ_FILE" python3 - <<'PYEOF'
import importlib.metadata, os, re, sys
req_p = os.environ['REQ_P']
missing = []
for raw in open(req_p, encoding='utf-8'):
    ln = raw.strip()
    if not ln or ln.startswith('#'):
        continue
    pkg = re.split(r'[<>=!~\[\s;]', ln, maxsplit=1)[0].strip()
    if not pkg:
        continue
    try:
        importlib.metadata.version(pkg)
    except importlib.metadata.PackageNotFoundError:
        missing.append(pkg)
if missing:
    print('[FAIL] Missing pip packages: ' + ', '.join(missing), file=sys.stderr)
    sys.exit(1)
PYEOF
    then
      MISSING=$((MISSING + 1))
    fi
  else
    echo "[SYNC] Installing/updating Python packages from requirements.txt..."
    python3 -m pip install -r "$REQ_FILE"
  fi
fi

if [ "$MISSING" -gt 0 ]; then
  echo "[FAIL] Local_audit_scripting_for_local_LLM dependency check failed ($MISSING issue(s))." >&2
  exit 1
fi

PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")')"
echo "[OK] Local_audit_scripting_for_local_LLM dependencies verified (Python v${PY_VER} stdlib + bash/git/zip/curl)."
