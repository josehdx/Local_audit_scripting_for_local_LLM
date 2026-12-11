#!/usr/bin/env python3
"""
Shared helpers for MultiFX ESP32-S3 local audit modes (Mode A: Static-Seeded Triage
and Mode B: Adversarial Hunter/Skeptic Verification).

Key invariants enforced here:
1. Stateless MLX Requests: Every call to LM Studio (`http://127.0.0.1:1235/v1/chat/completions`)
   sends a fresh 2-message `[system, user]` payload with zero conversation history carryover.
2. Hard Per-Call Token Budgets: Calibrated to `qwen2.5-coder-14b-instruct-mlx` (~2.72 chars/token
   on numbered C++). Targets ~8k-14k total tokens per call and strictly rejects/trims before 24k.
3. Active-Target Preprocessor Masking: Masks `#ifdef TARGET_BANANA`, `#if defined(TARGET_BANANA)`,
   and `#if 0` blocks while preserving exact 1-based `L0001:` line numbers (`FP-02`, `FP-05`).
4. Zero-Dependency C++ Function/AST Slicer: Extracts enclosing C++ function/method/struct slices
   via brace-balanced scanning, with optional Tree-sitter (`tree_sitter_cpp`) and
   `codebase-memory-mcp` caller/callee enrichment when installed.
"""
import datetime
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

# ------------------------------------------------------------------------------
# Local Model Endpoint & Token Budget Defaults (Edit or override via CLI/env)
# ------------------------------------------------------------------------------
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _load_dotenv_if_present(dotenv_path: str) -> None:
    if not dotenv_path or not os.path.isfile(dotenv_path):
        return
    try:
        with open(dotenv_path, "r", encoding="utf-8", errors="replace") as f:
            for raw_ln in f:
                ln = raw_ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                m = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", ln)
                if not m:
                    continue
                k, v = m.group(1), m.group(2).strip().strip("'\"").strip()
                if v and not v.lower().startswith("your_") and k not in os.environ:
                    os.environ[k] = v
    except Exception:
        pass


_load_dotenv_if_present(os.path.join(SCRIPT_DIR, ".env.local"))

_SUITE_VER_FILE = os.path.join(SCRIPT_DIR, "VERSION.txt")
AUDIT_SUITE_VERSION = (
    open(_SUITE_VER_FILE, "r", encoding="utf-8").read().strip()
    if os.path.isfile(_SUITE_VER_FILE)
    else "v18"
) or "v18"
DEFAULT_AUDIT_ROOT = os.environ.get("MULTIFX_AUDIT_ROOT", SCRIPT_DIR)
DEFAULT_REPO_ROOT = os.environ.get("MULTIFX_REPO_ROOT", os.path.expanduser("~/Documents/Git/MultiFX"))
DEFAULT_API_BASE = os.environ.get("LMS_API_BASE", "http://127.0.0.1:1235")
DEFAULT_MODEL_ID = os.environ.get("LMS_MODEL_ID", "qwen2.5-coder-14b-instruct-mlx")
DEFAULT_LMS_CLI = os.environ.get("LMS_CLI", os.path.expanduser("~/.lmstudio/bin/lms"))
MCP_BIN = os.environ.get("CODEBASE_MEMORY_MCP", os.path.expanduser("~/.local/bin/codebase-memory-mcp"))
MCP_PROJECT = os.environ.get("CODEBASE_MEMORY_PROJECT", re.sub(r"[^A-Za-z0-9]+", "-", DEFAULT_REPO_ROOT.strip("/")))

HARD_CONTEXT_CEILING = 24576      # LM Studio configured context cap for 14B 4-bit MLX on 18 GB RAM
SAFE_TOTAL_TOKEN_CAP = 14000      # Target upper bound (~8k-14k total tokens per stateless call)
HARD_CALL_TOKEN_ABORT = 22000     # Strict safety rail (< 24k) that refuses oversized requests
DEFAULT_FREQUENCY_PENALTY = 0.15  # Prevents 14B 4-bit MLX line-number / bullet repetition loops
CHARS_PER_TOKEN_CPP = 2.70        # Empirically calibrated on Qwen2.5-Coder-14B + numbered MultiFX C++

EXCLUDED_PATH_PARTS = (
    "lib/esp-dsp/",
    "BananaHardware.h",
    ".git/",
    ".pio/",
    "node_modules/",
    "__pycache__/",
)

ACTIVE_SOURCE_EXTENSIONS = (".h", ".hpp", ".cpp", ".c", ".ino")

_IF_RE = re.compile(r"^\s*#\s*(ifdef|ifndef|if)\b(.*)$")
_ELIF_RE = re.compile(r"^\s*#\s*elif\b(.*)$")
_ELSE_RE = re.compile(r"^\s*#\s*else\b")
_ENDIF_RE = re.compile(r"^\s*#\s*endif\b")
_NON_FUNCTION_SYMBOLS = frozenset({
    "if", "for", "while", "switch", "catch", "return", "sizeof", "alignas",
    "decltype", "static_assert", "defined", "__attribute__", "__attribute",
    "__typeof__", "typeof", "IRAM_ATTR", "DRAM_ATTR", "RTC_DATA_ATTR",
})


def _strip_cpp_attributes_and_qualifiers(line: str) -> str:
    """Strips balanced `__attribute__((...))`, `alignas(...)`, and ESP-IDF placement macros before symbol matching."""
    out = line
    while True:
        m = re.search(r"\b(?:__attribute__|__attribute|alignas)\s*\(", out)
        if not m:
            break
        start = m.start()
        i = m.end() - 1
        depth = 0
        end = len(out)
        while i < len(out):
            if out[i] == "(":
                depth += 1
            elif out[i] == ")":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
            i += 1
        out = out[:start] + " " + out[end:]
    out = re.sub(r"\b(?:IRAM_ATTR|DRAM_ATTR|RTC_DATA_ATTR|RTC_IRAM_ATTR|NOINLINE_ATTR)\b", " ", out)
    return out


_FUNC_DECL_RE = re.compile(
    r"^\s*(?:template\s*<[^>]+>\s*)?"
    r"(?:(?:inline|static|virtual|explicit|constexpr|friend)\s+)*"
    r"[A-Za-z_~][\w:<>\s\*&]*?\b([A-Za-z_~]\w*(?:::\w+)*)\s*\([^;]*$"
)


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return int((len(text) / CHARS_PER_TOKEN_CPP) + 0.999)


def load_canonical_docs(repo_root: str, rules_path: str = "", hw_ref_path: str = ""):
    resolved_rules = rules_path.strip() if rules_path else os.path.join(repo_root, "AUDIT_RULES.md")
    if not os.path.isfile(resolved_rules):
        raise FileNotFoundError(
            f"Canonical AUDIT_RULES.md not found at '{resolved_rules}'. "
            f"Pass --repo-root or --rules <path> (or use --fixture for self-test)."
        )
    with open(resolved_rules, "r", encoding="utf-8", errors="replace") as f:
        rules_text = f.read().strip()
    rules_sha = hashlib.sha256(rules_text.encode("utf-8")).hexdigest()[:12]

    hw_text = ""
    hw_sha = "none"
    resolved_hw = ""
    if not (hw_ref_path and hw_ref_path.strip().lower() == "none"):
        cand_hw = hw_ref_path.strip() if hw_ref_path else os.path.join(repo_root, "HARDWARE_REF.md")
        if os.path.isfile(cand_hw):
            resolved_hw = cand_hw
            with open(cand_hw, "r", encoding="utf-8", errors="replace") as f:
                hw_text = f.read().strip()
            if hw_text:
                hw_sha = hashlib.sha256(hw_text.encode("utf-8")).hexdigest()[:12]
        elif hw_ref_path:
            raise FileNotFoundError(f"HARDWARE_REF.md not found at '{cand_hw}'.")

    return {
        "rules_file": resolved_rules,
        "rules_sha": rules_sha,
        "rules_text": rules_text,
        "hw_ref_file": resolved_hw,
        "hw_ref_sha": hw_sha,
        "hw_ref_text": hw_text,
    }


def rel_repo_path(path: str, repo_root: str) -> str:
    abs_p = os.path.abspath(path)
    abs_r = os.path.abspath(repo_root)
    if abs_p.startswith(abs_r + os.sep):
        return abs_p[len(abs_r) + 1:].replace("\\", "/")
    return path.replace("\\", "/")


def iter_target_lilygo_files(repo_root: str, explicit_files=None):
    """Yields relative paths of active TARGET_LILYGO source/config files."""
    if explicit_files:
        out = []
        for f in explicit_files:
            clean = f.split(":")[0].strip()
            if not clean:
                continue
            full = clean if os.path.isabs(clean) else os.path.join(repo_root, clean)
            if os.path.isfile(full):
                rel = rel_repo_path(full, repo_root)
                if not any(excl in rel for excl in EXCLUDED_PATH_PARTS):
                    out.append(rel)
        return sorted(dict.fromkeys(out))

    collected = []
    for top in ("platformio.ini", "partitions_16MB.csv"):
        if os.path.isfile(os.path.join(repo_root, top)):
            collected.append(top)

    for sub in ("include", "src"):
        base = os.path.join(repo_root, sub)
        if not os.path.isdir(base):
            continue
        for cur, dirs, files in os.walk(base):
            dirs[:] = [d for d in sorted(dirs) if not d.startswith(".")]
            for fn in sorted(files):
                if not fn.endswith(ACTIVE_SOURCE_EXTENSIONS):
                    continue
                full = os.path.join(cur, fn)
                rel = rel_repo_path(full, repo_root)
                if any(excl in rel for excl in EXCLUDED_PATH_PARTS):
                    continue
                collected.append(rel)
    return collected


def _eval_branch_active(kind: str, expr: str) -> bool:
    """Conservatively disables #if 0 and TARGET_BANANA branches while keeping TARGET_LILYGO active."""
    e = expr.strip()
    if kind == "if" and (re.match(r"^0\b", e) or re.match(r"^(?:ENABLE_SERIAL_DEBUG|ENABLE_STRESS_TESTER)\s*$", e)):
        return False
    if "TARGET_BANANA" in e and "TARGET_LILYGO" not in e:
        if kind == "ifndef" or "!" in e:
            return True
        return False
    if kind == "ifndef" and re.match(r"^TARGET_LILYGO\b", e):
        return False
    if kind == "if" and re.search(r"!\s*defined\s*\(\s*TARGET_LILYGO\s*\)", e) and "||" not in e:
        return False
    return True


def mask_inactive_preprocessor_lines(lines):
    """
    Returns a list `(is_active_bool, original_line)` preserving 1-based line alignment.
    Inactive `#if 0` and `TARGET_BANANA` lines are flagged `False` so deterministic scanners
    never trigger on dead/non-LilyGO code (`FP-02`, `FP-05`).
    """
    stack = []  # entries: (parent_active, branch_active, seen_true_branch)
    result = []

    for line in lines:
        parent_active = stack[-1][1] if stack else True
        m_if = _IF_RE.match(line)
        if m_if:
            kind, expr = m_if.group(1), m_if.group(2)
            cond = _eval_branch_active(kind, expr)
            active = parent_active and cond
            stack.append([parent_active, active, cond])
            result.append((active, line))
            continue

        m_elif = _ELIF_RE.match(line)
        if m_elif and stack:
            p_act, _, seen_true = stack[-1]
            cond = _eval_branch_active("if", m_elif.group(1))
            active = p_act and (not seen_true) and cond
            stack[-1][1] = active
            stack[-1][2] = seen_true or cond
            result.append((active, line))
            continue

        if _ELSE_RE.match(line) and stack:
            p_act, _, seen_true = stack[-1]
            active = p_act and (not seen_true)
            stack[-1][1] = active
            stack[-1][2] = True
            result.append((active, line))
            continue

        if _ENDIF_RE.match(line) and stack:
            p_act = stack[-1][0]
            stack.pop()
            result.append((p_act, line))
            continue

        result.append((parent_active, line))
    return result


def format_numbered_slice(rel_path: str, lines, start_line: int, end_line: int, note: str = "") -> str:
    s = max(1, start_line)
    e = min(len(lines), end_line)
    hdr = f"File: {rel_path}:{s}-{e}"
    if note:
        hdr += f" ({note})"
    body = "\n".join(f"L{idx:04d}: {lines[idx - 1]}" for idx in range(s, e + 1))
    return f"{hdr}\n{body}"


def _strip_comments_and_strings(line: str) -> str:
    line = re.sub(r"//.*$", "", line)
    line = re.sub(r'"(?:\\.|[^"\\])*"', '""', line)
    line = re.sub(r"'(?:\\.|[^'\\])*'", "''", line)
    return line


def extract_enclosing_cpp_slice(lines, hit_line: int, context_pad: int = 18, max_slice_lines: int = 95):
    """
    Extracts the enclosing C++ function/method around `hit_line` (1-based).
    Optional Tree-sitter (`tree_sitter_cpp`) hook is attempted first if installed;
    otherwise uses deterministic brace-balanced C++ signature scanning.
    Returns `(start_line, end_line, symbol_name)`.
    """
    n = len(lines)
    hit_idx = max(0, min(n - 1, hit_line - 1))

    # Optional Tree-sitter AST hook (automatically used if `tree_sitter` + `tree_sitter_cpp` installed)
    try:
        import tree_sitter_cpp as tscpp  # type: ignore
        from tree_sitter import Language, Parser  # type: ignore

        cpp_lang = Language(tscpp.language())
        parser = Parser(cpp_lang)
        src_bytes = "\n".join(lines).encode("utf-8")
        tree = parser.parse(src_bytes)
        best = None

        def walk(node):
            nonlocal best
            s_ln = node.start_point[0] + 1
            e_ln = node.end_point[0] + 1
            if s_ln <= hit_line <= e_ln:
                if node.type == "function_definition":
                    best = (s_ln, e_ln, node)
                for ch in node.children:
                    walk(ch)

        walk(tree.root_node)
        if best:
            s_ln, e_ln, fn_node = best
            hdr_blob = " ".join(
                _strip_cpp_attributes_and_qualifiers(_strip_comments_and_strings(lines[k]))
                for k in range(s_ln - 1, min(n, s_ln + 3))
            )
            sym = "function"
            for m_sym in re.finditer(r"([A-Za-z_~]\w*(?:::\w+)*)\s*\(", hdr_blob):
                cand_s = m_sym.group(1).split("::")[-1]
                if cand_s not in _NON_FUNCTION_SYMBOLS:
                    sym = m_sym.group(1)
                    break
            if e_ln - s_ln + 1 > max_slice_lines:
                half = max_slice_lines // 2
                s_ln = max(s_ln, hit_line - half)
                e_ln = min(e_ln, s_ln + max_slice_lines - 1)
            return s_ln, e_ln, sym
    except Exception:
        pass

    # Deterministic brace-balanced C++ function/method boundary scanner (supports long switch/UI methods up to ~450 lines)
    for idx in range(hit_idx, max(-1, hit_idx - 450), -1):
        ln = lines[idx]
        stripped = ln.strip()
        if not stripped or stripped.startswith(("//", "#", "/*", "*")):
            continue
        clean_decl = _strip_cpp_attributes_and_qualifiers(_strip_comments_and_strings(ln))
        if re.match(r"^\s*(if|for|while|switch|catch)\s*\(", clean_decl):
            continue
        m = _FUNC_DECL_RE.match(clean_decl)
        if not m:
            continue
        sym_cand = m.group(1)
        if sym_cand.split("::")[-1] in _NON_FUNCTION_SYMBOLS:
            continue
        window = " ".join(_strip_comments_and_strings(lines[k]) for k in range(idx, min(n, idx + 6)))
        if "{" not in window or window.split("{", 1)[0].strip().endswith(";"):
            continue
        cand_start = idx + 1
        depth = 0
        opened = False
        end_ln = None
        for k in range(cand_start - 1, min(n, cand_start - 1 + 650)):
            clean = _strip_comments_and_strings(lines[k])
            for ch in clean:
                if ch == "{":
                    depth += 1
                    opened = True
                elif ch == "}":
                    depth -= 1
                    if opened and depth <= 0:
                        end_ln = k + 1
                        break
            if opened and depth <= 0:
                break
        if end_ln is None and opened and depth > 0:
            end_ln = n
        if end_ln is not None and cand_start <= hit_line <= end_ln:
            if end_ln - cand_start + 1 > max_slice_lines:
                half = (max_slice_lines - 4) // 2
                w_start = max(cand_start, hit_line - half)
                w_end = min(end_ln, w_start + max_slice_lines - 1)
                return w_start, w_end, sym_cand
            return cand_start, end_ln, sym_cand

    s_fallback = max(1, hit_line - context_pad)
    e_fallback = min(n, hit_line + context_pad)
    return s_fallback, e_fallback, "global_or_block"


def chunk_file_by_functions(rel_path: str, lines, max_chunk_chars: int = 12500):
    """
    Splits a source file along top-level/method boundaries so each numbered chunk stays
    <= `max_chunk_chars` (~4,600 code tokens -> ~11k total prompt tokens with rules).
    """
    n = len(lines)
    if n == 0:
        return []
    full_numbered = format_numbered_slice(rel_path, lines, 1, n)
    if len(full_numbered) <= max_chunk_chars:
        return [(1, n, full_numbered)]

    chunks = []
    cur_start = 1
    while cur_start <= n:
        # Greedily grow up to max_chunk_chars, snapping backward to a clean `}` or blank line
        est_lines = max(35, int(max_chunk_chars / 58))
        tentative_end = min(n, cur_start + est_lines - 1)
        while tentative_end < n:
            cand = format_numbered_slice(rel_path, lines, cur_start, tentative_end + 15)
            if len(cand) > max_chunk_chars:
                break
            tentative_end += 15
        while tentative_end > cur_start + 20:
            cand = format_numbered_slice(rel_path, lines, cur_start, tentative_end)
            if len(cand) <= max_chunk_chars:
                break
            tentative_end -= 5

        if tentative_end < n:
            # Snap to nearest function-closing brace or blank line near tentative_end
            for back in range(tentative_end, max(cur_start + 20, tentative_end - 25), -1):
                st = lines[back - 1].strip()
                if st in ("}", "};", "") or st.startswith("#endif"):
                    tentative_end = back
                    break

        sliced = format_numbered_slice(rel_path, lines, cur_start, tentative_end)
        chunks.append((cur_start, tentative_end, sliced))
        if tentative_end >= n:
            break
        cur_start = max(cur_start + 1, tentative_end - 4)  # 4-line overlap prevents boundary misses
    return chunks


def lookup_mcp_call_context(symbol_name: str) -> str:
    """Optional 1-hop caller/callee summary from codebase-memory-mcp if binary is installed."""
    if not symbol_name or symbol_name == "global_or_block" or not os.path.isfile(MCP_BIN):
        return ""
    short_fn = symbol_name.rsplit("::", 1)[-1].rsplit(".", 1)[-1]
    notes = []
    for direction, label in (("inbound", "Callers"), ("outbound", "Callees")):
        try:
            payload = json.dumps({"project": MCP_PROJECT, "function_name": short_fn, "direction": direction, "depth": 1})
            proc = subprocess.run(
                [MCP_BIN, "cli", "--json", "trace_call_path", payload],
                text=True,
                capture_output=True,
                timeout=5,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                syms = re.findall(r"^\s{2,}([A-Za-z_]\w+)", proc.stdout, re.MULTILINE)
                if syms:
                    notes.append(f"{label}: {', '.join(dict.fromkeys(syms[:6]))}")
        except Exception:
            pass
    return " | ".join(notes)


def find_cross_file_symbol_slices(repo_root: str, symbol_names, exclude_file: str = "", max_slices: int = 3, max_total_chars: int = 7200):
    """
    Searches active TARGET_LILYGO files (via `rg` if installed, else Python regex) for
    definitions/call-sites of `symbol_names` so Mode B's Skeptic can verify cross-file guards.
    """
    cleaned_syms = []
    for s in symbol_names or []:
        tok = re.sub(r"[^A-Za-z0-9_:]", "", str(s)).rsplit("::", 1)[-1]
        if len(tok) >= 4 and tok not in ("main", "loop", "setup", "true", "false", "NULL", "nullptr"):
            if tok not in cleaned_syms:
                cleaned_syms.append(tok)
    if not cleaned_syms:
        return []

    files = iter_target_lilygo_files(repo_root)
    slices = []
    used_chars = 0
    seen_spans = set()

    for sym in cleaned_syms[:5]:
        pat = re.compile(rf"\b{re.escape(sym)}\b")
        for rel in files:
            if not rel.endswith(ACTIVE_SOURCE_EXTENSIONS):
                continue
            full = os.path.join(repo_root, rel)
            try:
                raw_lines = open(full, "r", encoding="utf-8", errors="replace").read().splitlines()
            except OSError:
                continue
            masked = mask_inactive_preprocessor_lines(raw_lines)
            for idx, (active, txt) in enumerate(masked, 1):
                if not active or not pat.search(txt):
                    continue
                if rel == exclude_file:
                    continue
                s_ln, e_ln, enc_sym = extract_enclosing_cpp_slice(raw_lines, idx, context_pad=14, max_slice_lines=55)
                span_key = (rel, s_ln // 20)
                if span_key in seen_spans:
                    continue
                snip = format_numbered_slice(rel, raw_lines, s_ln, e_ln, note=f"cross-file ref '{sym}' in {enc_sym}")
                if used_chars + len(snip) > max_total_chars:
                    break
                seen_spans.add(span_key)
                slices.append(snip)
                used_chars += len(snip)
                break
            if len(slices) >= max_slices or used_chars >= max_total_chars:
                break
        if len(slices) >= max_slices or used_chars >= max_total_chars:
            break
    return slices


def resolve_lm_studio_model(api_base: str, requested_model_id: str = "") -> str:
    req = urllib.request.Request(f"{api_base.rstrip('/')}/v1/models")
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    model_ids = []
    for m in data.get("data", data.get("models", [])):
        if not isinstance(m, dict):
            continue
        mid = m.get("id") or m.get("key")
        if not mid:
            continue
        if "embed" in str(mid).lower() and str(m.get("type", "")).lower() == "embedding":
            continue
        model_ids.append(str(mid))

    if not model_ids:
        raise RuntimeError(f"No LLM listed at {api_base}/v1/models. Start LM Studio server on port 1235 first.")

    if not requested_model_id:
        return model_ids[0] if len(model_ids) == 1 else (
            next((m for m in model_ids if "14b" in m.lower()), model_ids[0])
        )

    for mid in model_ids:
        if mid == requested_model_id:
            return mid

    norm = lambda s: "".join(c for c in s.lower() if c.isalnum())
    req_n = norm(requested_model_id.rsplit("/", 1)[-1])
    matches = [m for m in model_ids if req_n in norm(m.rsplit("/", 1)[-1]) or norm(m.rsplit("/", 1)[-1]) in req_n]
    if len(matches) == 1:
        return matches[0]
    if len(model_ids) == 1:
        return model_ids[0]
    raise RuntimeError(f"Requested model '{requested_model_id}' not matched at {api_base}/v1/models: {model_ids}")


def enforce_token_budget(
    system_prompt: str,
    user_prompt: str,
    max_completion_tokens: int,
    target_total_cap: int = SAFE_TOTAL_TOKEN_CAP,
    hard_abort_cap: int = HARD_CALL_TOKEN_ABORT,
):
    est_sys = estimate_tokens(system_prompt)
    est_usr = estimate_tokens(user_prompt)
    est_prompt = est_sys + est_usr + 24  # chat template framing tokens
    est_total = est_prompt + max_completion_tokens
    if est_total > hard_abort_cap:
        raise ValueError(
            f"BUDGET_EXCEEDED: Estimated call tokens ({est_total} = {est_prompt} prompt + "
            f"{max_completion_tokens} max_tokens) exceeds hard <24k safety rail ({hard_abort_cap})."
        )
    return {
        "est_system_tokens": est_sys,
        "est_user_tokens": est_usr,
        "est_prompt_tokens": est_prompt,
        "max_completion_tokens": max_completion_tokens,
        "est_total_tokens": est_total,
        "target_total_cap": target_total_cap,
        "within_target_14k": est_total <= target_total_cap,
    }


def flush_mlx_model(lms_cli: str, model_key: str, context_length: int = 24576, reason: str = "proactive"):
    """Unloads and reloads the headless LM Studio model to release cached Metal buffers."""
    if not lms_cli or not os.path.isfile(lms_cli) or not os.access(lms_cli, os.X_OK):
        return False
    print(f"[MLX-FLUSH] Reloading '{model_key}' ({reason}) via {lms_cli}...", file=sys.stderr, flush=True)
    subprocess.run([lms_cli, "unload", "--all"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    time.sleep(2)
    load_cmd = [lms_cli, "load", model_key, "--context-length", str(context_length)]
    if "mlx" not in model_key.lower():
        load_cmd.extend(["--gpu", "max"])
    rc = subprocess.run(load_cmd, check=False).returncode
    time.sleep(1)
    return rc == 0


def stateless_mlx_chat(
    api_base: str,
    model_id: str,
    system_prompt: str,
    user_prompt: str,
    temperature: float = 0.1,
    max_tokens: int = 1400,
    timeout_sec: int = 900,
    call_label: str = "call",
    target_total_cap: int = SAFE_TOTAL_TOKEN_CAP,
    frequency_penalty: float = DEFAULT_FREQUENCY_PENALTY,
    response_format=None,
):
    """
    Executes a strictly stateless 2-message (`[system, user]`) SSE request against LM Studio.
    Detects 0-token Metal OOM stream closures (`EMPTY_STREAM`) so callers can flush & retry.
    """
    budget = enforce_token_budget(
        system_prompt,
        user_prompt,
        max_tokens,
        target_total_cap=target_total_cap,
    )
    payload = {
        "model": model_id,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "stream": True,
        "stream_options": {"include_usage": True},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    if frequency_penalty and frequency_penalty > 0.0:
        payload["frequency_penalty"] = round(float(frequency_penalty), 3)
    if response_format:
        payload["response_format"] = response_format
    req = urllib.request.Request(
        f"{api_base.rstrip('/')}/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    t0 = time.time()
    print(
        f"[*] [{call_label}] Stateless MLX call -> est_prompt={budget['est_prompt_tokens']} tok, "
        f"max_completion={max_tokens} tok (est_total={budget['est_total_tokens']}/{HARD_CONTEXT_CEILING})...",
        file=sys.stderr,
        flush=True,
    )

    content_parts = []
    usage = {}
    got_first_token = False
    saw_done = False
    finish_reason = None
    stream_error = None

    try:
        _opened_resp = urllib.request.urlopen(req, timeout=timeout_sec)
    except urllib.error.HTTPError as _he:
        if _he.code == 400 and "response_format" in payload:
            payload.pop("response_format", None)
            req = urllib.request.Request(
                f"{api_base.rstrip('/')}/v1/chat/completions",
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            _opened_resp = urllib.request.urlopen(req, timeout=timeout_sec)
        else:
            raise
    with _opened_resp as resp:
        ctype = (resp.headers.get("Content-Type") or "").lower()
        if "text/event-stream" not in ctype:
            raw_body = resp.read().decode("utf-8", errors="replace")
            obj = json.loads(raw_body)
            if isinstance(obj.get("error"), dict):
                raise RuntimeError(f"STREAM_ERROR: {obj['error'].get('message') or obj['error']}")
            txt = ((obj.get("choices") or [{}])[0].get("message") or {}).get("content", "")
            if not str(txt).strip():
                raise RuntimeError(f"EMPTY_STREAM: [{call_label}] returned 0 tokens (possible Metal OOM).")
            elapsed_ms = int((time.time() - t0) * 1000)
            return txt, obj.get("usage") or {}, elapsed_ms, budget

        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            if line.startswith("{"):
                try:
                    err_obj = json.loads(line)
                    if isinstance(err_obj, dict) and err_obj.get("error"):
                        stream_error = err_obj["error"]
                        break
                except json.JSONDecodeError:
                    pass
                continue
            if not line.startswith("data:"):
                continue
            data_str = line[5:].strip()
            if data_str == "[DONE]":
                saw_done = True
                break
            try:
                chunk = json.loads(data_str)
            except json.JSONDecodeError:
                continue
            if isinstance(chunk, dict) and chunk.get("error"):
                stream_error = chunk["error"]
                break
            if isinstance(chunk.get("usage"), dict) and chunk["usage"]:
                usage = chunk["usage"]
            for choice in chunk.get("choices", []):
                if choice.get("finish_reason"):
                    finish_reason = choice.get("finish_reason")
                delta = choice.get("delta") or choice.get("message") or {}
                piece = delta.get("content") or ""
                if piece:
                    if not got_first_token:
                        got_first_token = True
                        print(
                            f"[*] [{call_label}] Prefill finished in {time.time() - t0:.1f}s; streaming tokens...",
                            file=sys.stderr,
                            flush=True,
                        )
                    content_parts.append(piece)

    elapsed_ms = int((time.time() - t0) * 1000)
    full_text = "".join(content_parts)
    if stream_error is not None:
        raise RuntimeError(f"STREAM_ERROR: [{call_label}] aborted by server: {stream_error}")
    if not full_text.strip():
        raise RuntimeError(
            f"EMPTY_STREAM: [{call_label}] closed after {elapsed_ms} ms with 0 tokens "
            f"(saw_done={saw_done}, finish_reason={finish_reason!r}) — likely Metal OutOfMemory."
        )
    if not usage:
        est_c = max(1, estimate_tokens(full_text))
        usage = {
            "prompt_tokens": budget["est_prompt_tokens"],
            "completion_tokens": est_c,
            "total_tokens": budget["est_prompt_tokens"] + est_c,
        }
    return full_text, usage, elapsed_ms, budget


def extract_json_payload(raw_text: str):
    """Robustly extracts a JSON object or array from an LLM response (fenced or bare)."""
    if not raw_text:
        raise ValueError("Empty LLM text")
    fenced = re.findall(r"```(?:json)?\s*([\s\S]*?)```", raw_text, re.IGNORECASE)
    candidates = fenced + [raw_text.strip()]
    for cand in candidates:
        c = cand.strip()
        try:
            return json.loads(c)
        except json.JSONDecodeError:
            pass
        # Locate outermost `{...}` or `[...]`
        for open_ch, close_ch in (("{", "}"), ("[", "]")):
            s_idx = c.find(open_ch)
            e_idx = c.rfind(close_ch)
            if s_idx != -1 and e_idx > s_idx:
                sub = c[s_idx:e_idx + 1]
                try:
                    return json.loads(sub)
                except json.JSONDecodeError:
                    # Strip trailing commas before } or ]
                    cleaned = re.sub(r",\s*([}\]])", r"\1", sub)
                    try:
                        return json.loads(cleaned)
                    except json.JSONDecodeError:
                        continue
    raise ValueError(f"Could not parse JSON from response: {raw_text[:300]!r}")


def severity_to_sarif_level(sev: str) -> str:
    s = str(sev or "").upper()
    if "P0" in s:
        return "error"
    if "P1" in s:
        return "error"
    return "warning"


def write_sarif_report(out_path: str, tool_name: str, rules_meta, findings):
    """
    Writes a valid SARIF v2.1.0 report compatible with GitHub Code Scanning & VS Code SARIF Viewer.
    `findings` items accept keys: rule_id, severity, title, file, line_start, line_end, message, fix.
    """
    sarif_rules = []
    seen_rules = set()
    for r in rules_meta or []:
        rid = r.get("id") or "MFX-AUDIT"
        if rid in seen_rules:
            continue
        seen_rules.add(rid)
        sarif_rules.append({
            "id": rid,
            "name": r.get("name") or rid,
            "shortDescription": {"text": r.get("title") or r.get("description") or rid},
            "fullDescription": {"text": r.get("description") or r.get("title") or rid},
            "defaultConfiguration": {"level": severity_to_sarif_level(r.get("default_severity", "P2-Risk"))},
            "properties": {
                "tags": ["security", "embedded", "esp32-s3", "multifx"],
                "fp_ref": r.get("fp_ref", ""),
            },
        })

    results = []
    for f in findings:
        rid = f.get("rule_id") or "MFX-AUDIT"
        if rid not in seen_rules:
            seen_rules.add(rid)
            sarif_rules.append({
                "id": rid,
                "name": rid,
                "shortDescription": {"text": f.get("title") or rid},
            })
        rel_file = (f.get("file") or "unknown").split(":")[0].lstrip("./")
        s_ln = max(1, int(f.get("line_start") or 1))
        e_ln = max(s_ln, int(f.get("line_end") or s_ln))
        msg_parts = [f"[{f.get('severity', 'P2-Risk')}] {f.get('title', 'Finding')}"]
        if f.get("trigger"):
            msg_parts.append(f"Trigger: {f['trigger']}")
        if f.get("mechanism"):
            msg_parts.append(f"Mechanism: {f['mechanism']}")
        if f.get("fix"):
            msg_parts.append(f"Fix: {f['fix']}")
        results.append({
            "ruleId": rid,
            "level": severity_to_sarif_level(f.get("severity", "P2-Risk")),
            "message": {"text": " | ".join(msg_parts)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": rel_file, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": s_ln, "endLine": e_ln},
                }
            }],
            "properties": {
                "severity": f.get("severity", "P2-Risk"),
                "verdict": f.get("verdict", "CONFIRMED"),
                "symbol": f.get("symbol", ""),
                "evidence_quote": f.get("evidence_quote", ""),
            },
        })

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": tool_name,
                    "version": "8.0.0",
                    "informationUri": "https://github.com/josehdx/multifx",
                    "rules": sarif_rules,
                }
            },
            "invocations": [{
                "executionSuccessful": True,
                "endTimeUtc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            }],
            "results": results,
        }],
    }
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as out_f:
        json.dump(sarif_doc, out_f, indent=2)


def create_builtin_fixture_repo(base_dir: str) -> str:
    """
    Creates a compact, deterministic synthetic MultiFX fixture repository containing:
      - 2 real bugs (`turnScreenOff` GPIO 15 vs GPIO 38; `LUTManager::allocateAll` unchecked nullptr)
      - 2 intentional false-positive traps (`AudioBufferManager` 64-byte aligned alloc + boot halt;
        `#ifdef TARGET_BANANA` GPIO 26 dead branch)
    Used when `--fixture` is passed so Mode A and Mode B can be self-tested offline anywhere.
    """
    repo = os.path.join(base_dir, "fixture_multifx_repo")
    os.makedirs(os.path.join(repo, "src", "core"), exist_ok=True)
    os.makedirs(os.path.join(repo, "src", "dsp"), exist_ok=True)

    # Copy canonical AUDIT_RULES.md & HARDWARE_REF.md if next to scripts or in default repo, else minimal stubs
    for doc_name in ("AUDIT_RULES.md", "HARDWARE_REF.md"):
        copied = False
        for cand in (
            os.path.join(DEFAULT_REPO_ROOT, doc_name),
            os.path.join(SCRIPT_DIR, "..", "repo_root", doc_name),
            os.path.join(SCRIPT_DIR, doc_name),
        ):
            if os.path.isfile(cand):
                shutil.copy2(cand, os.path.join(repo, doc_name))
                copied = True
                break
        if not copied:
            with open(os.path.join(repo, doc_name), "w", encoding="utf-8") as f:
                f.write(f"# Fixture {doc_name}\nTarget: LilyGO T-Display-S3 (TARGET_LILYGO). Enforce FP-01..FP-06.\n")

    with open(os.path.join(repo, "src", "core", "SystemActions.h"), "w", encoding="utf-8") as f:
        f.write(
            "#pragma once\n"
            "#include <Arduino.h>\n"
            "#ifdef TARGET_BANANA\n"
            "inline void bananaBadPin() { pinMode(26, OUTPUT); }\n"
            "#endif\n"
            "inline void turnScreenOff() {\n"
            "    if (!isScreenOff.load(std::memory_order_acquire)) {\n"
            "        digitalWrite(15, LOW); // BUG: PWR_EN stays ON under USB VBUS; GPIO 38 is TFT_BL\n"
            "        isScreenOff.store(true, std::memory_order_release);\n"
            "    }\n"
            "}\n"
        )

    with open(os.path.join(repo, "src", "dsp", "LUTManager.h"), "w", encoding="utf-8") as f:
        f.write(
            "#pragma once\n"
            "#include <esp_heap_caps.h>\n"
            "class LUTManager {\n"
            "public:\n"
            "    inline static float* hannLUT = nullptr;\n"
            "    static void allocateAll() {\n"
            "        hannLUT = (float*)heap_caps_aligned_alloc(64, 4096 * sizeof(float), MALLOC_CAP_INTERNAL);\n"
            "    }\n"
            "    static void generateStaticTables() {\n"
            "        for (int i = 0; i < 4096; i++) { hannLUT[i] = 0.5f; } // BUG: unchecked nullptr\n"
            "    }\n"
            "};\n"
        )

    with open(os.path.join(repo, "src", "dsp", "AudioBufferManager.h"), "w", encoding="utf-8") as f:
        f.write(
            "#pragma once\n"
            "#include <esp_heap_caps.h>\n"
            "class AudioBufferManager {\n"
            "public:\n"
            "    inline static float* inBuf = nullptr;\n"
            "    static void allocate() {\n"
            "        inBuf = (float*)heap_caps_aligned_alloc(64, 64 * sizeof(float), MALLOC_CAP_INTERNAL);\n"
            "        if (!inBuf) { while (1) { vTaskDelay(100); } } // SAFE: 64-byte aligned + checked (FP-05/FP-06)\n"
            "    }\n"
            "};\n"
        )

    return repo

_MD_FINDING_START_RE = re.compile(
    r"^\s*(?:[-*+•◦▪‣]\s+|\d+[.)]\s+)?(?:#{1,4}\s+)?"
    r"(?:[`*_~]*\[(?P<bsev>P0-Crash|P1-Freeze|P2-Risk|UNVERIFIED[^\]]*)\][`*_~]*"
    r"|[*_~]+(?P<usev>P0-Crash|P1-Freeze|P2-Risk)[*_~]+(?:\s*[:\-–—]?\s*)"
    r"|(?P<psev>P0-Crash|P1-Freeze|P2-Risk)\s*[:\-–—]\s*)"
    r"\s*(?P<body>.+?)\s*$",
    re.IGNORECASE,
)
_MD_SUB_FIX_RE = re.compile(
    r"^\s*(?:[-*+•◦]\s+)?[`*_]*(?:1-line\s+Fix|Concrete\s+Fix|Proposed\s+Fix|Fix)[`*_]*\s*:\s*(.+)$",
    re.IGNORECASE,
)
_MD_FILE_LOC_RE = re.compile(
    r"(?:file:)?([A-Za-z0-9_./-]+\.(?:h|hpp|cpp|c|ino|ini|csv))(?::L?(\d+)(?:-L?(\d+))?)?"
)


def parse_markdown_findings(report_text: str):
    """
    Extracts `[P0-Crash]`, `[P1-Freeze]`, `[P2-Risk]`, unbracketed `**P0-Crash**`,
    Rich Unicode `• [P2-Risk]` hard-wrapped multi-line bullets, and `UNVERIFIED` items,
    while collapsing degenerate repetition-loop duplicates on the same `(stage, severity, title, file, symbol)`
    and resolving legacy `file:Lstart-Lend` placeholders when single-target stage metadata is present.
    """
    raw_items = []
    current_stage = "Report"
    stage_targets = {}
    in_bugs_section = False
    active_item = None

    def flush_active():
        nonlocal active_item
        if active_item:
            body = re.sub(r"\s+", " ", active_item["body"]).strip()
            body = body.strip("*_ ")
            if "|" in body:
                segs = body.split("|")
                segs[0] = segs[0].strip().strip("*").strip()
                body = " | ".join(s.strip() for s in segs)
            st_files = stage_targets.get(active_item["stage"], [])
            if len(st_files) == 1 and re.search(r"\bfile:L?\d+", body):
                body = re.sub(r"\bfile:(L?\d+(?:\s*-\s*L?\d+)?)", lambda m: f"{st_files[0]}:{m.group(1)}", body)
            active_item["body"] = body
            active_item["raw"] = f"[{active_item['severity']}] {body}"
            raw_items.append(active_item)
            active_item = None

    for raw_line in report_text.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            flush_active()
            continue

        m_stage = re.match(r"^#{1,3}\s+Stage\s+([0-9a-zA-Z_-]+)", stripped, re.IGNORECASE)
        if m_stage:
            flush_active()
            current_stage = m_stage.group(1)
            in_bugs_section = False
            continue

        m_targets = re.match(r"^[-*]\s+\*\*Targets:\*\*\s+`([^`]+)`", stripped)
        if m_targets:
            t_list = [t.split(":")[0].strip() for t in m_targets.group(1).split(",") if t.strip()]
            stage_targets[current_stage] = list(dict.fromkeys(t_list))
            continue

        if stripped.startswith(("───", "---", "Tokens:", "Aider v", "Model:", "Git repo:", "Repo-map:", "Added ")):
            flush_active()
            continue

        if re.match(r"^(?:#{1,4}\s*)?2\.\s*Confirmed\s+Live-Crash\s+Bugs\b", stripped, re.IGNORECASE):
            flush_active()
            in_bugs_section = True
            continue
        if re.match(r"^(?:#{1,4}\s*)?1\.\s*Risk\s+Touchpoints\b", stripped, re.IGNORECASE):
            flush_active()
            in_bugs_section = False
            continue
        if re.match(r"^#{1,4}\s+\d*\.*\s*(?:Surviving\s+Confirmed|Confirmed\s+Live-Crash)", stripped, re.IGNORECASE):
            flush_active()
            in_bugs_section = True
            continue
        if re.match(r"^#{1,4}\s+\d*\.*\s*(?:Filtered\s+False|Falsified|Stateless\s+Per-Call|Per-Batch)", stripped, re.IGNORECASE):
            flush_active()
            in_bugs_section = False
            continue

        if "~~" in stripped and "FALSIFIED" in stripped.upper():
            flush_active()
            continue

        m_fix = _MD_SUB_FIX_RE.match(stripped)
        if m_fix and active_item is not None:
            active_item["body"] += f" | Fix: {m_fix.group(1).strip()}"
            continue

        m_find = _MD_FINDING_START_RE.match(raw_line)
        if m_find:
            flush_active()
            sev_raw = (m_find.group("bsev") or m_find.group("usev") or m_find.group("psev") or "P2-Risk").upper()
            if sev_raw.startswith("P0"):
                sev = "P0-Crash"
            elif sev_raw.startswith("P1"):
                sev = "P1-Freeze"
            elif sev_raw.startswith("P2"):
                sev = "P2-Risk"
            else:
                sev = "UNVERIFIED"
            active_item = {
                "stage": current_stage,
                "severity": sev,
                "body": m_find.group("body").strip(),
                "in_bugs_section": in_bugs_section,
            }
            continue

        if active_item is not None and re.match(r"^\s{2,}[^-*+•◦▪‣#]", raw_line):
            active_item["body"] += " " + stripped
            continue

        flush_active()
        if in_bugs_section and "UNVERIFIED" in stripped.upper() and "NONE CONFIRMED" not in stripped.upper():
            clean = stripped.lstrip("-*+•` ").rstrip("` ").strip()
            raw_items.append({
                "stage": current_stage,
                "severity": "UNVERIFIED",
                "body": clean,
                "raw": clean,
                "in_bugs_section": True,
            })

    flush_active()

    stages_with_sec2 = {it["stage"] for it in raw_items if it.get("in_bugs_section")}
    filtered_items = [
        it for it in raw_items
        if (it["stage"] not in stages_with_sec2) or it.get("in_bugs_section")
    ]

    grouped = {}
    order = []
    for item in filtered_items:
        parts = [p.strip() for p in item["body"].split("|")]
        title_norm = re.sub(r"[^a-z0-9]+", " ", (parts[0] if parts else item["body"]).lower()).strip()
        m_file = _MD_FILE_LOC_RE.search(item["body"])
        file_key = os.path.basename(m_file.group(1)).lower() if m_file else ""
        m_sym = re.search(r"\(([A-Za-z_~][A-Za-z0-9_:]*)\)", parts[1] if len(parts) > 1 else item["body"])
        sym_key = m_sym.group(1).lower() if m_sym else ""

        if not file_key and len(parts) <= 2:
            partial_tail = re.sub(r"[`*_'\"]", "", parts[-1]).strip().lower()
            partial_base = os.path.basename(partial_tail)
            matched_existing = None
            for ek in order:
                if ek[0] == item["stage"].lower() and ek[1] == item["severity"] and ek[2] == title_norm:
                    if not partial_base or (ek[3] and ek[3].startswith(partial_base)):
                        matched_existing = ek
                        break
            if matched_existing is not None:
                grouped[matched_existing]["occurrences"] += 1
                continue

        dedup_key = (item["stage"].lower(), item["severity"], title_norm, file_key, sym_key)
        ln_start = int(m_file.group(2)) if (m_file and m_file.group(2)) else None
        ln_end = int(m_file.group(3)) if (m_file and m_file.group(3)) else ln_start

        if dedup_key not in grouped:
            ic = dict(item)
            ic["occurrences"] = 1
            ic["line_min"] = ln_start
            ic["line_max"] = ln_end
            ic["file_path"] = m_file.group(1) if m_file else ""
            grouped[dedup_key] = ic
            order.append(dedup_key)
        else:
            g = grouped[dedup_key]
            g["occurrences"] += 1
            if len(item["body"]) > len(g["body"]) and m_file is not None:
                g["body"] = item["body"]
                g["raw"] = item["raw"]
                g["file_path"] = m_file.group(1)
            if ln_start is not None:
                g["line_min"] = ln_start if g["line_min"] is None else min(g["line_min"], ln_start)
            if ln_end is not None:
                g["line_max"] = ln_end if g["line_max"] is None else max(g["line_max"], ln_end)

    deduped = []
    for k in order:
        g = grouped[k]
        if g["occurrences"] > 1:
            span = ""
            if g["line_min"] is not None and g["line_max"] is not None and g["line_max"] > g["line_min"]:
                span = f", lines L{g['line_min']:04d}-L{g['line_max']:04d}"
            g["raw"] = f"{g['raw']} (deduplicated {g['occurrences']}x{span})"
        deduped.append(g)
    return deduped