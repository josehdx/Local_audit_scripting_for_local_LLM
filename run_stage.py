#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_AUDIT_ROOT = os.environ.get(
    "MULTIFX_AUDIT_ROOT",
    SCRIPT_DIR,
)
DEFAULT_OUT_DIR = os.path.join(DEFAULT_AUDIT_ROOT, "logs_pipeline", "latest_stages")
DEFAULT_REPO_ROOT = os.environ.get("MULTIFX_REPO_ROOT", os.path.expanduser("~/Documents/Git/MultiFX"))
MCP_BIN = os.environ.get("CODEBASE_MEMORY_MCP", os.path.expanduser("~/.local/bin/codebase-memory-mcp"))
PROJECT = os.environ.get("CODEBASE_MEMORY_PROJECT", re.sub(r"[^A-Za-z0-9]+", "-", DEFAULT_REPO_ROOT.strip("/")))
DEFAULT_API_BASE = os.environ.get("LMS_API_BASE", "http://127.0.0.1:1235")
DEFAULT_MODEL_ID = os.environ.get("LMS_MODEL_ID", "")
DEFAULT_CONTEXT_LENGTH = 24576
DEFAULT_TEMPERATURE = 0.15
DEFAULT_FREQUENCY_PENALTY = 0.15
DEFAULT_MAX_TOKENS = 2200
DEFAULT_TIMEOUT_SEC = 900

OUTPUT_FORMAT_INSTRUCTIONS = """LOCAL STAGE RUNNER OUTPUT FORMAT (STRICT):
- All target source files below include exact `L0001:` line numbers. Cite the REAL repository relative file path and line range (for example `src/core/SystemActions.h:L0241-L0246`).
- NEVER write literal placeholder tokens such as `file:L0100-L0120`, `Live-Rig Trigger`, or `1-line Fix` — always substitute the real file path, real trigger, and real C++ fix!
- Cross-check all GPIO, power-rail, ADC, UART0/I2S, and ESP-IDF v6.1.1 touchpoints against `HARDWARE_REF.md`.
- Output BOTH sections in order (concise, high-signal, no filler, NO repetition):

## 1. Risk Touchpoints Checked
- Group verified DMA/ISR/spinlock/atomic/mutex/PSRAM/sleep/GPIO/flash operations concisely (MAX 12 bullets total).
- NEVER place `[P0-Crash]`, `[P1-Freeze]`, or `[P2-Risk]` tags in Section 1.
- ANTI-LOOP RULE: NEVER enumerate sequential line numbers (`L0131, L0132, L0133...`); ALWAYS collapse related lines into a single range (`<repo_rel_path>:L0131-L0427`). Do NOT list `#include`s or routine declarations.

## 2. Confirmed Live-Crash Bugs
- Format each confirmed defect using real values (MAX 8 distinct root-cause bullets per file):
  `- [P0-Crash|P1-Freeze|P2-Risk] <Defect Title> | <repo_rel_path>:Lstart-Lend | <Concrete Live-Rig Trigger> | <Exact ESP32-S3 Crash/Hardware Mechanism> | <Concrete 1-line C++ Fix>`
- Report each distinct root-cause defect AT MOST ONCE per file (collapse multiple affected call sites/lines into a single `Lstart-Lend` range instead of emitting repeated bullets!).
- NEVER list safe/verified configurations in Section 2. Only write `NONE CONFIRMED` if every touchpoint in Section 1 was proven safe."""


def load_audit_rules(repo_root, rules_path=""):
    resolved = rules_path.strip() if rules_path else os.path.join(repo_root, "AUDIT_RULES.md")
    if not os.path.isfile(resolved):
        raise FileNotFoundError(
            f"Canonical audit rules file not found at '{resolved}'. "
            f"Copy AUDIT_RULES.md into '{repo_root}' or pass --rules <path>."
        )
    with open(resolved, "r", encoding="utf-8") as f:
        text = f.read().strip()
    if not text:
        raise ValueError(f"Audit rules file '{resolved}' is empty.")
    sha_short = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
    return resolved, sha_short, text


def load_hardware_ref(repo_root, hw_ref_path=""):
    if hw_ref_path and hw_ref_path.strip().lower() == "none":
        return "", "", ""
    resolved = hw_ref_path.strip() if hw_ref_path else os.path.join(repo_root, "HARDWARE_REF.md")
    if not os.path.isfile(resolved):
        if hw_ref_path:
            raise FileNotFoundError(f"Hardware reference file not found at '{resolved}'.")
        return "", "", ""
    with open(resolved, "r", encoding="utf-8") as f:
        text = f.read().strip()
    if not text:
        return "", "", ""
    sha_short = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
    return resolved, sha_short, text


def build_system_prompt(rules_text, hw_ref_text=""):
    parts = [rules_text]
    if hw_ref_text:
        parts.append(hw_ref_text)
    parts.append(OUTPUT_FORMAT_INSTRUCTIONS)
    return "\n\n---\n\n".join(parts)


def _norm_id(s):
    return "".join(ch for ch in str(s).lower() if ch.isalnum())


def resolve_lm_studio_model(api_base, requested_model_id):
    req = urllib.request.Request(f"{api_base.rstrip('/')}/v1/models")
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    raw_models = data.get("data", data.get("models", []))
    model_ids = []
    for m in raw_models:
        if not isinstance(m, dict):
            continue
        mid = m.get("id") or m.get("key")
        if not mid:
            continue
        if "embed" in str(mid).lower() and str(m.get("type", "")).lower() == "embedding":
            continue
        model_ids.append(str(mid))

    if not model_ids:
        raise RuntimeError(
            f"No loaded LLM found at {api_base}/v1/models. Load a model in LM Studio on port 1235 first."
        )

    if not requested_model_id:
        if len(model_ids) == 1:
            return model_ids[0]
        raise RuntimeError(
            f"Multiple models loaded at {api_base}/v1/models ({model_ids}). Pass --model <id>."
        )

    for mid in model_ids:
        if mid == requested_model_id:
            return mid

    req_lower = requested_model_id.lower()
    req_base = requested_model_id.rsplit("/", 1)[-1].lower()
    req_norm = _norm_id(req_base)
    matches = []
    for mid in model_ids:
        ml = mid.lower()
        mbase = mid.rsplit("/", 1)[-1].lower()
        mnorm = _norm_id(mbase)
        if ml == req_lower or mbase == req_base or mnorm == req_norm or req_norm in mnorm or mnorm in req_norm:
            matches.append(mid)
    if len(matches) == 1:
        print(
            f"[INFO] Resolved requested model '{requested_model_id}' -> loaded API ID '{matches[0]}'",
            file=sys.stderr,
        )
        return matches[0]

    if len(model_ids) == 1:
        print(
            f"[INFO] Requested model '{requested_model_id}' not matched verbatim; using sole loaded model '{model_ids[0]}'",
            file=sys.stderr,
        )
        return model_ids[0]

    raise RuntimeError(
        f"Model '{requested_model_id}' not found at {api_base}/v1/models. Loaded models: {model_ids}"
    )


def _rel_path(path, repo_root):
    prefix = repo_root.rstrip("/") + "/"
    return path[len(prefix):] if path.startswith(prefix) else path


def _number_lines(source, start_line):
    lines = source.splitlines()
    return "\n".join(f"L{start_line + i:04d}: {line}" for i, line in enumerate(lines))


def fetch_snippet(symbol, repo_root):
    payload = json.dumps({"project": PROJECT, "qualified_name": symbol}) + "\n"
    proc = subprocess.run(
        [MCP_BIN, "cli", "get_code_snippet"],
        input=payload,
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise RuntimeError(f"MCP lookup failed for '{symbol}': {proc.stderr.strip() or proc.stdout.strip()}")
    raw = proc.stdout.strip()
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError:
        return raw

    if obj.get("error"):
        raise RuntimeError(f"MCP error for '{symbol}': {obj['error']}")

    rel = _rel_path(obj.get("file_path", "unknown"), repo_root)
    start_line = int(obj.get("start_line") or 1)
    end_line = int(obj.get("end_line") or start_line)
    source = obj.get("source", "")
    raw_callers = obj.get("callers")
    raw_callees = obj.get("callees")

    header = f"File: {rel}:{start_line}-{end_line}"
    if isinstance(raw_callers, list) and raw_callers:
        names = [c.get("name") or c.get("qualified_name", "") for c in raw_callers if isinstance(c, dict)]
        if names:
            header += f" | Callers: {', '.join(names[:8])}"
    elif isinstance(raw_callers, int):
        header += f" | Callers: {raw_callers}"

    if isinstance(raw_callees, list) and raw_callees:
        names = [c.get("name") or c.get("qualified_name", "") for c in raw_callees if isinstance(c, dict)]
        if names:
            header += f" | Callees: {', '.join(names[:10])}"
    elif isinstance(raw_callees, int):
        header += f" | Callees: {raw_callees}"

    return f"{header}\n{_number_lines(source, start_line)}"


def trace_related_symbols(symbol, direction="outbound", limit=4):
    fn_name = symbol.rsplit(".", 1)[-1]
    payload = json.dumps({
        "project": PROJECT,
        "function_name": fn_name,
        "direction": direction,
        "depth": 1,
    })
    proc = subprocess.run(
        [MCP_BIN, "cli", "--json", "trace_call_path", payload],
        text=True,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return []
    try:
        outer = json.loads(proc.stdout.strip())
        text = "\n".join(c.get("text", "") for c in outer.get("content", []) if isinstance(c, dict))
    except json.JSONDecodeError:
        text = proc.stdout

    found = []
    current_prefix = None
    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if not line or line.startswith(("function:", "direction:", "callers", "callees", "has_more")):
            continue
        if not line.startswith(" ") and line.endswith(":"):
            current_prefix = line[:-1].split(" (", 1)[0].strip()
        elif line.startswith("  ") and current_prefix:
            parts = line.strip().split()
            if parts:
                qn = f"{current_prefix}.{parts[0]}"
                if "BananaHardware" in qn or "esp-dsp" in qn or qn == symbol:
                    continue
                if qn not in found:
                    found.append(qn)
                    if len(found) >= limit:
                        break
    return found


def fetch_file_slice(spec, repo_root):
    if ":" in spec and "-" in spec.rsplit(":", 1)[1]:
        rel, span = spec.rsplit(":", 1)
        s_str, e_str = span.split("-", 1)
        start_line, end_line = max(1, int(s_str)), int(e_str)
    else:
        rel, start_line, end_line = spec, 1, None

    full_path = rel if os.path.isabs(rel) else os.path.join(repo_root, rel)
    with open(full_path, "r", encoding="utf-8", errors="replace") as f:
        all_lines = f.read().splitlines()
    rel_norm = _rel_path(full_path, repo_root)
    if rel_norm.endswith("StressTester.h"):
        _st_p = os.path.join(repo_root, "src", "core", "SystemState.h")
        _st_off = True
        if os.path.isfile(_st_p):
            _st_txt = open(_st_p, "r", encoding="utf-8", errors="replace").read()
            if re.search(r"#define\s+ENABLE_STRESS_TESTER\s+(?:true|1)\b", _st_txt):
                _st_off = False
        if _st_off:
            all_lines = ["// [INACTIVE IN TARGET_LILYGO: ENABLE_STRESS_TESTER == false in SystemState.h]"] + ["" for _ in all_lines[1:]]
    else:
        try:
            from audit_common import mask_inactive_preprocessor_lines
            all_lines = [txt if act else "// [inactive preprocessor block masked]" for act, txt in mask_inactive_preprocessor_lines(all_lines)]
        except Exception:
            pass
    if end_line is None:
        end_line = len(all_lines)
    sliced = all_lines[start_line - 1:end_line]
    return (
        f"File: {_rel_path(full_path, repo_root)}:{start_line}-{min(end_line, len(all_lines))}\n"
        + _number_lines("\n".join(sliced), start_line)
    )



def _has_section_two(text: str) -> bool:
    return bool(
        re.search(r"(?:^|\n)\s*(?:#{1,4}\s*)?2\.\s*Confirmed\s+Live-Crash\s+Bugs\b", text, re.IGNORECASE)
        or re.search(r"\bNONE\s+CONFIRMED\b", text, re.IGNORECASE)
    )


def _has_repetition_loop(text: str) -> bool:
    """Detects Section-2 bullet repetition loops (e.g. 38x TOCTOU or 10x esp_ota_get_partition_description)."""
    title_counts = {}
    sec1_ptags = 0
    in_sec2 = False
    total_sec2_findings = 0
    for ln in text.splitlines():
        s = ln.strip()
        if re.match(r"^(?:#{1,4}\s*)?2\.\s*Confirmed\s+Live-Crash", s, re.IGNORECASE):
            in_sec2 = True
            continue
        m = re.match(r"^[-*+•]\s*(?:[`*_~]+)?\[(P[012]-(?:Crash|Freeze|Risk))\]\s*([^|\n]+)", s, re.IGNORECASE)
        if m:
            if not in_sec2:
                sec1_ptags += 1
            else:
                total_sec2_findings += 1
                tnorm = re.sub(r"[^a-z0-9]+", " ", m.group(2).lower()).strip()
                title_counts[tnorm] = title_counts.get(tnorm, 0) + 1
    if sec1_ptags >= 3:
        return True
    if any(cnt >= 3 for cnt in title_counts.values()):
        return True
    if total_sec2_findings > 14:
        return True
    return False


def resolve_literal_file_placeholders(message: str, snippets: dict, files: list) -> str:
    """Rewrites literal `file:L0123-L0456` placeholders to the exact target repo file path."""
    clean_files = []
    for f in (files or []):
        p = f.split(":")[0].strip()
        if p and p not in clean_files:
            clean_files.append(p)
    for k in (snippets or {}):
        p = k.split(":")[0].strip()
        if ("/" in p or p.endswith((".h", ".hpp", ".cpp", ".c", ".ini", ".csv"))) and p not in clean_files:
            clean_files.append(p)
    if not clean_files:
        return message

    file_lines = {cf: {} for cf in clean_files}
    for k, snip in (snippets or {}).items():
        cf = k.split(":")[0].strip()
        file_lines.setdefault(cf, {})
        for ln in snip.splitlines():
            m = re.match(r"^L(\d+):\s?(.*)$", ln)
            if m:
                file_lines[cf][int(m.group(1))] = m.group(2)

    stopwords = {
        "file", "live", "trigger", "ensure", "crash", "freeze", "risk", "confirmed",
        "line", "fix", "check", "checks", "null", "nullptr", "return", "from", "during",
        "without", "potential", "usage", "handling", "error", "condition", "race", "deadlock",
        "read", "write", "writes", "task", "core", "gpio", "buffer", "safety", "rig",
    }

    def pick_best_file(line_context: str, l_start: int, l_end: int) -> str:
        if len(clean_files) == 1:
            return clean_files[0]
        ctx_lower = line_context.lower()
        for cf in clean_files:
            base = os.path.basename(cf)
            stem = os.path.splitext(base)[0].lower()
            if base.lower() in ctx_lower or (len(stem) >= 4 and stem in ctx_lower):
                return cf
        covering = [
            cf for cf in clean_files
            if (l_start in file_lines.get(cf, {}) and l_end in file_lines.get(cf, {}))
        ]
        if len(covering) == 1:
            return covering[0]
        candidates = covering or [cf for cf in clean_files if l_start in file_lines.get(cf, {})] or clean_files
        tokens = [
            t for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", line_context)
            if t.lower() not in stopwords and not re.match(r"^L\d+$", t)
        ]
        best_cf = candidates[0]
        best_score = -1
        for cf in candidates:
            fl = file_lines.get(cf, {})
            window_text = "\n".join(fl[n] for n in range(max(1, l_start - 3), l_end + 4) if n in fl)
            full_text = "\n".join(fl.values())
            score = 0
            for tok in tokens:
                if tok in window_text:
                    score += 6
                elif tok.lower() in window_text.lower():
                    score += 3
                elif tok in full_text:
                    score += 2
            if score > best_score:
                best_score = score
                best_cf = cf
        return best_cf

    pat = re.compile(r"\bfile:(L?\d+(?:\s*-\s*L?\d+)?(?:,\s*L?\d+(?:\s*-\s*L?\d+)?)*)")
    out_lines = []
    for raw_ln in message.splitlines():
        if "file:" not in raw_ln:
            out_lines.append(raw_ln)
            continue

        def _repl(m):
            sub_ranges = [s.strip() for s in m.group(1).split(",")]
            resolved_parts = []
            for sr in sub_ranges:
                nums = [int(x) for x in re.findall(r"\d+", sr)]
                ls = nums[0] if nums else 1
                le = nums[1] if len(nums) > 1 else ls
                chosen = pick_best_file(raw_ln, ls, le)
                norm_sr = f"L{ls:04d}-L{le:04d}" if len(nums) > 1 else f"L{ls:04d}"
                resolved_parts.append(f"{chosen}:{norm_sr}")
            return ", ".join(resolved_parts)

        out_lines.append(pat.sub(_repl, raw_ln))
    # Filter provably hallucinated Section-2 bullets against exact numbered source lines
    loc_chk_re = re.compile(r"([A-Za-z0-9_./-]+\.(?:h|hpp|cpp|c|ino|ini|csv)):L?(\d+)(?:-L?(\d+))?")
    verified_lines = []
    in_s2 = False
    s2_kept = 0
    s2_dropped = 0
    skip_sub = False
    for ln in out_lines:
        st = ln.strip()
        if re.match(r"^(?:#{1,4}\s*)?2\.\s*Confirmed\s+Live-Crash", st, re.I):
            in_s2 = True
            verified_lines.append(ln)
            continue
        if in_s2 and re.match(r"^[-*+•]\s*(?:[`*_~]+)?\[P[012]-(?:Crash|Freeze|Risk)\]", st, re.I):
            skip_sub = False
            ml = loc_chk_re.search(ln)
            if ml:
                fp, l1 = ml.group(1), int(ml.group(2))
                l2 = int(ml.group(3)) if ml.group(3) else l1
                fl = file_lines.get(fp) or {}
                if fl:
                    max_ln = max(fl.keys())
                    if l1 > max_ln:
                        skip_sub = True; s2_dropped += 1; continue
                    code_win = "\n".join(re.sub(r"//.*$", "", fl.get(n, "")) for n in range(max(1, l1 - 2), min(max_ln, l2 + 2) + 1))
                    low_ln = ln.lower()
                    if "division by zero" in low_ln and ("/" not in code_win and "%" not in code_win):
                        skip_sub = True; s2_dropped += 1; continue
                    if ("null pointer" in low_ln or "nullptr" in low_ln or "null check" in low_ln) and re.search(r"\bif\s*\(\s*!?\w+", code_win) and "while(1)" not in low_ln and "LUTManager" not in fp and "SystemBootloader" not in fp:
                        if any(g in code_win for g in ("if (varDelayBuffer)", "if (pvInput", "if (!activeDSP)", "if (!delayBuffer")):
                            skip_sub = True; s2_dropped += 1; continue
            s2_kept += 1
            verified_lines.append(ln)
            continue
        if in_s2 and skip_sub and (ln.startswith("  ") or ln.startswith("\t")):
            continue
        verified_lines.append(ln)
    if in_s2 and s2_kept == 0 and s2_dropped > 0:
        verified_lines.append("- NONE CONFIRMED")
    return "\n".join(verified_lines)


def sanitize_stage_markdown(message: str, truncated_at_limit: bool = False) -> str:
    """Trims cut-off trailing lines on length-capped retries, closes fences, and collapses Section-2 loop duplicates."""
    lines = message.rstrip().splitlines()
    if truncated_at_limit and lines:
        last = lines[-1].strip()
        if last and "NONE CONFIRMED" not in last.upper() and not last.startswith("```") and not last.endswith((".", "`", "*", ")")):
            lines.pop()

    out = []
    in_sec2 = False
    sec2_seen = {}
    sec2_meta = {}
    loc_re = re.compile(r"([A-Za-z0-9_./-]+\.(?:h|hpp|cpp|c|ino|ini|csv)):L?(\d+)(?:-L?(\d+))?")

    for ln in lines:
        s = ln.strip()
        if re.match(r"^(?:#{1,4}\s*)?2\.\s*Confirmed\s+Live-Crash", s, re.IGNORECASE):
            in_sec2 = True
            out.append(ln)
            continue
        if in_sec2:
            m_b = re.match(r"^[-*+•]\s*(?:[`*_~]+)?\[(P[012]-(?:Crash|Freeze|Risk))\]\s*([^|\n]+)\|(.*)$", s, re.IGNORECASE)
            if m_b:
                sev = m_b.group(1)
                title_clean = m_b.group(2).strip().strip("*").strip()
                tnorm = re.sub(r"[^a-z0-9]+", " ", title_clean.lower()).strip()
                ml = loc_re.search(ln)
                fpath = ml.group(1) if ml else ""
                ls = int(ml.group(2)) if ml else None
                le = int(ml.group(3)) if (ml and ml.group(3)) else ls
                key = (sev.upper(), tnorm, fpath.lower())
                if key not in sec2_seen:
                    sec2_seen[key] = len(out)
                    sec2_meta[key] = {"lmin": ls, "lmax": le, "count": 1, "path": fpath, "line": ln}
                    out.append(ln)
                else:
                    meta = sec2_meta[key]
                    meta["count"] += 1
                    if ls is not None:
                        meta["lmin"] = ls if meta["lmin"] is None else min(meta["lmin"], ls)
                    if le is not None:
                        meta["lmax"] = le if meta["lmax"] is None else max(meta["lmax"], le)
                    if meta["path"] and meta["lmin"] is not None and meta["lmax"] is not None:
                        merged_loc = f"{meta['path']}:L{meta['lmin']:04d}-L{meta['lmax']:04d}"
                        updated = loc_re.sub(lambda _: merged_loc, meta["line"], count=1)
                        out[sec2_seen[key]] = updated
                continue
        out.append(ln)

    cleaned = "\n".join(out).rstrip()
    if cleaned.count("```") % 2 != 0:
        cleaned += "\n```"
    return cleaned



def query_local_llm(
    api_base,
    model_id,
    system_prompt,
    stage,
    snippets,
    focus,
    temperature,
    max_tokens,
    timeout_sec=DEFAULT_TIMEOUT_SEC,
    frequency_penalty=DEFAULT_FREQUENCY_PENALTY,
    extra_user_note="",
):
    valid_paths = list(dict.fromkeys(k.split(":")[0].strip() for k in snippets.keys() if k.strip()))
    code_block = "\n\n".join(f"### TARGET: {sym}\n{code}" for sym, code in snippets.items())
    note_prefix = f"{extra_user_note}\n\n" if extra_user_note else ""
    user_prompt = (
        f"STAGE: {stage}\n"
        f"VALID FILE PATHS FOR CITATIONS IN THIS STAGE (use exact path, NEVER write `file:`): {', '.join(valid_paths)}\n"
        f"{note_prefix}"
        f"AUDIT FOCUS:\n{focus}\n\n"
        f"{code_block}"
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
    req = urllib.request.Request(
        f"{api_base.rstrip('/')}/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    t0 = time.time()
    print(
        f"[*] Stage {stage}: prefilling prompt (~{(len(system_prompt) + len(user_prompt)) // 3} est. tokens) & streaming response...",
        file=sys.stderr,
        flush=True,
    )
    content_parts = []
    usage = {}
    got_first_token = False
    saw_done = False
    finish_reason = None
    stream_error = None

    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        ctype = (resp.headers.get("Content-Type") or "").lower()
        if "text/event-stream" not in ctype:
            raw_body = resp.read().decode("utf-8", errors="replace")
            result = json.loads(raw_body)
            if isinstance(result.get("error"), dict):
                raise RuntimeError(f"LM Studio API error: {result['error'].get('message') or result['error']}")
            msg_txt = (result.get("choices") or [{}])[0].get("message", {}).get("content", "")
            if not str(msg_txt).strip():
                raise RuntimeError(
                    f"EMPTY_STREAM: Stage {stage} returned empty content (likely Metal OutOfMemory in LM Studio)."
                )
            elapsed_ms = int((time.time() - t0) * 1000)
            return result, elapsed_ms

        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            if line.startswith("{"):
                # Non-SSE error JSON emitted inside an open 200 stream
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
                        prefill_s = time.time() - t0
                        print(
                            f"[*] Stage {stage}: prefill complete in {prefill_s:.1f}s; generating completion...",
                            file=sys.stderr,
                            flush=True,
                        )
                    content_parts.append(piece)

    elapsed_ms = int((time.time() - t0) * 1000)
    full_content = "".join(content_parts)

    if stream_error is not None:
        err_msg = stream_error.get("message") if isinstance(stream_error, dict) else str(stream_error)
        raise RuntimeError(f"STREAM_ERROR: Stage {stage} aborted by server: {err_msg}")

    if not full_content.strip():
        raise RuntimeError(
            f"EMPTY_STREAM: Stage {stage} closed after {elapsed_ms} ms with 0 generated tokens "
            f"(saw_done={saw_done}, finish_reason={finish_reason!r}) — likely Metal OutOfMemory in LM Studio."
        )

    if not usage:
        est_p = max(1, (len(system_prompt) + len(user_prompt)) // 3)
        est_c = max(1, len(full_content) // 4)
        usage = {
            "prompt_tokens": est_p,
            "completion_tokens": est_c,
            "total_tokens": est_p + est_c,
        }
    result = {
        "model": model_id,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": full_content}, "finish_reason": finish_reason}],
        "usage": usage,
    }
    return result, elapsed_ms


def append_to_report(report_path, stage, files, model_id, usage, elapsed_ms, context_length, message):
    os.makedirs(os.path.dirname(os.path.abspath(report_path)), exist_ok=True)
    tot = usage.get("total_tokens", "?")
    ptok = usage.get("prompt_tokens", "?")
    ctok = usage.get("completion_tokens", "?")
    with open(report_path, "a", encoding="utf-8") as f:
        f.write(f"\n## Stage {stage}\n\n")
        f.write(f"- **Targets:** `{', '.join(files)}`\n")
        f.write(
            f"- **Model:** `{model_id}` | **Tokens:** {tot}/{context_length} "
            f"(prompt={ptok}, completion={ctok}) | **Time:** {elapsed_ms} ms\n\n"
        )
        f.write(message.strip() + "\n\n---\n")


def main():
    parser = argparse.ArgumentParser(description="Run a single MultiFX ESP32-S3 audit stage against LM Studio.")
    parser.add_argument("--stage", required=True)
    parser.add_argument("--symbols", default="", help="Comma-separated symbol names (via codebase-memory-mcp)")
    parser.add_argument("--files", default="", help="Comma-separated repo file paths (optional :start-end)")
    parser.add_argument(
        "--expand",
        choices=["none", "callees", "callers", "both"],
        default="none",
        help="Auto-expand --symbols via MCP trace_call_path (depth 1)",
    )
    parser.add_argument("--max-expand", type=int, default=4, help="Max related symbols to add during --expand")
    parser.add_argument("--focus", required=True)
    parser.add_argument("--rules", default="", help="Path to canonical AUDIT_RULES.md (default: <repo-root>/AUDIT_RULES.md)")
    parser.add_argument("--hw-ref", default="", help="Path to HARDWARE_REF.md (default: <repo-root>/HARDWARE_REF.md if present; pass none to skip)")
    parser.add_argument("--api-base", default=DEFAULT_API_BASE, help="LM Studio base URL (default: http://127.0.0.1:1235)")
    parser.add_argument("--model", default=DEFAULT_MODEL_ID, help="Requested LM Studio model ID or identifier")
    parser.add_argument("--context-length", type=int, default=DEFAULT_CONTEXT_LENGTH, help="Active context length")
    parser.add_argument("--temperature", type=float, default=DEFAULT_TEMPERATURE, help="Sampling temperature")
    parser.add_argument(
        "--frequency-penalty",
        type=float,
        default=DEFAULT_FREQUENCY_PENALTY,
        help="Frequency penalty to prevent 14B line-counting/bullet repetition loops (default: 0.15)",
    )
    parser.add_argument("--max-tokens", type=int, default=DEFAULT_MAX_TOKENS, help="Max completion tokens")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SEC, help="Socket read timeout in seconds (default: 900)")
    parser.add_argument("--repo-root", default=DEFAULT_REPO_ROOT, help="Path to MultiFX git repository")
    parser.add_argument("--out-dir", default=DEFAULT_OUT_DIR, help="Directory for stage_<N>.json output (default: logs_pipeline/latest_stages)")
    parser.add_argument("--latest-dir", default="", help="Optional secondary directory to mirror stage_<N>.json")
    parser.add_argument("--report", default="", help="Optional consolidated Markdown report path to append to")
    args = parser.parse_args()

    symbols = [s.strip() for s in args.symbols.split(",") if s.strip()]
    files = [f.strip() for f in args.files.split(",") if f.strip()]
    if not symbols and not files:
        raise ValueError("Provide at least one of --symbols or --files")

    rules_file, rules_sha, rules_text = load_audit_rules(args.repo_root, args.rules)
    hw_ref_file, hw_ref_sha, hw_ref_text = load_hardware_ref(args.repo_root, args.hw_ref)
    system_prompt = build_system_prompt(rules_text, hw_ref_text)
    active_model_id = resolve_lm_studio_model(args.api_base, args.model)

    snippets = {}
    for sym in symbols:
        snippets[sym] = fetch_snippet(sym, args.repo_root)
    for fspec in files:
        snippets[fspec] = fetch_file_slice(fspec, args.repo_root)

    expanded_symbols = []
    if args.expand != "none" and symbols:
        dirs = (
            ["outbound", "inbound"]
            if args.expand == "both"
            else (["outbound"] if args.expand == "callees" else ["inbound"])
        )
        candidates = []
        for sym in symbols:
            for d in dirs:
                for rel_sym in trace_related_symbols(sym, direction=d, limit=args.max_expand):
                    if rel_sym not in snippets and rel_sym not in candidates:
                        candidates.append(rel_sym)

        total_chars = sum(len(v) for v in snippets.values())
        max_prompt_chars = max(16000, int((args.context_length - args.max_tokens - 3500) * 3.0))
        for rel_sym in candidates[:args.max_expand]:
            try:
                snip = fetch_snippet(rel_sym, args.repo_root)
            except Exception as exc:
                print(f"[WARN] Skipping expanded symbol '{rel_sym}': {exc}", file=sys.stderr)
                continue
            if total_chars + len(snip) > max_prompt_chars:
                print(
                    f"[INFO] Stopped --expand before '{rel_sym}' to stay within context budget.",
                    file=sys.stderr,
                )
                break
            snippets[rel_sym] = snip
            expanded_symbols.append(rel_sym)
            total_chars += len(snip)

    try:
        result, elapsed_ms = query_local_llm(
            args.api_base,
            active_model_id,
            system_prompt,
            args.stage,
            snippets,
            args.focus,
            args.temperature,
            args.max_tokens,
            args.timeout,
            frequency_penalty=args.frequency_penalty,
        )
    except urllib.error.HTTPError as http_exc:
        if http_exc.code == 400 and args.frequency_penalty > 0.0:
            print("[WARN] Server rejected frequency_penalty; retrying with frequency_penalty=0.0...", file=sys.stderr)
            result, elapsed_ms = query_local_llm(
                args.api_base,
                active_model_id,
                system_prompt,
                args.stage,
                snippets,
                args.focus,
                args.temperature,
                args.max_tokens,
                args.timeout,
                frequency_penalty=0.0,
            )
        else:
            raise

    choice0 = result["choices"][0]
    message = choice0["message"]["content"]
    fin_reason = choice0.get("finish_reason")
    comp_toks = (result.get("usage") or {}).get("completion_tokens") or 0

    hit_token_ceiling = (fin_reason == "length" or comp_toks >= int(args.max_tokens * 0.96))
    has_loop = _has_repetition_loop(message)

    # Guard against BOTH Section-1 truncation AND Section-2 bullet repetition loops (Stages 6 & 9a)
    if (not _has_section_two(message)) or hit_token_ceiling or has_loop:
        boosted_fp = max(0.35, round(args.frequency_penalty + 0.20, 2))
        why = (
            "missing Section 2" if not _has_section_two(message)
            else ("Section-2 bullet repetition loop" if has_loop else f"hit max_tokens ({comp_toks})")
        )
        print(
            f"[WARN] Stage {args.stage} triggered anti-loop/truncation guard ({why})! "
            f"Retrying concisely with frequency_penalty={boosted_fp}...",
            file=sys.stderr,
            flush=True,
        )
        result, retry_ms = query_local_llm(
            args.api_base,
            active_model_id,
            system_prompt,
            args.stage,
            snippets,
            args.focus,
            args.temperature,
            args.max_tokens,
            args.timeout,
            frequency_penalty=boosted_fp,
            extra_user_note=(
                "CRITICAL ANTI-LOOP & BREVITY OVERRIDE: "
                "(1) Limit `## 1. Risk Touchpoints Checked` to AT MOST 10 high-level range bullets (NO `[P0/P1/P2]` tags in Section 1). "
                "(2) Limit `## 2. Confirmed Live-Crash Bugs` to AT MOST 8 distinct root-cause bullets total — report each defect title "
                "AT MOST ONCE per file by merging all affected lines into one `<repo_rel_path>:Lstart-Lend` range. "
                "(3) NEVER repeat bullets and NEVER write literal `file:L...`."
            ),
        )
        elapsed_ms += retry_ms
        choice0 = result["choices"][0]
        message = choice0["message"]["content"]
        fin_reason = choice0.get("finish_reason")
        comp_toks = (result.get("usage") or {}).get("completion_tokens") or 0
        hit_token_ceiling = (fin_reason == "length" or comp_toks >= int(args.max_tokens * 0.96))
        if not _has_section_two(message):
            raise RuntimeError(
                f"TRUNCATED_STAGE: Stage {args.stage} still omitted Section 2 (Confirmed Live-Crash Bugs) after retry."
            )

    message = resolve_literal_file_placeholders(message, snippets, files)
    try:
        from audit_source_verifier import RepoTruthIndex, filter_stage_markdown_with_repo
        _repo_idx = RepoTruthIndex(args.repo_root)
        message, _dropped_notes = filter_stage_markdown_with_repo(message, _repo_idx)
        for _dn in _dropped_notes:
            print(f"[SOURCE-GATEKEEPER] Stage {args.stage}: {_dn}", file=sys.stderr)
    except Exception as _ve:
        print(f"[WARN] Source gatekeeper skipped: {_ve}", file=sys.stderr)
    message = sanitize_stage_markdown(message, truncated_at_limit=hit_token_ceiling)
    usage = result.get("usage", {})
    total_tokens = usage.get("total_tokens")
    warn_budget = int(args.context_length * 0.90)
    if isinstance(total_tokens, int) and total_tokens > warn_budget:
        print(
            f"[WARN] Stage {args.stage} used {total_tokens} tokens (> 90% of {args.context_length} context)",
            file=sys.stderr,
        )

    os.makedirs(args.out_dir, exist_ok=True)
    out_path = os.path.join(args.out_dir, f"stage_{args.stage}.json")
    from audit_common import AUDIT_SUITE_VERSION
    record = {
        "suite_version": AUDIT_SUITE_VERSION,
        "stage": args.stage,
        "model": active_model_id,
        "requested_model": args.model,
        "context_length": args.context_length,
        "api_base": args.api_base,
        "rules_file": rules_file,
        "rules_sha256": rules_sha,
        "hw_ref_file": hw_ref_file,
        "hw_ref_sha256": hw_ref_sha,
        "symbols": symbols,
        "expanded_symbols": expanded_symbols,
        "files": files,
        "duration_ms": elapsed_ms,
        "usage": usage,
        "response": message,
        "snippets": snippets,
    }
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2)

    if args.latest_dir and os.path.abspath(args.latest_dir) != os.path.abspath(args.out_dir):
        os.makedirs(args.latest_dir, exist_ok=True)
        shutil.copy2(out_path, os.path.join(args.latest_dir, f"stage_{args.stage}.json"))

    if args.report:
        append_to_report(
            args.report,
            args.stage,
            files or symbols,
            active_model_id,
            usage,
            elapsed_ms,
            args.context_length,
            message,
        )

    print(
        f"[OK] Stage {args.stage} saved to {out_path} | "
        f"model: {active_model_id} | rules: {rules_sha} | hw: {hw_ref_sha or 'none'} | "
        f"tokens: {usage.get('total_tokens', '?')}/{args.context_length} "
        f"(prompt={usage.get('prompt_tokens', '?')}, completion={usage.get('completion_tokens', '?')}) | "
        f"time: {elapsed_ms} ms"
    )
    print("\n" + message)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        msg = str(exc)
        print(f"[ERROR] {msg}", file=sys.stderr)
        if "EMPTY_STREAM" in msg or "STREAM_ERROR" in msg or "TRUNCATED_STAGE" in msg or "HTTP Error 400" in msg or "HTTP Error 500" in msg:
            sys.exit(2)
        sys.exit(1)
