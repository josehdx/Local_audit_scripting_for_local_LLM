#!/usr/bin/env python3
"""
Post-audit web verifier for MultiFX ESP32-S3 audit reports across all 3 approaches:
  - --approach pipeline  -> logs_pipeline/full_audit_report_latest.md
  - --approach aider     -> logs_aider/full_aider_report_latest.md
  - --approach cloud     -> logs_cloud/cloud_audit_latest.md
  - or --report <custom_path.md>

Extracts `[P0-Crash]`, `[P1-Freeze]`, `[P2-Risk]`, and `UNVERIFIED` findings,
queries Tavily or local SearXNG for live Espressif ESP-IDF v6.1.1 / library / LilyGO
T-Display-S3 documentation, and optionally asks the loaded LM Studio model
(port 1235) to adjudicate each finding with source URLs. Saves the verified
report inside the matching approach's `logs_<approach>/` subdirectory.
"""
import argparse
import datetime
import json
import os
import re
import sys
import urllib.parse
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_AUDIT_ROOT = os.environ.get("MULTIFX_AUDIT_ROOT", SCRIPT_DIR)
DEFAULT_REPO_ROOT = os.environ.get("MULTIFX_REPO_ROOT", "/Users/jose/Documents/Git/MultiFX")
DEFAULT_API_BASE = os.environ.get("LMS_API_BASE", "http://127.0.0.1:1235")
DEFAULT_SEARXNG_URL = os.environ.get("SEARXNG_URL", "http://127.0.0.1:8080")
DEFAULT_HX_ENV = os.path.expanduser("~/Documents/Git/HX_patch_gen/.env.local")

APPROACH_REPORTS = {
    "pipeline": ("logs_pipeline", "full_audit_report_latest.md"),
    "aider": ("logs_aider", "full_aider_report_latest.md"),
    "cloud": ("logs_cloud", "cloud_audit_latest.md"),
    "static_triage": ("logs_static_triage", "triage_report_latest.md"),
    "adversarial": ("logs_adversarial", "adversarial_report_latest.md"),
}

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
            if " | " in body:
                segs = re.split(r"\s+\|\s+", body)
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
        parts = [p.strip() for p in re.split(r"\s+\|\s+", item["body"])]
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

def extract_findings(report_text):
    return parse_markdown_findings(report_text)


_REPO_PRIVATE_IDENT_RE = re.compile(
    r"\b(?:"
    r"FP-0[1-6]|MFX-[A-Z0-9-]+|CAND-\d+|SEED-\d+|TARGET_LILYGO|TARGET_BANANA|"
    r"hannLUT|lfoLUT|synthLUT|pitchSincLUT|apf1Buffer|apf2Buffer|"
    r"allocateAll|generateStaticTables|turnScreenOff|turnScreenOn|goToLightSleep|"
    r"channelMessageCallback|setSampleRate|targetSr|paramMux|MidiRouter|"
    r"AudioDSPTask|LUTUpdateTask|SystemBootloader|AudioBufferManager|LUTManager"
    r")\b",
    re.IGNORECASE,
)

_BOARD_PIN_CLAIM_RE = re.compile(
    r"\b(?:GPIO\s*(?:15|38|4|14|0)|PWR_EN|ESP_LCD_BLK|TFT_BL|ST7789|BAT_ADC|AW9364|AP2112K|TP4065|diode\s+D1)\b",
    re.IGNORECASE,
)

_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_LEGACY_IDF_URL_RE = re.compile(r"/esp-idf/[^/]+/v[34]\.[0-9]+", re.IGNORECASE)
_WAVESHARE_HOST_RE = re.compile(r"waveshare\.(?:net|com)|waveshareteam", re.IGNORECASE)


def is_board_hardware_finding(finding: dict) -> bool:
    return bool(_BOARD_PIN_CLAIM_RE.search(finding.get("body", "")))


def build_web_query(finding: dict) -> str:
    body = finding["body"]
    parts = [p.strip() for p in re.split(r"\s+\|\s+", body)]
    title = parts[0] if parts else body
    mech = parts[3] if len(parts) >= 4 else ""

    is_board_hw = is_board_hardware_finding(finding)

    if is_board_hw and re.search(r"GPIO\s*15", body, re.I) and re.search(r"GPIO\s*38|ESP_LCD_BLK|TFT_BL", body, re.I):
        return (
            "LilyGO T-Display-S3 ESP32-S3 GPIO 15 PWR_EN GPIO 38 LCD_BL backlight "
            "USB power battery ST7789 pinout schematic"
        )

    symbols = re.findall(
        r"\b(?:i2s_[a-z0-9_]+|adc_continuous_[a-z0-9_]+|esp_light_sleep_[a-z0-9_]+|"
        r"esp_task_wdt_[a-z0-9_]+|dsps_[a-z0-9_]+|dspi_[a-z0-9_]+|NimBLE[A-Za-z0-9_]*|"
        r"TFT_eSPI|ST7789|TinyUSB|Control_Surface|AW9364\w*|AP2112K|TP4065|W25Q128\w*|xTaskCreate\w*|"
        r"portENTER_CRITICAL\w*|spinlock|Interrupt\s+WDT|ps_malloc|heap_caps_aligned_alloc|"
        r"heap_caps_malloc|StoreProhibited|LoadProhibited|GPIO\s*\d+)\b",
        body,
        flags=re.IGNORECASE,
    )
    dedup_syms = []
    seen_s = set()
    for s in symbols:
        sl = re.sub(r"\s+", " ", s).strip()
        if sl.lower() not in seen_s:
            seen_s.add(sl.lower())
            dedup_syms.append(sl)

    def _scrub(text: str) -> str:
        t = re.sub(r"\b(?:src|include)/[A-Za-z0-9_./-]+(?::L?\d+(?:-L?\d+)?)?:?", " ", text)
        t = re.sub(r"\(\d+\s+unguarded[^)]*\)", " ", t, flags=re.IGNORECASE)
        t = _REPO_PRIVATE_IDENT_RE.sub(" ", t)
        t = re.sub(r"\bL\d{3,5}(?:-L\d{3,5})?\b", " ", t)
        t = re.sub(r"[`*\"'|()\[\]{};,]+", " ", t)
        return re.sub(r"\s+", " ", t).strip()

    clean_title = _scrub(title)
    clean_mech = _scrub(mech)[:115].rsplit(" ", 1)[0] if len(_scrub(mech)) > 115 else _scrub(mech)
    prefix = "LilyGO T-Display-S3 ESP32-S3" if is_board_hw else "ESP32-S3 ESP-IDF"
    sym_str = " ".join(s for s in dedup_syms[:5] if s.lower() not in clean_title.lower())
    core = " ".join(p for p in (prefix, clean_title, sym_str, clean_mech) if p)
    core = re.sub(r"\s+", " ", core).strip()
    return core[:230]


def _filter_and_rank_web_results(raw_items: list[dict], max_results: int = 4, board_hw: bool = False) -> list[dict]:
    scored = []
    seen_urls = set()
    for idx, item in enumerate(raw_items):
        title = str(item.get("title", "")).strip()
        url = str(item.get("url", "")).strip()
        snippet = str(item.get("content") or item.get("snippet") or "").strip()[:450]
        if not url:
            continue
        if board_hw and _WAVESHARE_HOST_RE.search(url + " " + title):
            continue
        norm_key = re.sub(r"^https?://", "", url.lower()).rstrip("/")
        if norm_key in seen_urls:
            continue
        seen_urls.add(norm_key)

        score = 100 - idx * 3
        is_cjk = bool("/zh_cn/" in url.lower() or _CJK_RE.search(title) or len(_CJK_RE.findall(snippet)) >= 6)
        is_legacy_idf = bool(_LEGACY_IDF_URL_RE.search(url))
        if is_cjk:
            score -= 65
        if is_legacy_idf:
            score -= 30
        if "docs.espressif.com/projects/esp-idf/en/" in url.lower() and not is_legacy_idf:
            score += 35
        if board_hw and re.search(r"lilygo|t-display-s3|xinyuan", (url + " " + title + " " + snippet), re.I):
            score += 45
        scored.append((score, is_cjk, {"title": title, "url": url, "snippet": snippet}))

    scored.sort(key=lambda x: x[0], reverse=True)
    english_non_cjk = [r for _, is_cjk, r in scored if not is_cjk]
    if len(english_non_cjk) >= min(2, max_results):
        return english_non_cjk[:max_results]
    return [r for _, _, r in scored[:max_results]]


def search_tavily(query, api_key, max_results=4, board_hw=False):
    fetch_count = max(8, max_results * 2)
    req_obj = {
        "api_key": api_key,
        "query": query,
        "search_depth": "basic",
        "max_results": fetch_count,
        "include_answer": True,
    }
    if board_hw:
        req_obj["exclude_domains"] = ["docs.waveshare.net", "docs.waveshare.com", "waveshare.com"]
    payload = json.dumps(req_obj).encode("utf-8")
    req = urllib.request.Request(
        "https://api.tavily.com/search",
        data=payload,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=25) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    results = _filter_and_rank_web_results(data.get("results", []), max_results=max_results, board_hw=board_hw)
    return {
        "engine": "tavily",
        "answer": str(data.get("answer") or "").strip(),
        "results": results,
    }


def search_searxng(query, base_url, max_results=4, board_hw=False):
    qs = urllib.parse.urlencode({"q": query, "format": "json", "language": "en"})
    url = f"{base_url.rstrip('/')}/search?{qs}"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    results = _filter_and_rank_web_results(data.get("results", []), max_results=max_results, board_hw=board_hw)
    return {"engine": "searxng", "answer": "", "results": results}


def run_web_search(query, engine, tavily_key, searxng_url, max_results=4, board_hw=False):
    order = []
    if engine == "tavily":
        order = ["tavily"]
    elif engine == "searxng":
        order = ["searxng"]
    else:
        if tavily_key:
            order.append("tavily")
        order.append("searxng")

    errors = []
    for eng in order:
        try:
            if eng == "tavily":
                if not tavily_key:
                    raise RuntimeError("TAVILY_API_KEY not set")
                return search_tavily(query, tavily_key, max_results=max_results, board_hw=board_hw)
            return search_searxng(query, searxng_url, max_results=max_results, board_hw=board_hw)
        except Exception as exc:
            errors.append(f"{eng}: {exc}")
    return {"engine": "none", "answer": "", "results": [], "error": "; ".join(errors)}


def detect_loaded_llm(api_base, requested_model=""):
    req = urllib.request.Request(f"{api_base.rstrip('/')}/v1/models")
    with urllib.request.urlopen(req, timeout=10) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    ids = [
        str(m.get("id") or m.get("key"))
        for m in data.get("data", data.get("models", []))
        if isinstance(m, dict)
        and (m.get("id") or m.get("key"))
        and "embed" not in str(m.get("id") or m.get("key")).lower()
    ]
    if not ids:
        raise RuntimeError(f"No loaded LLM at {api_base}/v1/models")
    if requested_model:
        for mid in ids:
            if mid == requested_model or requested_model.lower() in mid.lower():
                return mid
    if len(ids) == 1:
        return ids[0]
    raise RuntimeError(f"Multiple models loaded ({ids}); pass --model <id>.")


def adjudicate_with_llm(api_base, model_id, context_rules, finding, query, search_data):
    evidence_lines = []
    if search_data.get("answer"):
        evidence_lines.append(f"Summary Answer: {search_data['answer']}")
    for idx, r in enumerate(search_data.get("results", []), 1):
        evidence_lines.append(f"[{idx}] {r['title']} ({r['url']})\n    {r['snippet']}")
    evidence_blob = "\n".join(evidence_lines) if evidence_lines else "(No web snippets returned)"

    system_msg = (
        "You are verifying a candidate ESP32-S3 (LilyGO T-Display-S3, pioarduino 61.04.00 / Arduino v4.0.0 / ESP-IDF v6.1.1) "
        "firmware audit finding using official hardware/rules context and fresh web search evidence.\n\n"
        f"{context_rules}\n\n"
        "Respond concisely in <= 12 lines with:\n"
        "- **Verdict:** `CONFIRMED` | `FALSE POSITIVE` | `NEEDS MANUAL CHECK`\n"
        "- **Why:** 2–4 concise bullets grounded in ESP-IDF v6.1.1 / library / hardware evidence (cite [1], [2], etc.)\n"
        "- **Action:** 1-line next step."
    )
    user_msg = (
        f"STAGE: {finding['stage']}\n"
        f"CANDIDATE FINDING:\n{finding['raw']}\n\n"
        f"WEB QUERY: {query}\n"
        f"WEB EVIDENCE:\n{evidence_blob}"
    )
    payload = json.dumps({
        "model": model_id,
        "temperature": 0.1,
        "frequency_penalty": 0.15,
        "max_tokens": 550,
        "messages": [
            {"role": "system", "content": system_msg},
            {"role": "user", "content": user_msg},
        ],
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{api_base.rstrip('/')}/v1/chat/completions",
        data=payload,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=180) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["choices"][0]["message"]["content"].strip()


def resolve_tavily_key(explicit_key="", explicit_env_file=""):
    if explicit_key and explicit_key.strip():
        return explicit_key.strip()
    env_k = (os.environ.get("TAVILY_API_KEY") or "").strip()
    if env_k:
        return env_k
    candidates = [
        explicit_env_file,
        os.path.join(DEFAULT_AUDIT_ROOT, ".env.local"),
        os.path.join(SCRIPT_DIR, ".env.local"),
        os.path.join(DEFAULT_REPO_ROOT, ".env.local"),
        DEFAULT_HX_ENV,
    ]
    for path in candidates:
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for raw_ln in f:
                    ln = raw_ln.strip()
                    if not ln or ln.startswith("#"):
                        continue
                    m = re.match(r"^(?:export\s+)?TAVILY_API_KEY\s*=\s*(.+)$", ln)
                    if m:
                        val = m.group(1).strip().strip("'\"").strip()
                        if val and not val.lower().startswith("your_"):
                            return val
        except Exception:
            pass
    return ""


def load_optional_file(path):
    if path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read().strip()
    return ""


def resolve_report_path(audit_root, approach, explicit_report):
    if explicit_report:
        return explicit_report
    subdir, fname = APPROACH_REPORTS[approach]
    candidate = os.path.join(audit_root, subdir, fname)
    # Graceful fallback if user hasn't run organize_existing_logs.sh yet
    legacy = os.path.join(audit_root, fname)
    if not os.path.isfile(candidate) and os.path.isfile(legacy):
        return legacy
    return candidate


def main():
    parser = argparse.ArgumentParser(description="Web-verify flagged MultiFX audit findings via Tavily or SearXNG.")
    parser.add_argument(
        "--approach",
        choices=["pipeline", "aider", "cloud", "static_triage", "adversarial"],
        default="pipeline",
        help="Which audit approach's latest report to verify (default: pipeline)",
    )
    parser.add_argument("--report", default="", help="Explicit Markdown report path (overrides --approach)")
    parser.add_argument("--audit-root", default=DEFAULT_AUDIT_ROOT, help="Main MultiFX_audit_logs root directory")
    parser.add_argument("--repo-root", default=DEFAULT_REPO_ROOT, help="Path to MultiFX repo (for AUDIT_RULES.md & HARDWARE_REF.md)")
    parser.add_argument("--engine", choices=["auto", "tavily", "searxng"], default="auto", help="Web search engine (default: auto)")
    parser.add_argument("--tavily-key", default="", help="Tavily API key (falls back to TAVILY_API_KEY env or HX_patch_gen/.env.local)")
    parser.add_argument("--env-file", default="", help="Optional .env.local path containing TAVILY_API_KEY")
    parser.add_argument("--searxng-url", default=DEFAULT_SEARXNG_URL, help="Local SearXNG URL (default: http://127.0.0.1:8080)")
    parser.add_argument("--max-results", type=int, default=4, help="Web results per finding (default: 4)")
    parser.add_argument("--api-base", default=DEFAULT_API_BASE, help="LM Studio API base (default: http://127.0.0.1:1235)")
    parser.add_argument("--model", default="", help="LM Studio model ID (auto-detected if omitted)")
    parser.add_argument("--no-llm", action="store_true", help="Skip LM Studio adjudication and output raw web evidence only")
    parser.add_argument("--out", default="", help="Output Markdown path (default: inside the approach's logs_<approach>/ folder)")
    args = parser.parse_args()

    report_path = resolve_report_path(args.audit_root, args.approach, args.report)
    if not os.path.isfile(report_path):
        raise FileNotFoundError(
            f"Audit report not found at '{report_path}'. Run the '{args.approach}' audit first or pass --report <file.md>."
        )

    with open(report_path, "r", encoding="utf-8", errors="replace") as f:
        report_text = f.read()

    findings = extract_findings(report_text)
    subdir_name = APPROACH_REPORTS[args.approach][0]
    default_out_dir = (
        os.path.dirname(os.path.abspath(report_path))
        if args.report
        else os.path.join(args.audit_root, subdir_name)
    )
    os.makedirs(default_out_dir, exist_ok=True)

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_path = args.out or os.path.join(default_out_dir, f"verified_audit_report_{ts}.md")
    latest_path = os.path.join(default_out_dir, "verified_audit_report_latest.md")

    tavily_key = resolve_tavily_key(args.tavily_key, args.env_file)

    llm_model = ""
    if not args.no_llm and findings:
        try:
            llm_model = detect_loaded_llm(args.api_base, args.model)
            print(f"[INFO] Adjudicating findings with LM Studio model: {llm_model}")
        except Exception as exc:
            print(f"[WARN] LM Studio not reachable ({exc}); writing web evidence without LLM adjudication.", file=sys.stderr)

    rules_txt = load_optional_file(os.path.join(args.repo_root, "AUDIT_RULES.md"))
    hw_txt = load_optional_file(os.path.join(args.repo_root, "HARDWARE_REF.md"))
    context_rules = "\n\n".join(x for x in (rules_txt, hw_txt) if x)

    suite_ver_p = (
        os.path.join(args.audit_root, "SUITE_VERSION.txt")
        if os.path.isfile(os.path.join(args.audit_root, "SUITE_VERSION.txt"))
        else os.path.join(SCRIPT_DIR, "SUITE_VERSION.txt")
    )
    suite_ver = open(suite_ver_p, "r", encoding="utf-8").read().strip() if os.path.isfile(suite_ver_p) else "v18"
    lines = [
        f"# MultiFX Web-Verified Audit Report ({args.approach} — {suite_ver})",
        "",
        f"- **Suite Version:** `{suite_ver}` | **Generated:** {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Source Report:** `{report_path}`",
        f"- **Findings Extracted:** {len(findings)}",
        f"- **Search Engine Mode:** `{args.engine}` (Tavily key detected: `{'yes' if tavily_key else 'no'}`)",
        f"- **Adjudicator LLM:** `{llm_model or 'none (web evidence + Tavily synthesis)'}`",
        "",
        "---",
        "",
    ]

    if not findings:
        lines.append("No `[P0-Crash]`, `[P1-Freeze]`, `[P2-Risk]`, or `UNVERIFIED` findings were extracted from the report.")
    else:
        for idx, item in enumerate(findings, 1):
            board_hw = is_board_hardware_finding(item)
            query = build_web_query(item)
            print(f"[{idx}/{len(findings)}] {item['severity']} -> searching: {query}")
            sdata = run_web_search(
                query, args.engine, tavily_key, args.searxng_url, max_results=args.max_results, board_hw=board_hw
            )

            f_parts = [p.strip() for p in re.split(r"\s+\|\s+", item["body"])]
            f_title = f_parts[0] if f_parts else item["raw"]
            f_loc = f_parts[1] if len(f_parts) >= 2 else (f"`{item['file_path']}`" if item.get("file_path") else "")
            f_trig = f_parts[2] if len(f_parts) >= 3 else ""
            f_mech = f_parts[3] if len(f_parts) >= 4 else ""
            f_fix = f_parts[4] if len(f_parts) >= 5 else ""
            stage_prefix = f"Stage {item['stage']} — " if item.get("stage") and item["stage"] != "Report" else ""
            hdr_loc = f" ({f_loc})" if f_loc else ""
            lines.append(f"## {idx}. {stage_prefix}[{item['severity']}] {f_title}{hdr_loc}")
            lines.append("")
            if f_trig:
                lines.append(f"- **Trigger:** {f_trig}")
            if f_mech:
                lines.append(f"- **Audit Proof / Mechanism:** {f_mech}")
            if f_fix:
                lines.append(f"- **Proposed C++ Fix:** `{f_fix.strip('`')}`")
            lines.append(f"- **Web Query:** `{query}` (engine: `{sdata.get('engine')}`)")
            if sdata.get("error"):
                lines.append(f"- **Search Error:** `{sdata['error']}`")

            if llm_model and sdata.get("results"):
                try:
                    verdict = adjudicate_with_llm(args.api_base, llm_model, context_rules, item, query, sdata)
                    lines.append("")
                    lines.append(verdict)
                except Exception as exc:
                    lines.append(f"- **LLM Adjudication Error:** `{exc}`")
            elif sdata.get("answer"):
                lines.append(f"- **Web Evidence Synthesis ({sdata.get('engine', 'tavily').title()}):** {sdata['answer']}")

            if sdata.get("results"):
                lines.append("")
                lines.append("### Web Sources")
                for r_idx, r in enumerate(sdata["results"], 1):
                    lines.append(f"{r_idx}. [{r['title'] or r['url']}]({r['url']}) — {r['snippet']}")
            lines.append("")
            lines.append("---")
            lines.append("")

    content = "\n".join(lines).rstrip() + "\n"
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(content)
    if os.path.abspath(out_path) != os.path.abspath(latest_path):
        with open(latest_path, "w", encoding="utf-8") as f:
            f.write(content)

    print(f"[OK] Saved verified report: {out_path}")
    print(f"[OK] Latest verified copy:  {latest_path}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        sys.exit(1)
