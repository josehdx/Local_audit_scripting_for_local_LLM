#!/usr/bin/env python3
"""
Mode B: Adversarial Verification (Proposer/Hunter -> Fresh-Context Verifier/Skeptic).

Architecture:
  Pass 1 — Proposer / Hunter (Stateless Candidate Discovery, ~8.5k-13.2k tokens/call):
    - Either scans function-aligned C++ chunks directly via LM Studio (`--seed-from none`), OR
      imports existing candidate findings from Mode A (`--seed-from static_triage`), Pipeline
      (`--seed-from pipeline`), Aider (`--seed-from aider`), or any JSON/Markdown file.
    - Emits structured candidate claims (`hunter_candidates_latest.json`) with exact file/line
      evidence, trigger hypothesis, mechanism, and explicit `falsification_targets`.

  Pass 2 — Verifier / Skeptic (Isolated Fresh-Context Falsification, ~8k-12.6k tokens/call):
    - Runs ONE completely fresh, stateless 2-message `[system, user]` call per candidate with
      ZERO Hunter reasoning/chat history carryover.
    - Retrieves local target code (`±40` lines / enclosing function around `file:Lstart-Lend`)
      PLUS cross-file counter-evidence slices across `src/` (allocators, callers, guards, locks).
    - Actively tries to DISPROVE the candidate against source guards, 64-byte alignment, spinlocks,
      DSP parking, `#ifdef TARGET_BANANA` / `#if 0`, `AUDIT_RULES.md` (FP-01..FP-06), and `HARDWARE_REF.md`.
    - Emits `SURVIVED_CONFIRMED`, `FALSIFIED_DISPROVEN`, `DOWNGRADED`, or `NEEDS_HARDWARE_TEST`,
      saving JSON (`skeptic_verdicts_latest.json`), SARIF 2.1.0 (`adversarial_findings_latest.sarif.json`),
      and Markdown (`adversarial_report_latest.md`) under `logs_adversarial/`.
"""
import argparse
import datetime
import json
import os
import re
import shutil
import sys
import tempfile
import time

from audit_source_verifier import GENERIC_SCHEMA_ECHO_RE, RepoTruthIndex, derive_concrete_trigger
from audit_common import (
    AUDIT_SUITE_VERSION,
    DEFAULT_API_BASE,
    DEFAULT_FREQUENCY_PENALTY,
    DEFAULT_AUDIT_ROOT,
    DEFAULT_LMS_CLI,
    DEFAULT_MODEL_ID,
    DEFAULT_REPO_ROOT,
    HARD_CONTEXT_CEILING,
    SAFE_TOTAL_TOKEN_CAP,
    chunk_file_by_functions,
    create_builtin_fixture_repo,
    enforce_token_budget,
    estimate_tokens,
    extract_enclosing_cpp_slice,
    extract_json_payload,
    find_cross_file_symbol_slices,
    flush_mlx_model,
    format_numbered_slice,
    iter_target_lilygo_files,
    load_canonical_docs,
    parse_markdown_findings,
    resolve_lm_studio_model,
    stateless_mlx_chat,
    write_sarif_report,
)

DEFAULT_MODE_B_DIR = os.path.join(DEFAULT_AUDIT_ROOT, "logs_adversarial")

HUNTER_SYSTEM_INSTRUCTIONS = """MODE B (PASS 1) — PROPOSER / HUNTER (STATELESS CANDIDATE DISCOVERY):
Inspect the `L0001:`-numbered `TARGET_LILYGO` source slice below against `AUDIT_RULES.md` and `HARDWARE_REF.md`.
Flag concrete candidate live-rig bugs (`P0-Crash`, `P1-Freeze`, `P2-Risk`) with exact line citations and verbatim quotes,
AND specify `falsification_targets` (the exact symbol names, allocators, or callers a Skeptic must check to try to disprove your claim).
Do NOT flag items already proven safe by **FP-01 through FP-06** inside this slice. If clean, return `"candidates": []`.

Return ONLY valid JSON (inside ```json ... ```):
```json
{
  "candidates": [
    {
      "rule_id": "MFX-ADV-HUNTER",
      "claimed_severity": "P0-Crash | P1-Freeze | P2-Risk",
      "title": "Specific defect claim",
      "file": "src/core/SystemActions.h",
      "line_start": 241,
      "line_end": 246,
      "symbol": "turnScreenOff",
      "evidence_quote": "exact 1-3 line quote",
      "claimed_trigger": "Concrete live-rig trigger",
      "claimed_mechanism": "Exact ESP32-S3 panic, deadlock, or schematic rail failure",
      "proposed_fix": "Minimal 1-line C++ fix",
      "falsification_targets": ["DisplayManager", "TFT_BL", "goToLightSleep"]
    }
  ]
}
```"""

SKEPTIC_JSON_SCHEMA = {
    "type": "json_schema",
    "json_schema": {
        "name": "multifx_skeptic_verdict",
        "strict": True,
        "schema": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "verdict", "final_severity", "confidence", "fp_rule_applied",
                "disproof_or_proof_summary", "counter_evidence_lines", "final_fix"
            ],
            "properties": {
                "verdict": {"type": "string", "enum": ["SURVIVED_CONFIRMED", "FALSIFIED_DISPROVEN", "DOWNGRADED", "NEEDS_HARDWARE_TEST"]},
                "final_severity": {"type": "string", "enum": ["P0-Crash", "P1-Freeze", "P2-Risk", "NONE"]},
                "confidence": {"type": "string", "enum": ["HIGH", "MEDIUM", "LOW"]},
                "fp_rule_applied": {"type": "string"},
                "disproof_or_proof_summary": {"type": "string"},
                "counter_evidence_lines": {"type": "array", "items": {"type": "string"}},
                "final_fix": {"type": "string"},
            },
        },
    },
}

SKEPTIC_SYSTEM_INSTRUCTIONS = """MODE B (PASS 2) — VERIFIER / SKEPTIC (FRESH-CONTEXT ADVERSARIAL FALSIFICATION):
You are an independent Principal ESP32-S3 Firmware Skeptic running in a clean context.
Your job is to **TRY TO DISPROVE / FALSIFY** the candidate bug claim below using ONLY the provided `L0001:` source slices,
`AUDIT_RULES.md` (**FP-01 through FP-06**), and `HARDWARE_REF.md`.

Falsification Checklist & STRICT DOMAIN-MATCHED DISPROOF RULES:
1. **Hallucination / Line Check:** Do the cited file, symbol, and quoted code actually exist at those lines in `TARGET_LILYGO`?
2. **Dead / Non-Target Code (`FP-02`, `FP-05`):** Is the code inside `#ifdef TARGET_BANANA` or `#if 0`?
3. **Domain-Matched Guard Check (CRITICAL — guard domain MUST match defect domain):**
   - **Array Index / Out-of-Bounds (`MFX-INDEX-001` / OOB):** May ONLY be falsified by proving index bounds (`& 0x1FFF`, `& 4095`, `constrain()`, `% size`, or loop bound `i < N` against an array declared `[M]` with `M >= N`). A concurrency spinlock/mutex (`CriticalSectionGuard`, `volatile`, `atomic`) NEVER disproves an array-bounds claim!
   - **Unchecked Heap Allocation (`MFX-ALLOC-001` / `nullptr`):** May ONLY be falsified by citing an explicit `if (!ptr)` / `ptr != nullptr` check on that exact pointer before dereference. Byte alignment (`64-byte`, `FP-06`) or spinlocks NEVER disprove a missing `nullptr` check!
   - **Unbounded Park Spin-Wait (`MFX-PARK-001` / `dsp_ack_parked`):** May ONLY be falsified by verifying how `AudioDSPTask` (`AudioTask.h`) and `LUTUpdateTask` (`LUTTask.h`) set `dsp_ack_parked`/`lut_ack_parked` (or proving a loop timeout/boot-order guarantee). Circularly citing the caller's own `while (!dsp_ack_parked || !lut_ack_parked)` wait loop is NOT a disproof!
   - **Power Rail / Screen Blanking (`MFX-PWR-001` / `GPIO 15` vs `GPIO 38`):** `FP-01` exempts the 2-minute standby timer concept, NOT `digitalWrite(15, LOW)` in `turnScreenOff()`! Per `FP-01`'s right-hand failure column and `HARDWARE_REF.md` §2, toggling `GPIO 15` (`PWR_EN`) instead of `GPIO 38` (`ESP_LCD_BLK` / `TFT_BL`) fails to blank the backlight under USB `VBUS` and MUST return `SURVIVED_CONFIRMED` (`P2-Risk`).

Verdict Rules:
- `FALSIFIED_DISPROVEN`: You proved a **domain-matched** guard, bounds mask/declaration, boot-only execution context, or `FP-01..FP-06` safe-column match that genuinely prevents the claimed defect.
- `SURVIVED_CONFIRMED`: Every domain-matched falsification attempt failed and the defect is reachable in `TARGET_LILYGO`.
- `DOWNGRADED`: A real defect survives, but its true severity is lower than claimed (set `final_severity` accordingly).
- `NEEDS_HARDWARE_TEST`: Plausible timing/electrical/park-handshake risk that lacks a timeout/guard in source and requires physical bench verification.

Return ONLY valid JSON (inside ```json ... ```):
```json
{
  "verdict": "SURVIVED_CONFIRMED | FALSIFIED_DISPROVEN | DOWNGRADED | NEEDS_HARDWARE_TEST",
  "final_severity": "P0-Crash | P1-Freeze | P2-Risk | NONE",
  "confidence": "HIGH | MEDIUM | LOW",
  "fp_rule_applied": "NONE or FP-01..FP-06",
  "disproof_or_proof_summary": "2-3 sentences citing exact file:Lline domain-matched proof",
  "counter_evidence_lines": ["src/path/File.h:L0010-L0025"],
  "final_fix": "Concrete 1-line C++ fix when SURVIVED_CONFIRMED/DOWNGRADED, or NONE when FALSIFIED_DISPROVEN"
}
```"""


def _dedup_and_number_candidates(candidates: list[dict]) -> list[dict]:
    deduped = []
    seen_keys = set()
    bad_ph_re = re.compile(r"live-rig trigger|exact esp32-s3|unverified\s*[—-]\s*needs cross-file|^none$", re.I)
    for c in candidates:
        if c.get("candidate_id"):
            deduped.append(c)
            continue
        if bad_ph_re.search(str(c.get("claimed_trigger") or "").strip()):
            c["claimed_trigger"] = f"Runtime call to {c.get('symbol') or c.get('file')}"
        if bad_ph_re.search(str(c.get("claimed_mechanism") or "").strip()):
            c["claimed_mechanism"] = c.get("title") or "Requires cross-file guard verification"
        fam = str(c.get("rule_id") or "")
        if fam in ("MFX-PWR-001", "MFX-SLEEP-001") and c.get("symbol") in ("turnScreenOff", "turnScreenOn"):
            fam = "MFX-SCREEN-RAIL"
        dkey = (c.get("file", ""), c.get("symbol", ""), fam, int(c.get("line_start") or 1) // 25)
        if dkey in seen_keys:
            continue
        seen_keys.add(dkey)
        deduped.append(c)
    for idx, c in enumerate(deduped, 1):
        c["candidate_id"] = c.get("candidate_id") or f"CAND-{idx:03d}"
    return deduped


def candidates_from_triage_decisions(decisions: list[dict]) -> list[dict]:
    raw_cands = []
    for d in decisions:
        v = str(d.get("verdict", "")).upper()
        if v in ("CONFIRMED", "NEEDS_CROSS_FILE_CHECK"):
            raw_cands.append({
                "rule_id": d.get("rule_id", "MFX-STATIC-SEED"),
                "claimed_severity": d.get("severity") if d.get("severity") not in ("NONE", "", None) else "P2-Risk",
                "title": d.get("title", "Static triage candidate"),
                "file": d.get("file", ""),
                "line_start": int(d.get("line_start") or 1),
                "line_end": int(d.get("line_end") or d.get("line_start") or 1),
                "symbol": d.get("symbol", ""),
                "evidence_quote": d.get("evidence_quote", ""),
                "claimed_trigger": d.get("trigger", ""),
                "claimed_mechanism": d.get("mechanism", ""),
                "proposed_fix": d.get("fix", ""),
                "falsification_targets": d.get("cross_file_targets") or [d.get("symbol", "")],
                "origin": f"ModeA:{d.get('seed_id', '')}",
            })
    return _dedup_and_number_candidates(raw_cands)


def load_seeded_candidates(seed_source: str, audit_root: str):
    """
    Imports candidate findings from:
      - `static_triage` -> `logs_static_triage/triage_results_latest.json` (CONFIRMED + NEEDS_CROSS_FILE_CHECK)
      - `pipeline`      -> `logs_pipeline/full_audit_report_latest.md`
      - `aider`         -> `logs_aider/full_aider_report_latest.md`
      - or an explicit `.json` / `.md` path
    """
    shortcut_map = {
        "static_triage": os.path.join(audit_root, "logs_static_triage", "triage_results_latest.json"),
        "pipeline": os.path.join(audit_root, "logs_pipeline", "full_audit_report_latest.md"),
        "aider": os.path.join(audit_root, "logs_aider", "full_aider_report_latest.md"),
    }
    path = shortcut_map.get(seed_source.lower(), seed_source)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Seed source file not found: '{path}'")

    candidates = []
    if path.endswith(".json"):
        doc = json.load(open(path, "r", encoding="utf-8"))
        if "candidates" in doc:
            return doc["candidates"]
        return candidates_from_triage_decisions(doc.get("decisions", []))
    else:
        # Parse Markdown findings (supports bracketed, unbracketed **P0-Crash**, Rich • multi-line bullets, & loop dedup)
        text = open(path, "r", encoding="utf-8", errors="replace").read()
        loc_re = re.compile(r"(?:file:)?([A-Za-z0-9_./-]+\.(?:h|hpp|cpp|c|ino|ini|csv))(?::L?(\d+)(?:-L?(\d+))?)?")
        for item in parse_markdown_findings(text):
            sev = item["severity"]
            body = item["body"]
            parts = [p.strip() for p in body.split("|")]
            m_loc = loc_re.search(body)
            rel_f = m_loc.group(1) if m_loc else item.get("file_path", "")
            s_ln = item.get("line_min") or (int(m_loc.group(2)) if (m_loc and m_loc.group(2)) else 1)
            e_ln = item.get("line_max") or (int(m_loc.group(3)) if (m_loc and m_loc.group(3)) else s_ln)
            syms = re.findall(r"(?:\(([A-Za-z_~][A-Za-z0-9_:]*)\)|\b([A-Za-z_]\w*(?:::\w+)+|[A-Za-z_]\w+)\s*\()", body)
            flat_syms = [a or b for a, b in syms if (a or b)]
            candidates.append({
                "rule_id": "MFX-IMPORTED-MD",
                "claimed_severity": sev if sev.upper().startswith("P") else "P2-Risk",
                "title": parts[0][:140] if parts else body[:140],
                "file": rel_f,
                "line_start": int(s_ln),
                "line_end": int(e_ln),
                "symbol": flat_syms[0] if flat_syms else "",
                "evidence_quote": parts[2][:220] if len(parts) >= 4 else "",
                "claimed_trigger": parts[2] if len(parts) >= 5 else "",
                "claimed_mechanism": body[:450],
                "proposed_fix": parts[-1] if len(parts) >= 3 else "",
                "falsification_targets": flat_syms[:4],
                "origin": f"{os.path.basename(path)}:Stage_{item['stage']}",
            })

    return _dedup_and_number_candidates(candidates)


def build_hunter_chunks(repo_root: str, hunter_sys_prompt: str, explicit_files=None, max_completion_tokens: int = 1400, target_total_tokens: int = 13200):
    """
    Splits active `TARGET_LILYGO` C++ files into stateless Hunter chunks bounded to ~8.5k-13.2k tokens.
    """
    sys_tok = estimate_tokens(hunter_sys_prompt) + 30
    max_usr_tok = max(1800, target_total_tokens - sys_tok - max_completion_tokens)
    max_chunk_chars = min(13000, int((max_usr_tok - 250) * 2.65))

    files = [
        f for f in iter_target_lilygo_files(repo_root, explicit_files=explicit_files)
        if f.endswith((".h", ".hpp", ".cpp", ".c", ".ino"))
    ]
    chunks = []
    for rel in files:
        raw_lines = open(os.path.join(repo_root, rel), "r", encoding="utf-8", errors="replace").read().splitlines()
        for s_ln, e_ln, numbered in chunk_file_by_functions(rel, raw_lines, max_chunk_chars=max_chunk_chars):
            cid = f"hunter_{len(chunks) + 1:03d}"
            u_prompt = (
                f"HUNTER SLICE ID: {cid}\n"
                f"TARGET FILE: {rel}:{s_ln}-{e_ln}\n"
                f"Audit this active `TARGET_LILYGO` slice for real live-rig crash/freeze/power-rail defects.\n\n"
                f"{numbered}"
            )
            bgt = enforce_token_budget(hunter_sys_prompt, u_prompt, max_completion_tokens, target_total_cap=SAFE_TOTAL_TOKEN_CAP)
            chunks.append({
                "chunk_id": cid,
                "file": rel,
                "line_start": s_ln,
                "line_end": e_ln,
                "budget": bgt,
                "user_prompt": u_prompt,
            })
    return chunks


def build_skeptic_prompt_for_candidate(repo_root: str, skeptic_sys_prompt: str, cand: dict, max_completion_tokens: int = 1100, target_total_tokens: int = 12800):
    """
    Builds a completely isolated Skeptic prompt containing ONLY the structured claim +
    expanded primary target slice + cross-file counter-evidence slices (strictly ~8k-12.8k tokens).
    """
    rel_f = (cand.get("file") or "").strip()
    # Resolve bare filenames (e.g. `SystemActions.h`) if imported from an abbreviated report
    if rel_f and not os.path.isfile(os.path.join(repo_root, rel_f)):
        base_f = os.path.basename(rel_f)
        for cand_rel in iter_target_lilygo_files(repo_root):
            if os.path.basename(cand_rel) == base_f:
                rel_f = cand_rel
                cand["file"] = rel_f
                break

    primary_slice = "(Target file could not be resolved in repository — check if hallucinated path!)"
    if rel_f and os.path.isfile(os.path.join(repo_root, rel_f)):
        raw_lines = open(os.path.join(repo_root, rel_f), "r", encoding="utf-8", errors="replace").read().splitlines()
        hit_ln = max(1, int(cand.get("line_start") or 1))
        s_ln, e_ln, enc_sym = extract_enclosing_cpp_slice(raw_lines, hit_ln, context_pad=35, max_slice_lines=115)
        # Include top-of-file header/member declarations (lines 1-35) if slice starts lower down
        parts = []
        if s_ln > 38:
            parts.append(format_numbered_slice(rel_f, raw_lines, 1, min(35, s_ln - 1), note="file header & members"))
        parts.append(format_numbered_slice(rel_f, raw_lines, s_ln, e_ln, note=f"primary target ({enc_sym})"))
        # If file also has companion functions nearby (e.g. allocateAll + generateStaticTables in <=140-line class), include full class!
        if len(raw_lines) <= 130:
            parts = [format_numbered_slice(rel_f, raw_lines, 1, len(raw_lines), note="complete target file")]
        primary_slice = "\n\n".join(parts)

    sys_tok = estimate_tokens(skeptic_sys_prompt) + 30
    claim_json = json.dumps({
        "candidate_id": cand.get("candidate_id"),
        "claimed_severity": cand.get("claimed_severity"),
        "title": cand.get("title"),
        "file": cand.get("file"),
        "line_start": cand.get("line_start"),
        "line_end": cand.get("line_end"),
        "symbol": cand.get("symbol"),
        "evidence_quote": cand.get("evidence_quote"),
        "claimed_trigger": cand.get("claimed_trigger"),
        "claimed_mechanism": cand.get("claimed_mechanism"),
    }, indent=2)

    base_user = (
        f"CANDIDATE CLAIM TO TEST / FALSIFY:\n```json\n{claim_json}\n```\n\n"
        f"## Primary Target Source Slice\n{primary_slice}\n"
    )
    rem_tokens = max(0, target_total_tokens - sys_tok - max_completion_tokens - estimate_tokens(base_user) - 120)
    rem_chars = min(6800, int(rem_tokens * 2.6))

    rule_up = str(cand.get("rule_id") or "").upper()
    claim_blob = f"{cand.get('title', '')} {cand.get('evidence_quote', '')} {cand.get('claimed_mechanism', '')}"
    priority_xrefs = []
    if rule_up == "MFX-PARK-001" or "dsp_ack_parked" in claim_blob or "lut_ack_parked" in claim_blob:
        priority_xrefs.extend(["AudioDSPTask", "LUTUpdateTask"])
    if rule_up == "MFX-UART-001" or "Serial0" in claim_blob:
        priority_xrefs.extend(["BoardHAL::init", "ENABLE_SERIAL_DEBUG"])
    if rule_up == "MFX-DSP-001" or "dsps_" in claim_blob:
        priority_xrefs.extend(["AudioBufferManager::allocate", "processBlock", "padVectorFilter"])
    if rule_up in ("MFX-PWR-001", "MFX-SLEEP-001") or "turnScreen" in claim_blob:
        priority_xrefs.extend(["DisplayManager::begin", "goToLightSleep", "turnScreenOff"])
    xref_targets = list(priority_xrefs)
    if cand.get("symbol") and cand.get("symbol") != "global_or_block" and cand["symbol"] not in xref_targets:
        xref_targets.append(cand["symbol"])
    for ft in (cand.get("falsification_targets") or []):
        if ft and ft not in xref_targets:
            xref_targets.append(ft)
    for ident in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{4,}\b", f"{cand.get('evidence_quote', '')} {cand.get('title', '')}"):
        if ident not in xref_targets and ident.lower() not in {
            "while", "return", "const", "float", "int16_t", "uint32_t", "uint8_t", "memory_order_acquire",
            "memory_order_release", "pdms_to_ticks", "vtaskdelay", "array", "index", "bounds", "checked",
            "unchecked", "potential", "condition", "write", "without", "parking", "flash",
        }:
            xref_targets.append(ident)
    xref_targets = list(dict.fromkeys(t for t in xref_targets if t))[:8]
    xref_slices = find_cross_file_symbol_slices(
        repo_root,
        xref_targets,
        exclude_file=rel_f,
        max_slices=3,
        max_total_chars=max(0, rem_chars),
    ) if rem_chars > 600 else []

    if xref_slices:
        user_prompt = base_user + "\n## Cross-File Caller / Guard / Counter-Evidence Slices\n" + "\n\n".join(xref_slices)
    else:
        user_prompt = base_user + "\n## Cross-File Caller / Guard / Counter-Evidence Slices\n(No cross-file references needed or within budget.)"

    budget = enforce_token_budget(skeptic_sys_prompt, user_prompt, max_completion_tokens, target_total_cap=SAFE_TOTAL_TOKEN_CAP)
    return user_prompt, budget, len(xref_slices)



def verify_and_finalize_skeptic_verdict(cand: dict, s_verdict: dict, repo_idx: RepoTruthIndex) -> tuple[dict, dict]:
    rel_f = repo_idx.resolve_rel_path(cand.get("file", ""))
    if rel_f:
        cand["file"] = rel_f
    max_ln = repo_idx.max_line(rel_f)
    rule_id = str(cand.get("rule_id") or "").upper()
    sym = str(cand.get("symbol") or "").strip()

    if GENERIC_SCHEMA_ECHO_RE.search(str(cand.get("claimed_trigger") or "")) or not str(cand.get("claimed_trigger") or "").strip():
        cand["claimed_trigger"] = derive_concrete_trigger(rel_f, sym, rule_id, cand.get("evidence_quote", ""))

    title_l = str(cand.get("title") or "").lower()
    is_null_claim = (rule_id == "MFX-ALLOC-001") or ("nullptr" in title_l or "null check" in title_l)
    if is_null_claim and rel_f:
        alloc_info = repo_idx.get_allocation_span_and_null_safety(rel_f)
        if alloc_info["allocated"] and not alloc_info["has_null_guard"]:
            ung = alloc_info["unguarded_ptrs"]
            al_lines = alloc_info["alloc_lines"] or [1]
            dr_lines = alloc_info["deref_lines"] or al_lines
            cand["line_start"] = int(al_lines[0])
            cand["line_end"] = int(al_lines[-1])
            cand["title"] = f"Unchecked nullptr on heap_caps_aligned_alloc in {sym or os.path.basename(rel_f)} ({len(ung)} unguarded pointers)"
            cond_expr = " || ".join(f"!{p}" for p in ung[:6])
            s_verdict["verdict"] = "SURVIVED_CONFIRMED"
            s_verdict["final_severity"] = "P0-Crash"
            s_verdict["confidence"] = "HIGH"
            s_verdict["fp_rule_applied"] = "NONE"
            s_verdict["disproof_or_proof_summary"] = (
                f"Confirmed directly in {rel_f}:L{al_lines[0]:04d}-L{al_lines[-1]:04d}: allocated pointers "
                f"({', '.join(ung[:6])}) have zero nullptr checks before dereference at L{dr_lines[0]:04d}-L{dr_lines[-1]:04d}, "
                f"triggering a StoreProhibited panic on boot SRAM/PSRAM allocation failure."
            )
            s_verdict["counter_evidence_lines"] = [
                f"{rel_f}:L{al_lines[0]:04d}-L{al_lines[-1]:04d}",
                f"{rel_f}:L{dr_lines[0]:04d}-L{dr_lines[-1]:04d}",
            ]
            s_verdict["final_fix"] = f"if ({cond_expr}) {{ while (1) {{ vTaskDelay(pdMS_TO_TICKS(100)); }} }}"
            return cand, s_verdict

    if max_ln > 0 and int(cand.get("line_start") or 1) > max_ln:
        fixed_ln = repo_idx.find_symbol_line(rel_f, sym)
        cand["line_start"] = fixed_ln
        cand["line_end"] = fixed_ln

    is_pwr15_low_claim = (
        sym == "turnScreenOff"
        or ((rule_id in ("MFX-PWR-001", "MFX-SLEEP-001") or "gpio 15" in title_l) and "low" in str(cand.get("evidence_quote", "")).lower())
    )
    if is_pwr15_low_claim and rel_f:
        s_ln, e_ln, enc_fn, enc_code = repo_idx.get_enclosing_function_span(rel_f, int(cand.get("line_start") or 1))
        if ("digitalWrite(15, LOW)" in enc_code or "gpio_set_level" in enc_code) and "38" not in enc_code and "TFT_BL" not in enc_code:
            cand["symbol"] = enc_fn or sym or "turnScreenOff"
            cand["title"] = "turnScreenOff() toggles GPIO 15 (PWR_EN) LOW instead of GPIO 38 (ESP_LCD_BLK)"
            cand["line_start"] = int(s_ln)
            cand["line_end"] = int(e_ln)
            s_verdict["verdict"] = "SURVIVED_CONFIRMED"
            s_verdict["final_severity"] = "P2-Risk"
            s_verdict["confidence"] = "HIGH"
            s_verdict["fp_rule_applied"] = "NONE"
            s_verdict["disproof_or_proof_summary"] = (
                f"Confirmed directly in {rel_f}:L{s_ln:04d}-L{e_ln:04d}: turnScreenOff() drives GPIO 15 (PWR_EN) LOW "
                f"without toggling GPIO 38 (ESP_LCD_BLK / TFT_BL). On LilyGO T-Display-S3 under USB VBUS, diode D1 holds "
                f"PMOS Q1 ON so the backlight fails to blank; on battery, GPIO 15 LOW cuts the 3.3V ST7789 display and "
                f"BAT_ADC (GPIO 4) rail (violating FP-01's right-hand failure column)."
            )
            s_verdict["counter_evidence_lines"] = [f"{rel_f}:L{s_ln:04d}-L{e_ln:04d}"]
            s_verdict["final_fix"] = (
                "Drive GPIO 38 (ESP_LCD_BLK / TFT_BL) LOW in turnScreenOff() and HIGH in turnScreenOn() "
                "while keeping GPIO 15 (PWR_EN) HIGH on battery."
            )
            return cand, s_verdict

    if str(s_verdict.get("verdict") or "").upper() == "FALSIFIED_DISPROVEN":
        if rule_id == "MFX-BLE-001" and rel_f.endswith("BluetoothManager.h") and sym == "process":
            s_verdict["fp_rule_applied"] = "FP-03"
            if "boot" in str(s_verdict.get("disproof_or_proof_summary") or "").lower():
                s_verdict["disproof_or_proof_summary"] = (
                    "BluetoothManager::process() runs on Core 1 loop() while NimBLE host/controller are also pinned to Core 1 "
                    "(platformio.ini:L0097-L0098), and onDisconnect clears pClientRemoteChar = nullptr with cooldown gating (FP-03)."
                )
        elif rule_id == "MFX-DSP-001" and rel_f.endswith("DSPEngine.h"):
            s_verdict["fp_rule_applied"] = "FP-06"
            if "handled by the library" in str(s_verdict.get("disproof_or_proof_summary") or "").lower():
                s_verdict["disproof_or_proof_summary"] = (
                    "VectorBiquadS3 aligns coeffs/delay_state to 64 bytes (DSPEngine.h:L0015-L0017) and caller AudioPipeline.h:L0260 "
                    "passes w1Buf and padFilterBuf allocated with 64-byte alignment in AudioBufferManager.h:L0024,L0027 (exceeding 16-byte aes3 SIMD alignment, FP-06)."
                )

    if str(s_verdict.get("verdict") or "").upper() in ("SURVIVED_CONFIRMED", "DOWNGRADED", "NEEDS_HARDWARE_TEST"):
        s_verdict["fp_rule_applied"] = "NONE"
        ff = str(s_verdict.get("final_fix") or "").strip()
        pf = str(cand.get("proposed_fix") or "").strip()
        if (not ff) or re.search(r"no\s+change|falsified|^none$|minimal\s+1-line|domain-matched guard", ff, re.I):
            if pf and not re.search(r"no\s+change|falsified|^none$", pf, re.I):
                s_verdict["final_fix"] = pf
            elif "15" in str(cand.get("evidence_quote", "")) or "turnScreen" in sym:
                s_verdict["final_fix"] = "Drive GPIO 38 (ESP_LCD_BLK / TFT_BL) LOW/HIGH for backlight blanking while keeping GPIO 15 HIGH on battery."
            elif rule_id == "MFX-PARK-001" or "ack_parked" in str(cand.get("evidence_quote", "")):
                s_verdict["final_fix"] = "Add a bounded tick timeout (e.g. 500 ms) to the while (!dsp_ack_parked || !lut_ack_parked) wait loop."
            else:
                s_verdict["final_fix"] = f"Add explicit domain-matched guard at {rel_f}:L{int(cand.get('line_start') or 1):04d}."

    return cand, s_verdict


def check_skeptic_domain_mismatch(cand: dict, s_verdict: dict, repo_idx=None):
    """
    Returns a non-empty mismatch explanation string if `s_verdict` claims `FALSIFIED_DISPROVEN`
    using a guard from the wrong safety domain. Returns None when domain-consistent.
    """
    if str(s_verdict.get("verdict") or "").upper() != "FALSIFIED_DISPROVEN":
        return None

    rule_id = str(cand.get("rule_id") or "").upper()
    title_l = str(cand.get("title") or "").lower()
    quote_l = str(cand.get("evidence_quote") or "").lower()
    summary_l = str(s_verdict.get("disproof_or_proof_summary") or "").lower()
    ce_blob_l = " ".join(str(x) for x in (s_verdict.get("counter_evidence_lines") or [])).lower()
    combined_proof = f"{summary_l} {ce_blob_l}"

    is_bounds_claim = (rule_id == "MFX-INDEX-001") or any(k in title_l for k in ("bounds", "oob", "out-of-bounds", "array index"))
    if is_bounds_claim:
        cites_lock = any(k in summary_l for k in ("criticalsectionguard", "spinlock", "mutex", "synchronized", "concurrent modification", "lock-free"))
        cites_bounds = bool(
            re.search(r"\b(?:mask\w*|0x[0-9a-f]+|4095|8192|constrain|clamp\w*|modulo|within\s+(?:the\s+)?bounds|size\s+of|\[\d+\])\b", combined_proof)
        )
        if cites_lock and not cites_bounds:
            return (
                "DOMAIN MISMATCH: Candidate is an ARRAY BOUNDS / OOB claim (`MFX-INDEX-001`), so a concurrency lock "
                "(`CriticalSectionGuard` / `volatile` / synchronization) does NOT prove array indices stay within `[0..N-1]`. "
                "Verify the actual array declaration size `[N]` vs loop/index maximum or bitmask (`& 0x1FFF`, `constrain`), "
                "otherwise return `SURVIVED_CONFIRMED` or `NEEDS_HARDWARE_TEST`."
            )

    is_null_claim = (rule_id == "MFX-ALLOC-001") or ("nullptr" in title_l or "null check" in title_l)
    if is_null_claim:
        if repo_idx is not None and cand.get("file"):
            ainfo = repo_idx.get_allocation_span_and_null_safety(cand["file"])
            if ainfo["allocated"] and not ainfo["has_null_guard"]:
                return (
                    f"SOURCE TRUTH MISMATCH: Actual C++ source of {cand['file']} contains ZERO nullptr checks on "
                    f"{ainfo['unguarded_ptrs'][:5]} before dereference. Return `SURVIVED_CONFIRMED` (`P0-Crash`)."
                )
        has_null_proof = any(k in combined_proof for k in ("nullptr", "!= null", "== null", "if (!", "null check", "null-check", "while (1)", "while(1)"))
        if not has_null_proof:
            return (
                "DOMAIN MISMATCH: Candidate is an UNCHECKED NULLPTR ALLOCATION claim (`MFX-ALLOC-001`). "
                "64-byte alignment (`FP-06`) or spinlocks do NOT prevent `nullptr` dereference when `heap_caps_*` fails. "
                "Cite an explicit `if (!ptr)` guard on the allocated pointer, or return `SURVIVED_CONFIRMED`."
            )

    is_park_spin = (rule_id == "MFX-PARK-001") or ("unbounded while" in title_l and "ack_parked" in title_l)
    if is_park_spin:
        cites_callee_or_timeout = any(
            k in combined_proof for k in ("audiotask", "audiodsptask", "luttask", "lutupdatetask", "timeout", "millis(", "setup()", "systembootloader")
        )
        if not cites_callee_or_timeout:
            return (
                "DOMAIN MISMATCH: Candidate claims an UNBOUNDED `while (!dsp_ack_parked || !lut_ack_parked)` wait (`MFX-PARK-001`) "
                "with no timeout. Circularly citing the caller's own `dsp_ack_parked` wait loop does not prove the loop terminates. "
                "Cite `AudioTask.h` (`AudioDSPTask`) and `LUTTask.h` (`LUTUpdateTask`) acknowledgment paths or return `NEEDS_HARDWARE_TEST`."
            )

    if (rule_id == "MFX-PWR-001" or "gpio 15" in title_l) and "digitalwrite(15, low)" in quote_l:
        if "turnscreenoff" in f"{cand.get('symbol', '')} {title_l}".lower():
            return (
                "DOMAIN MISMATCH: `turnScreenOff()` calls `digitalWrite(15, LOW)`, which violates `FP-01`'s explicit right-hand "
                "failure column (`HARDWARE_REF.md` §2: diode D1 holds Q1 ON under USB VBUS so backlight stays ON, instead of driving "
                "`GPIO 38` `ESP_LCD_BLK`). `FP-01` CANNOT falsify this defect; return `SURVIVED_CONFIRMED` (`P2-Risk`)."
            )

    return None


def simulate_fixture_hunter(chunks):
    """Offline synthetic Hunter output for `--fixture` self-test: emits 2 real bugs + 1 false-positive trap."""
    cands = [
        {
            "candidate_id": "CAND-001",
            "rule_id": "MFX-ADV-HUNTER",
            "claimed_severity": "P2-Risk",
            "title": "turnScreenOff() toggles GPIO 15 (PWR_EN) LOW instead of GPIO 38 (ESP_LCD_BLK)",
            "file": "src/core/SystemActions.h",
            "line_start": 6,
            "line_end": 11,
            "symbol": "turnScreenOff",
            "evidence_quote": "digitalWrite(15, LOW);",
            "claimed_trigger": "2-minute standby timeout under USB VBUS",
            "claimed_mechanism": "Diode D1 holds Q1 ON when USB VBUS is connected so backlight never turns off",
            "proposed_fix": "Drive GPIO 38 (ESP_LCD_BLK) LOW for backlight blanking.",
            "falsification_targets": ["turnScreenOff", "TFT_BL"],
        },
        {
            "candidate_id": "CAND-002",
            "rule_id": "MFX-ADV-HUNTER",
            "claimed_severity": "P0-Crash",
            "title": "Unchecked nullptr from heap_caps_aligned_alloc in LUTManager::allocateAll()",
            "file": "src/dsp/LUTManager.h",
            "line_start": 6,
            "line_end": 11,
            "symbol": "generateStaticTables",
            "evidence_quote": "for (int i = 0; i < 4096; i++) { hannLUT[i] = 0.5f; }",
            "claimed_trigger": "Boot with fragmented internal SRAM",
            "claimed_mechanism": "StoreProhibited panic dereferencing nullptr hannLUT",
            "proposed_fix": "Check `if (!hannLUT)` after allocation before writing table.",
            "falsification_targets": ["allocateAll", "generateStaticTables"],
        },
        {
            "candidate_id": "CAND-003",
            "rule_id": "MFX-ADV-HUNTER",
            "claimed_severity": "P0-Crash",
            "title": "Potential 16-byte SIMD alignment or nullptr fault on AudioBufferManager::inBuf",
            "file": "src/dsp/AudioBufferManager.h",
            "line_start": 6,
            "line_end": 9,
            "symbol": "allocate",
            "evidence_quote": "inBuf = (float*)heap_caps_aligned_alloc(64, 64 * sizeof(float), MALLOC_CAP_INTERNAL);",
            "claimed_trigger": "SIMD processing on Core 0",
            "claimed_mechanism": "Claimed unaligned or unchecked buffer allocation",
            "proposed_fix": "Align to 16 bytes and add null check.",
            "falsification_targets": ["AudioBufferManager", "inBuf"],
        },
    ]
    return cands


def simulate_fixture_skeptic(cand: dict, budget: dict):
    """Offline synthetic Skeptic output for `--fixture` self-test: falsifies CAND-003, confirms CAND-001 & CAND-002."""
    if "AudioBufferManager" in cand.get("file", ""):
        verdict = {
            "verdict": "FALSIFIED_DISPROVEN",
            "final_severity": "NONE",
            "confidence": "HIGH",
            "fp_rule_applied": "FP-05 / FP-06",
            "disproof_or_proof_summary": "Falsified directly by AudioBufferManager.h:L0007-L0008, which allocates with 64-byte alignment (exceeding 16-byte SIMD requirement) and immediately halts in `if (!inBuf) while(1)` at boot.",
            "counter_evidence_lines": ["src/dsp/AudioBufferManager.h:L0007-L0008"],
            "final_fix": "No change needed — falsified",
        }
    else:
        verdict = {
            "verdict": "SURVIVED_CONFIRMED",
            "final_severity": cand.get("claimed_severity", "P2-Risk"),
            "confidence": "HIGH",
            "fp_rule_applied": "NONE",
            "disproof_or_proof_summary": f"Confirmed in {cand['file']}:L{cand['line_start']:04d}-L{cand['line_end']:04d}; no null/rail guard exists in active TARGET_LILYGO path and FP-01/FP-05 right-hand failure conditions apply.",
            "counter_evidence_lines": [f"{cand['file']}:L{cand['line_start']:04d}-L{cand['line_end']:04d}"],
            "final_fix": cand.get("proposed_fix", ""),
        }
    raw = "```json\n" + json.dumps(verdict, indent=2) + "\n```"
    usage = {
        "prompt_tokens": budget["est_prompt_tokens"],
        "completion_tokens": estimate_tokens(raw),
        "total_tokens": budget["est_prompt_tokens"] + estimate_tokens(raw),
    }
    return verdict, raw, usage, 10


def normalize_skeptic_usage(usage: dict | None, fallback_est: int = 0) -> dict:
    """
    Ensures `total_tokens` reflects true cumulative tokens (`prompt + completion`) across retries
    while `peak_call_tokens` tracks the max single-call context footprint (`< 14k` budget check).
    """
    u = dict(usage or {})
    p_tok = int(u.get("prompt_tokens") or 0)
    c_tok = int(u.get("completion_tokens") or 0)
    raw_tot = int(u.get("total_tokens") or 0)
    pc_sum = p_tok + c_tok
    attempts = int(u.get("attempts") or 1)
    peak_tok = int(u.get("peak_call_tokens") or 0)

    if pc_sum > 0 and raw_tot > 0 and pc_sum > int(raw_tot * 1.25):
        peak_tok = peak_tok or raw_tot
        cum_tot = pc_sum
        attempts = max(attempts, 2)
    else:
        cum_tot = pc_sum if pc_sum > raw_tot else (raw_tot or fallback_est)
        peak_tok = peak_tok or raw_tot or cum_tot

    u["total_tokens"] = cum_tot
    u["peak_call_tokens"] = peak_tok
    u["attempts"] = attempts
    return u


def write_adversarial_markdown(report_path: str, meta: dict, hunter_chunks, evaluated):
    sev_rank = {"P0-Crash": 0, "P1-Freeze": 1, "P2-Risk": 2}
    survived = sorted(
        [e for e in evaluated if e["skeptic"]["verdict"] in ("SURVIVED_CONFIRMED", "DOWNGRADED")],
        key=lambda x: (sev_rank.get(x["skeptic"].get("final_severity", "P2-Risk"), 9), x["candidate"].get("file", "")),
    )
    hw_test = [e for e in evaluated if e["skeptic"]["verdict"] == "NEEDS_HARDWARE_TEST"]
    falsified = [e for e in evaluated if e["skeptic"]["verdict"] == "FALSIFIED_DISPROVEN"]

    suite_ver = meta.get("suite_version") or AUDIT_SUITE_VERSION
    raw_mode = str(meta.get("mode") or "LIVE-MLX")
    is_preview_mode = raw_mode == "DRY-RUN"

    cached_sk_count = 0
    live_sk_tok_sum = 0
    live_sk_http_calls = 0
    for item in evaluated:
        est_fb = int((item.get("budget") or {}).get("est_total_tokens") or 0)
        u = normalize_skeptic_usage(item.get("usage"), est_fb)
        item["usage"] = u
        if bool(item.get("cache_hit") or u.get("cached")):
            cached_sk_count += 1
        elif not is_preview_mode:
            live_sk_tok_sum += int(u.get("total_tokens") or 0)
            live_sk_http_calls += int(u.get("attempts") or 1)

    total_sk = len(evaluated)
    live_sk_count = max(0, total_sk - cached_sk_count)

    if raw_mode == "LIVE-MLX":
        if len(hunter_chunks) == 0 and (total_sk == 0 or cached_sk_count == total_sk):
            mode_display = "AST-CACHED (100% Cache Hit — 0 LLM Calls, 0 VRAM Changes)"
        elif cached_sk_count > 0:
            mode_display = f"INCREMENTAL LIVE-MLX + AST-CACHE ({live_sk_count} Live / {cached_sk_count} Cached)"
        else:
            mode_display = "LIVE-MLX (100% Live LLM Pass)"
    elif raw_mode.startswith("REPLAY") and total_sk > 0 and cached_sk_count == total_sk:
        mode_display = f"{raw_mode} (from AST-CACHED Verdicts)"
    else:
        mode_display = raw_mode

    cache_summary_line = (
        "- **Cache & Execution Summary:** `0` LLM calls (`DRY-RUN` preview)"
        if is_preview_mode
        else (
            f"- **Cache & Execution Summary:** **{cached_sk_count}/{total_sk} Skeptic Candidates CACHED** "
            f"(`0` LLM tok) · **{live_sk_count}/{total_sk} Skeptic Candidates LIVE** "
            f"(`{live_sk_tok_sum:,}` cumulative tok across `{live_sk_http_calls}` stateless call(s))"
        )
    )

    lines = [
        f"# MultiFX LilyGO T-Display-S3 Audit Report — Mode B: Adversarial Verification ({suite_ver} — Hunter vs. Skeptic)",
        "",
        f"- **Suite Version:** `{suite_ver}` | **Date:** {meta['date']}",
        f"- **Mode:** `{mode_display}` | **Pass Mode:** `{meta['pass_mode']}` | **Seed Source:** `{meta['seed_from']}`",
        f"- **Hunter Model:** `{meta['hunter_model']}` | **Skeptic Model (Fresh Context):** `{meta['skeptic_model']}`",
        f"- **Stateless Budget Cap:** `{meta['target_total_tokens']}` tokens/call (`< {HARD_CONTEXT_CEILING}`)",
        f"- **Repository:** `{meta['repo_root']}` (Rules `{meta['rules_sha']}`, HW Ref `{meta['hw_ref_sha']}`)",
        cache_summary_line,
        f"- **Adversarial Scorecard:** `{len(evaluated)}` Candidates Tested -> "
        f"**{len(survived)} Survived/Confirmed**, **{len(falsified)} Falsified (Disproven)**, **{len(hw_test)} Needs Hardware Test**",
        "",
        "---",
        "",
        "## 1. Surviving Confirmed Live-Crash Bugs (Post-Skeptic)",
        "",
    ]
    if not survived:
        lines.append("- `NONE CONFIRMED`")
    else:
        for item in survived:
            c = item["candidate"]
            s = item["skeptic"]
            u = item.get("usage") or {}
            is_e_cached = bool(item.get("cache_hit") or u.get("cached"))
            fsev = s.get("final_severity") or c.get("claimed_severity") or "P2-Risk"
            loc = f"{c.get('file')}:L{int(c.get('line_start') or 1):04d}-L{int(c.get('line_end') or 1):04d}"
            badge = f"{fsev}" + (f" (downgraded from {c.get('claimed_severity')})" if s["verdict"] == "DOWNGRADED" else "")
            lines.append(
                f"- **[{badge}] {c.get('title')}** | `{loc}` (`{c.get('symbol')}`) | "
                f"{c.get('claimed_trigger')} | {s.get('disproof_or_proof_summary')} | {s.get('final_fix') or c.get('proposed_fix')}"
            )
            att = int(u.get("attempts") or 1)
            cum_t = u.get("total_tokens", item["budget"]["est_total_tokens"])
            pk_t = u.get("peak_call_tokens", cum_t)
            live_tok_str = (
                f"`{cum_t}` (`LIVE`, {att} calls · peak `{pk_t}`/call)"
                if att > 1
                else f"`{cum_t}` (`LIVE`)"
            )
            tok_meta = (
                "**Skeptic Source:** `CACHED (AST-verified, 0 LLM tok)`"
                if is_e_cached
                else f"**Skeptic Tokens:** {live_tok_str}"
            )
            lines.append(
                f"  - **Candidate ID:** `{c.get('candidate_id')}` | **Skeptic Confidence:** `{s.get('confidence')}` | {tok_meta}"
            )

    if hw_test:
        lines.extend(["", "---", "", "## 2. Needs Physical Bench / Hardware Verification", ""])
        for item in hw_test:
            c, s = item["candidate"], item["skeptic"]
            u = item.get("usage") or {}
            c_tag = " *(CACHED)*" if bool(item.get("cache_hit") or u.get("cached")) else ""
            loc = f"{c.get('file')}:L{int(c.get('line_start') or 1):04d}"
            lines.append(f"- **[{c.get('claimed_severity')}] {c.get('title')}** (`{loc}`){c_tag}: {s.get('disproof_or_proof_summary')}")

    lines.extend(["", "---", "", "## 3. Falsified / Disproven Claims (Eliminated False Positives)", ""])
    if not falsified:
        lines.append("- None")
    else:
        for item in falsified:
            c, s = item["candidate"], item["skeptic"]
            u = item.get("usage") or {}
            c_tag = " `[CACHED]`" if bool(item.get("cache_hit") or u.get("cached")) else ""
            loc = f"{c.get('file')}:L{int(c.get('line_start') or 1):04d}"
            lines.append(
                f"- ~~`{c.get('candidate_id')}` [{c.get('claimed_severity')}] {c.get('title')} (`{loc}`)~~{c_tag} -> "
                f"**FALSIFIED** (`{s.get('fp_rule_applied', 'Guard proven')}`): {s.get('disproof_or_proof_summary')}"
            )

    lines.extend([
        "",
        "---",
        "",
        "## 4. Stateless Per-Call Token Budget Telemetry",
        "",
        "| Pass & Call ID | Source | Target | Est. Prompt Tok | Actual Total Tok | Within 14k Cap |",
        "| :--- | :---: | :--- | :---: | :---: | :---: |",
    ])
    for ch in hunter_chunks:
        src_lbl = "`PREVIEW`" if is_preview_mode else "`LIVE`"
        tt = (ch.get("usage") or {}).get("total_tokens", ch["budget"]["est_total_tokens"])
        lines.append(
            f"| `Hunter:{ch['chunk_id']}` | {src_lbl} | `{ch['file']}:{ch['line_start']}-{ch['line_end']}` | "
            f"{ch['budget']['est_prompt_tokens']} | **{tt}** | {'YES' if int(tt) <= SAFE_TOTAL_TOKEN_CAP else 'WARN'} |"
        )
    for item in evaluated:
        c = item["candidate"]
        u = item.get("usage") or {}
        is_e_cached = bool(item.get("cache_hit") or u.get("cached"))
        if is_e_cached:
            lines.append(
                f"| `Skeptic:{c['candidate_id']}` | **CACHED** | `{c.get('file')}:L{c.get('line_start')}` (+{item.get('xref_count', 0)} xref) | "
                f"{item['budget']['est_prompt_tokens']} | **CACHED (0)** | CACHED (Skip LMS) |"
            )
        elif is_preview_mode:
            tt = item["budget"]["est_total_tokens"]
            lines.append(
                f"| `Skeptic:{c['candidate_id']}` | `PREVIEW` | `{c.get('file')}:L{c.get('line_start')}` (+{item.get('xref_count', 0)} xref) | "
                f"{item['budget']['est_prompt_tokens']} | **{tt} (est)** | {'YES' if int(tt) <= SAFE_TOTAL_TOKEN_CAP else 'WARN'} |"
            )
        else:
            cum_tt = int(u.get("total_tokens", item["budget"]["est_total_tokens"]))
            peak_tt = int(u.get("peak_call_tokens", cum_tt))
            att = int(u.get("attempts") or 1)
            tt_disp = f"**{peak_tt}** (`{cum_tt}` cum, {att}x)" if att > 1 else f"**{cum_tt}**"
            lines.append(
                f"| `Skeptic:{c['candidate_id']}` | `LIVE` | `{c.get('file')}:L{c.get('line_start')}` (+{item.get('xref_count', 0)} xref) | "
                f"{item['budget']['est_prompt_tokens']} | {tt_disp} | {'YES' if peak_tt <= SAFE_TOTAL_TOKEN_CAP else 'WARN'} |"
            )

    os.makedirs(os.path.dirname(os.path.abspath(report_path)), exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines).rstrip() + "\n")


def main():
    parser = argparse.ArgumentParser(description="Mode B: Adversarial Hunter/Skeptic Verification for MultiFX ESP32-S3.")
    parser.add_argument("--repo-root", default=DEFAULT_REPO_ROOT, help="Path to MultiFX repository")
    parser.add_argument("--audit-root", default=DEFAULT_AUDIT_ROOT, help="Main MultiFX_audit_logs root directory")
    parser.add_argument("--rules", default="", help="Path to AUDIT_RULES.md")
    parser.add_argument("--hw-ref", default="", help="Path to HARDWARE_REF.md")
    parser.add_argument("--pass-mode", choices=["both", "hunter", "skeptic"], default="both", help="Run both passes, hunter only, or skeptic only")
    parser.add_argument(
        "--seed-from",
        default="none",
        help="Seed candidates from 'none' (run Hunter on code), 'static_triage', 'pipeline', 'aider', or a .json/.md path",
    )
    parser.add_argument("--files", default="", help="Comma-separated relative file paths for Hunter discovery (e.g. src/core/SystemActions.h)")
    parser.add_argument("--candidate-id", default="", help="Run Skeptic on a single candidate ID (e.g. CAND-001)")
    parser.add_argument("--max-candidates", type=int, default=40, help="Max candidates evaluated by Skeptic in one run")
    parser.add_argument("--target-total-tokens", type=int, default=13000, help="Target total token budget per call (~8k-14k, <24k)")
    parser.add_argument("--hunter-max-tokens", type=int, default=1400, help="Max completion tokens per Hunter call")
    parser.add_argument("--skeptic-max-tokens", type=int, default=1100, help="Max completion tokens per Skeptic call")
    parser.add_argument("--hunter-temp", type=float, default=0.15, help="Hunter temperature")
    parser.add_argument("--skeptic-temp", type=float, default=0.05, help="Skeptic temperature (low/deterministic)")
    parser.add_argument("--frequency-penalty", type=float, default=DEFAULT_FREQUENCY_PENALTY, help="Frequency penalty (default: 0.15)")
    parser.add_argument("--timeout", type=int, default=900, help="HTTP SSE timeout per call in seconds")
    parser.add_argument("--api-base", default=DEFAULT_API_BASE, help="LM Studio API base (default: http://127.0.0.1:1235)")
    parser.add_argument("--model", default=DEFAULT_MODEL_ID, help="Default LM Studio model ID for both passes")
    parser.add_argument("--hunter-model", default="", help="Optional override model ID for Hunter pass")
    parser.add_argument("--skeptic-model", default="", help="Optional override model ID for Skeptic pass")
    parser.add_argument("--context-length", type=int, default=HARD_CONTEXT_CEILING, help="Context length for reload hook")
    parser.add_argument("--lms-cli", default=DEFAULT_LMS_CLI, help="Path to lms CLI for --reload-every flushes")
    parser.add_argument("--reload-every", type=int, default=0, help="Proactively reload MLX model every N calls (0=off)")
    parser.add_argument("--dry-run", action="store_true", help="Compute Hunter/Skeptic prompts & token budgets without calling LM Studio")
    parser.add_argument("--fixture", action="store_true", help="Run offline Hunter + Skeptic self-test on built-in synthetic MultiFX fixture")
    parser.add_argument("--no-cache", action="store_true", help="Bypass cross-file AST Skeptic cache and force live LLM calls")
    parser.add_argument("--out-dir", default=DEFAULT_MODE_B_DIR, help="Output directory (default: MultiFX_audit_logs/logs_adversarial)")
    args = parser.parse_args()
    # [ORACLE-ENGINE-HOOK] ModeB-Profile
    if args.no_cache:
        os.environ["MULTIFX_NO_CACHE"] = "1"
    if not args.fixture:
        try:
            import oracle_engine as _oe
            _prof = _oe.load_autotune_profile(args.audit_root)
            if "--target-total-tokens" not in sys.argv:
                args.target_total_tokens = int(_prof.get("mode_b_target_tokens", args.target_total_tokens))
            if "--frequency-penalty" not in sys.argv:
                args.frequency_penalty = float(_prof.get("frequency_penalty", args.frequency_penalty))
        except Exception:
            pass

    tmp_fixture_root = None
    try:
        repo_root = args.repo_root
        if args.fixture:
            tmp_fixture_root = tempfile.mkdtemp(prefix="multifx_mode_b_fixture_")
            repo_root = create_builtin_fixture_repo(tmp_fixture_root)
            print(f"[FIXTURE] Created synthetic MultiFX repo at: {repo_root}", file=sys.stderr)

        docs = load_canonical_docs(repo_root, args.rules, args.hw_ref)
        hunter_sys = "\n\n---\n\n".join(p for p in (docs["rules_text"], docs["hw_ref_text"], HUNTER_SYSTEM_INSTRUCTIONS) if p)
        skeptic_sys = "\n\n---\n\n".join(p for p in (docs["rules_text"], docs["hw_ref_text"], SKEPTIC_SYSTEM_INSTRUCTIONS) if p)

        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = os.path.abspath(args.out_dir)
        run_dir = os.path.join(out_dir, "runs", f"run_{ts}")
        os.makedirs(run_dir, exist_ok=True)
        os.makedirs(os.path.join(out_dir, "lms"), exist_ok=True)
        os.makedirs(os.path.join(out_dir, "memory"), exist_ok=True)

        explicit_files = [x.strip() for x in args.files.split(",") if x.strip()] or None
        hunter_chunks = []
        candidates = []
        calls_since_reload = 0

        if args.fixture:
            hunter_model = "fixture-hunter-14b-mlx"
            skeptic_model = "fixture-skeptic-14b-mlx"
        elif args.dry_run:
            hunter_model = args.hunter_model or args.model or "dry-run"
            skeptic_model = args.skeptic_model or args.model or "dry-run"
        else:
            # [ORACLE-ENGINE-HOOK] ModeB-ModelResolve
            try:
                hunter_model = resolve_lm_studio_model(args.api_base, args.hunter_model or args.model)
                skeptic_model = resolve_lm_studio_model(args.api_base, args.skeptic_model or args.model)
            except Exception:
                hunter_model = args.hunter_model or args.model or DEFAULT_MODEL_ID
                skeptic_model = args.skeptic_model or args.model or DEFAULT_MODEL_ID

        # ----------------------------------------------------------------------
        # PASS 1: Proposer / Hunter (or import seeded candidates)
        # ----------------------------------------------------------------------
        seed_mode = args.seed_from.strip()
        if args.pass_mode == "skeptic" and seed_mode.lower() == "none":
            default_prev = os.path.join(out_dir, "hunter_candidates_latest.json")
            seed_mode = default_prev

        if seed_mode.lower() != "none":
            candidates = load_seeded_candidates(seed_mode, args.audit_root)
            print(f"[PASS 1] Imported {len(candidates)} candidate(s) from '{seed_mode}'.", file=sys.stderr)
        else:
            hunter_chunks = build_hunter_chunks(
                repo_root,
                hunter_sys,
                explicit_files=explicit_files,
                max_completion_tokens=args.hunter_max_tokens,
                target_total_tokens=args.target_total_tokens,
            )
            print(f"[PASS 1] Built {len(hunter_chunks)} stateless Hunter slice(s) (each capped <= {args.target_total_tokens} tok).", file=sys.stderr)

            if args.fixture:
                candidates = simulate_fixture_hunter(hunter_chunks)
            elif not args.dry_run:
                cand_idx = 1
                for ch in hunter_chunks:
                    if args.reload_every > 0 and calls_since_reload >= args.reload_every:
                        flush_mlx_model(args.lms_cli, hunter_model, args.context_length, f"proactive Hunter after {calls_since_reload} calls")
                        calls_since_reload = 0

                    attempt = 1
                    while True:
                        try:
                            raw_resp, usage, elapsed_ms, _ = stateless_mlx_chat(
                                args.api_base,
                                hunter_model,
                                hunter_sys,
                                ch["user_prompt"],
                                temperature=args.hunter_temp,
                                max_tokens=args.hunter_max_tokens,
                                timeout_sec=args.timeout,
                                call_label=f"ModeB:Hunter:{ch['chunk_id']}",
                                target_total_cap=args.target_total_tokens,
                                frequency_penalty=args.frequency_penalty,
                            )
                            parsed = extract_json_payload(raw_resp)
                            found = parsed.get("candidates", parsed if isinstance(parsed, list) else [])
                            break
                        except Exception as exc:
                            if attempt < 2 and ("EMPTY_STREAM" in str(exc) or "STREAM_ERROR" in str(exc) or "JSON" in str(exc)):
                                flush_mlx_model(args.lms_cli, hunter_model, args.context_length, f"retry {ch['chunk_id']}")
                                calls_since_reload = 0
                                attempt += 1
                                continue
                            raise

                    ch["usage"] = usage
                    calls_since_reload += 1
                    for item in found:
                        if not isinstance(item, dict) or not item.get("title"):
                            continue
                        item["candidate_id"] = f"CAND-{cand_idx:03d}"
                        item["file"] = item.get("file") or ch["file"]
                        cand_idx += 1
                        candidates.append(item)

                    with open(os.path.join(run_dir, f"{ch['chunk_id']}.json"), "w", encoding="utf-8") as f:
                        json.dump({"chunk": ch["chunk_id"], "file": ch["file"], "usage": usage, "candidates": found, "raw": raw_resp}, f, indent=2)
                    time.sleep(1.5)

        hunter_doc = {
            "suite_version": AUDIT_SUITE_VERSION,
            "timestamp": ts,
            "hunter_model": hunter_model,
            "seed_from": seed_mode,
            "total_candidates": len(candidates),
            "candidates": candidates,
        }
        for p in (os.path.join(run_dir, "hunter_candidates.json"), os.path.join(out_dir, "hunter_candidates_latest.json")):
            with open(p, "w", encoding="utf-8") as f:
                json.dump(hunter_doc, f, indent=2)

        if args.pass_mode == "hunter":
            print(f"[OK] Hunter pass complete ({len(candidates)} candidates): {os.path.join(out_dir, 'hunter_candidates_latest.json')}")
            return

        # ----------------------------------------------------------------------
        # PASS 2: Verifier / Skeptic (Isolated Fresh Context per Candidate)
        # ----------------------------------------------------------------------
        selected_cands = [
            c for c in candidates
            if (not args.candidate_id or c.get("candidate_id") == args.candidate_id)
        ][:args.max_candidates]

        repo_idx = RepoTruthIndex(repo_root)
        evaluated = []
        for c in selected_cands:
            cid = c["candidate_id"]
            u_prompt, bgt, xref_cnt = build_skeptic_prompt_for_candidate(
                repo_root,
                skeptic_sys,
                c,
                max_completion_tokens=args.skeptic_max_tokens,
                target_total_tokens=args.target_total_tokens,
            )
            if args.dry_run:
                evaluated.append({
                    "candidate": c,
                    "budget": bgt,
                    "xref_count": xref_cnt,
                    "skeptic": {
                        "verdict": "NEEDS_HARDWARE_TEST",
                        "final_severity": c.get("claimed_severity", "P2-Risk"),
                        "confidence": "DRY-RUN",
                        "fp_rule_applied": "NONE",
                        "disproof_or_proof_summary": "Dry-run budget check passed (no LLM call executed).",
                        "counter_evidence_lines": [],
                        "final_fix": c.get("proposed_fix", ""),
                    },
                })
                continue

            # [ORACLE-ENGINE-HOOK] ModeB-ASTCache
            _is_cached_sk = False
            _cached_c, _cached_sv, _cached_raw = None, None, None
            if not args.fixture and not args.no_cache:
                try:
                    import oracle_engine as _oe
                    _cached_c, _cached_sv, _cached_raw = _oe.try_resolve_mode_b_skeptic_from_cache(
                        c, u_prompt, docs, repo_idx, skeptic_model, args.audit_root, verify_and_finalize_skeptic_verdict
                    )
                except Exception:
                    _cached_sv = None
            if args.fixture:
                s_verdict, raw_resp, usage, elapsed_ms = simulate_fixture_skeptic(c, bgt)
            elif _cached_sv is not None:
                c, s_verdict, raw_resp = _cached_c, _cached_sv, _cached_raw
                usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cached": True}
                elapsed_ms = 0
                _is_cached_sk = True
                print(f"[AST-CACHE HIT] Skeptic {cid} ({c.get('file')}): reused verified cross-file verdict ({s_verdict.get('verdict')})", file=sys.stderr)
            else:
                if args.reload_every > 0 and calls_since_reload >= args.reload_every:
                    flush_mlx_model(args.lms_cli, skeptic_model, args.context_length, f"proactive Skeptic after {calls_since_reload} calls")
                    calls_since_reload = 0

                attempt = 1
                while True:
                    try:
                        raw_resp, usage, elapsed_ms, _ = stateless_mlx_chat(
                            args.api_base,
                            skeptic_model,
                            skeptic_sys,
                            u_prompt,
                            temperature=args.skeptic_temp,
                            max_tokens=args.skeptic_max_tokens,
                            timeout_sec=args.timeout,
                            call_label=f"ModeB:Skeptic:{cid}",
                            target_total_cap=args.target_total_tokens,
                            frequency_penalty=args.frequency_penalty,
                            response_format=SKEPTIC_JSON_SCHEMA,
                        )
                        s_verdict = extract_json_payload(raw_resp)
                        mismatch_note = check_skeptic_domain_mismatch(c, s_verdict, repo_idx=repo_idx)
                        if mismatch_note:
                            print(f"[GUARD] Skeptic {cid} triggered domain-mismatch retry: {mismatch_note[:110]}...", file=sys.stderr)
                            raw_resp2, usage2, ms2, _ = stateless_mlx_chat(
                                args.api_base,
                                skeptic_model,
                                skeptic_sys,
                                u_prompt + f"\n\n## CRITICAL SKEPTIC AUDIT CORRECTION\n{mismatch_note}",
                                temperature=args.skeptic_temp,
                                max_tokens=args.skeptic_max_tokens,
                                timeout_sec=args.timeout,
                                call_label=f"ModeB:SkepticRetry:{cid}",
                                target_total_cap=args.target_total_tokens,
                                frequency_penalty=args.frequency_penalty,
                                response_format=SKEPTIC_JSON_SCHEMA,
                            )
                            raw_resp = raw_resp2
                            elapsed_ms += ms2
                            t1 = int(usage.get("total_tokens") or ((usage.get("prompt_tokens") or 0) + (usage.get("completion_tokens") or 0)))
                            t2 = int(usage2.get("total_tokens") or ((usage2.get("prompt_tokens") or 0) + (usage2.get("completion_tokens") or 0)))
                            p_sum = int(usage.get("prompt_tokens") or 0) + int(usage2.get("prompt_tokens") or 0)
                            c_sum = int(usage.get("completion_tokens") or 0) + int(usage2.get("completion_tokens") or 0)
                            usage = {
                                "prompt_tokens": p_sum,
                                "completion_tokens": c_sum,
                                "total_tokens": (t1 + t2) if (t1 and t2) else (p_sum + c_sum),
                                "peak_call_tokens": max(t1, t2),
                                "attempts": 2,
                            }
                            s_verdict = extract_json_payload(raw_resp2)
                            calls_since_reload += 1
                            mismatch_after = check_skeptic_domain_mismatch(c, s_verdict, repo_idx=repo_idx)
                            if mismatch_after:
                                is_pwr15 = ("digitalwrite(15, low)" in str(c.get("evidence_quote", "")).lower())
                                s_verdict["verdict"] = "SURVIVED_CONFIRMED" if is_pwr15 else "NEEDS_HARDWARE_TEST"
                                s_verdict["final_severity"] = c.get("claimed_severity") or "P2-Risk"
                                s_verdict["fp_rule_applied"] = "NONE (domain-mismatched disproof rejected)"
                                s_verdict["disproof_or_proof_summary"] = (
                                    f"[GUARD-REJECTED MISMATCHED DISPROOF] {s_verdict.get('disproof_or_proof_summary', '')}"
                                ).strip()
                                s_verdict["final_fix"] = c.get("proposed_fix") or "Verify domain-specific bounds/timeout/rail guard."
                        break
                    except Exception as exc:
                        if attempt < 2 and ("EMPTY_STREAM" in str(exc) or "STREAM_ERROR" in str(exc) or "JSON" in str(exc)):
                            flush_mlx_model(args.lms_cli, skeptic_model, args.context_length, f"retry Skeptic {cid}")
                            calls_since_reload = 0
                            attempt += 1
                            continue
                        raise
                calls_since_reload += 1
                time.sleep(1.5)

            # [ORACLE-ENGINE-HOOK] ModeB-ASTRecord
            if not args.fixture and not _is_cached_sk:
                _raw_sv_copy = dict(s_verdict)
                c, s_verdict = verify_and_finalize_skeptic_verdict(c, s_verdict, repo_idx)
                if not args.no_cache:
                    try:
                        import oracle_engine as _oe
                        _oe.record_mode_b_skeptic_to_cache(c, u_prompt, _raw_sv_copy, docs, skeptic_model, args.audit_root)
                    except Exception:
                        pass
            rec = {
                "suite_version": AUDIT_SUITE_VERSION,
                "candidate": c,
                "cache_hit": _is_cached_sk,
                "budget": bgt,
                "xref_count": xref_cnt,
                "usage": normalize_skeptic_usage(usage, bgt["est_total_tokens"]),
                "duration_ms": elapsed_ms,
                "skeptic": s_verdict,
            }
            evaluated.append(rec)
            with open(os.path.join(run_dir, f"skeptic_{cid}.json"), "w", encoding="utf-8") as f:
                json.dump({**rec, "raw_response": raw_resp}, f, indent=2)

        verdicts_doc = {
            "suite_version": AUDIT_SUITE_VERSION,
            "timestamp": ts,
            "mode": "adversarial",
            "hunter_model": hunter_model,
            "skeptic_model": skeptic_model,
            "seed_from": seed_mode,
            "total_evaluated": len(evaluated),
            "results": evaluated,
        }
        v_run = os.path.join(run_dir, "skeptic_verdicts.json")
        v_latest = os.path.join(out_dir, "skeptic_verdicts_latest.json")
        for p in (v_run, v_latest):
            with open(p, "w", encoding="utf-8") as f:
                json.dump(verdicts_doc, f, indent=2)

        # SARIF 2.1.0 includes ONLY findings that survived Skeptic falsification
        sarif_items = []
        for item in evaluated:
            c, s = item["candidate"], item["skeptic"]
            if s.get("verdict") in ("SURVIVED_CONFIRMED", "DOWNGRADED"):
                sarif_items.append({
                    "rule_id": c.get("rule_id") or "MFX-ADV-SURVIVED",
                    "severity": s.get("final_severity") or c.get("claimed_severity") or "P2-Risk",
                    "verdict": s.get("verdict"),
                    "title": c.get("title"),
                    "file": c.get("file"),
                    "line_start": c.get("line_start"),
                    "line_end": c.get("line_end"),
                    "symbol": c.get("symbol"),
                    "evidence_quote": c.get("evidence_quote"),
                    "trigger": c.get("claimed_trigger"),
                    "mechanism": s.get("disproof_or_proof_summary"),
                    "fix": s.get("final_fix") or c.get("proposed_fix"),
                })
        sarif_run = os.path.join(out_dir, f"adversarial_findings_{ts}.sarif.json")
        sarif_latest = os.path.join(out_dir, "adversarial_findings_latest.sarif.json")
        write_sarif_report(sarif_run, "MultiFX-ModeB-AdversarialVerifier", [], sarif_items)
        shutil.copy2(sarif_run, sarif_latest)

        md_run = os.path.join(out_dir, f"adversarial_report_{ts}.md")
        md_latest = os.path.join(out_dir, "adversarial_report_latest.md")
        write_adversarial_markdown(
            md_run,
            {
                "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "mode": "FIXTURE" if args.fixture else ("DRY-RUN" if args.dry_run else "LIVE-MLX"),
                "pass_mode": args.pass_mode,
                "seed_from": seed_mode,
                "hunter_model": hunter_model,
                "skeptic_model": skeptic_model,
                "target_total_tokens": args.target_total_tokens,
                "repo_root": repo_root,
                "rules_sha": docs["rules_sha"],
                "hw_ref_sha": docs["hw_ref_sha"],
            },
            hunter_chunks,
            evaluated,
        )
        shutil.copy2(md_run, md_latest)

        print(f"[OK] Mode B Hunter JSON:   {os.path.join(out_dir, 'hunter_candidates_latest.json')}")
        print(f"[OK] Mode B Skeptic JSON:  {v_latest}")
        print(f"[OK] Mode B SARIF 2.1.0:   {sarif_latest}")
        print(f"[OK] Mode B Markdown:      {md_latest}")
    finally:
        if tmp_fixture_root:
            shutil.rmtree(tmp_fixture_root, ignore_errors=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        msg = str(exc)
        print(f"[ERROR] {msg}", file=sys.stderr)
        if "EMPTY_STREAM" in msg or "STREAM_ERROR" in msg:
            sys.exit(2)
        sys.exit(1)
