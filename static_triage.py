#!/usr/bin/env python3
"""
Mode A: Static-Analysis-Seeded Triage for MultiFX (LilyGO T-Display-S3).

Architecture:
  Phase 1 (Deterministic Static / Preprocessor / Function-AST Slicing — 0 LLM tokens):
    - Masks out `#ifdef TARGET_BANANA` and `#if 0` blocks while preserving exact 1-based line numbers.
    - Runs optional `semgrep` (`semgrep_esp32s3.yml`) + `rg` (`ripgrep`) / Python regex rules from
      `static_audit_rules.json` across `TARGET_LILYGO` files.
    - Deduplicates hits by `(enclosing_function, rule_id)`, extracts brace-balanced C++ function
      slices (`L0001:` numbered) + optional `codebase-memory-mcp` caller/callee headers, and packs
      slices into stateless Triage Batches targeting ~8.5k-13.2k total tokens (strictly < 24k).
    - Writes `logs_static_triage/static_seeds_latest.json`.

  Phase 2 (Stateless Bounded LLM Triage Pass over Small Slices):
    - Sends each batch as an isolated 2-message `[system, user]` SSE call to LM Studio (`port 1235`).
    - Classifies every seed as `CONFIRMED`, `FALSE_POSITIVE` (citing FP-01..FP-06 or guard lines),
      or `NEEDS_CROSS_FILE_CHECK`.
    - Writes JSON (`triage_results_latest.json`), SARIF 2.1.0 (`triage_findings_latest.sarif.json`),
      and Markdown (`triage_report_latest.md`) inside `logs_static_triage/`.
"""
import argparse
import datetime
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

from audit_source_verifier import (
    GENERIC_SCHEMA_ECHO_RE,
    RepoTruthIndex,
    derive_concrete_trigger,
    normalize_false_positive_rationale,
    strip_cpp_comments,
    verify_finding_against_repo,
)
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
    SCRIPT_DIR,
    create_builtin_fixture_repo,
    enforce_token_budget,
    estimate_tokens,
    extract_enclosing_cpp_slice,
    extract_json_payload,
    flush_mlx_model,
    format_numbered_slice,
    iter_target_lilygo_files,
    load_canonical_docs,
    lookup_mcp_call_context,
    mask_inactive_preprocessor_lines,
    rel_repo_path,
    resolve_lm_studio_model,
    stateless_mlx_chat,
    write_sarif_report,
)

DEFAULT_RULES_CONFIG = os.path.join(SCRIPT_DIR, "static_audit_rules.json")
DEFAULT_SEMGREP_CONFIG = os.path.join(SCRIPT_DIR, "semgrep_esp32s3.yml")
DEFAULT_MODE_A_DIR = os.path.join(DEFAULT_AUDIT_ROOT, "logs_static_triage")

def _decision_item_json_schema(include_seed_id: bool = False) -> dict:
    req = [
        "verdict", "severity", "title",
        "fp_exemption", "evidence_quote", "trigger",
        "mechanism", "fix", "cross_file_targets",
    ]
    props = {
        "verdict": {"type": "string", "enum": ["CONFIRMED", "FALSE_POSITIVE", "NEEDS_CROSS_FILE_CHECK"]},
        "severity": {"type": "string", "enum": ["P0-Crash", "P1-Freeze", "P2-Risk", "NONE"]},
        "title": {"type": "string"},
        "fp_exemption": {"type": "string"},
        "evidence_quote": {"type": "string"},
        "trigger": {"type": "string"},
        "mechanism": {"type": "string"},
        "fix": {"type": "string"},
        "cross_file_targets": {"type": "array", "items": {"type": "string"}},
    }
    if include_seed_id:
        req = ["seed_id"] + req
        props = {"seed_id": {"type": "string"}, **props}
    return {
        "type": "object",
        "additionalProperties": False,
        "required": req,
        "properties": props,
    }


def build_triage_json_schema(seed_ids=None) -> dict:
    """
    Builds a dynamic per-batch strict JSON Schema keying `decisions` by every
    exact `seed_id` in the batch (`"required": ["SEED-052", "SEED-053", ...]`).
    Makes multi-seed omission and duplicate seed_ids grammatically impossible
    under LM Studio / MLX / Outlines constrained decoding.
    """
    sids = [str(s).strip().upper() for s in (seed_ids or []) if str(s).strip()]
    if not sids:
        decisions_prop = {"type": "array", "items": _decision_item_json_schema(include_seed_id=True)}
    else:
        item_s = _decision_item_json_schema(include_seed_id=False)
        decisions_prop = {
            "type": "object",
            "additionalProperties": False,
            "required": sids,
            "properties": {sid: item_s for sid in sids},
        }
    return {
        "type": "json_schema",
        "json_schema": {
            "name": "multifx_static_triage_batch",
            "strict": True,
            "schema": {
                "type": "object",
                "additionalProperties": False,
                "required": ["decisions"],
                "properties": {"decisions": decisions_prop},
            },
        },
    }


TRIAGE_JSON_SCHEMA = build_triage_json_schema()


def normalize_parsed_triage_decisions(parsed, expected_seed_ids=None) -> list:
    """
    Accepts BOTH v15 seed-keyed object `{"decisions": {"SEED-001": {...}, ...}}`
    AND legacy v13/v14 array `{"decisions": [{"seed_id": "SEED-001", ...}]}`.
    """
    raw = parsed.get("decisions", parsed) if isinstance(parsed, dict) else parsed
    if isinstance(raw, dict):
        ordered = []
        seen = set()
        upper_map = {str(k).strip().upper(): v for k, v in raw.items() if isinstance(v, dict)}
        for sid in (expected_seed_ids or []):
            su = str(sid).strip().upper()
            if su in upper_map and su not in seen:
                item = dict(upper_map[su])
                item["seed_id"] = su
                ordered.append(item)
                seen.add(su)
        for su, v in upper_map.items():
            if su not in seen:
                item = dict(v)
                item["seed_id"] = su
                ordered.append(item)
        return ordered
    if isinstance(raw, list):
        return [dict(x) for x in raw if isinstance(x, dict)]
    return []


TRIAGE_OUTPUT_INSTRUCTIONS = """MODE A — STATIC-ANALYSIS-SEEDED TRIAGE (STRICT STATELESS JSON OUTPUT):
Triage EVERY listed `seed_id` in the provided `L0001:`-numbered C++ function slices using `AUDIT_RULES.md` (**FP-01..FP-06**) and `HARDWARE_REF.md`:
- `FALSE_POSITIVE`: allocation IS null-checked (or halts at boot per FP-05), buffers ARE >=16-byte aligned (FP-06), `digitalWrite(15, HIGH)` is boot/wake latching, `FirmwareManager` OTA runs only in `setup()`, or synchronization/parking/bounds-clamping already prevents the defect. When `verdict` is `FALSE_POSITIVE`, you MUST set `"severity": "NONE"`, `"fix": "NONE"`, `"fp_exemption"` to the concise rule ID (`"FP-01"`..`"FP-06"`), and `"mechanism"` to a 1-sentence proof citing the exact guard in the slice.
- `CONFIRMED`: the slice proves an unguarded nullptr dereference, schematic rail bug (`digitalWrite(15, LOW)` in `turnScreenOff()` without `GPIO 38`), or real crash/deadlock in `TARGET_LILYGO`. Set `"fix"` to a concrete 1-line C++ statement.
- `NEEDS_CROSS_FILE_CHECK`: safety depends on an unseen caller/callee in another file (set `"fix": "NONE"`).
Keep `"evidence_quote"` to 1-2 lines max (<= 180 chars). Return ONLY valid JSON with `"decisions"` containing one entry for EVERY `seed_id` in the batch."""


def load_static_rules(config_path: str, only_rules=None):
    with open(config_path, "r", encoding="utf-8") as f:
        doc = json.load(f)
    rules = doc.get("rules", [])
    if only_rules:
        wanted = {r.strip().upper() for r in only_rules if r.strip()}
        rules = [r for r in rules if r["id"].upper() in wanted]
    return rules


def run_optional_semgrep(repo_root: str, semgrep_cfg: str, target_files):
    """Runs `semgrep --json` if installed on macOS; returns list of `(rule_id, rel_file, line_no)`."""
    semgrep_bin = shutil.which("semgrep")
    if not semgrep_bin or not os.path.isfile(semgrep_cfg):
        return [], False
    cmd = [semgrep_bin, "--config", semgrep_cfg, "--json", "--quiet"] + [
        os.path.join(repo_root, f) for f in target_files
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60, check=False)
        if not proc.stdout.strip():
            return [], True
        data = json.loads(proc.stdout)
        hits = []
        for item in data.get("results", []):
            rid = str(item.get("check_id") or "").split(".")[-1]
            rel = rel_repo_path(item.get("path", ""), repo_root)
            ln = int((item.get("start") or {}).get("line") or 1)
            hits.append((rid, rel, ln))
        return hits, True
    except Exception:
        return [], False


def scan_and_slice_repository(
    repo_root: str,
    rules,
    scanner_mode: str = "auto",
    semgrep_cfg: str = DEFAULT_SEMGREP_CONFIG,
    explicit_files=None,
    context_pad: int = 18,
    max_slice_lines: int = 85,
    use_mcp: bool = False,
):
    """
    Phase 1: Deterministic scan across active `TARGET_LILYGO` lines + enclosing C++ function slicing.
    Deduplicates multiple hits of the same rule inside the same enclosing function slice.
    """
    target_files = iter_target_lilygo_files(repo_root, explicit_files=explicit_files)
    print(f"[PHASE 1] Scanning {len(target_files)} active TARGET_LILYGO file(s) across {len(rules)} static rule(s)...", file=sys.stderr, flush=True)
    rule_map = {r["id"]: r for r in rules}
    rg_bin = shutil.which("rg") if scanner_mode in ("auto", "rg") else None

    file_cache = {}
    masked_cache = {}
    for rel in target_files:
        full = os.path.join(repo_root, rel)
        raw_lines = open(full, "r", encoding="utf-8", errors="replace").read().splitlines()
        file_cache[rel] = raw_lines
        masked_cache[rel] = mask_inactive_preprocessor_lines(raw_lines)

    raw_hits = []  # (rule_id, rel_file, line_no)

    if scanner_mode in ("auto", "semgrep"):
        sg_hits, sg_ran = run_optional_semgrep(repo_root, semgrep_cfg, target_files)
        for rid, rel, ln in sg_hits:
            if rid in rule_map and rel in masked_cache:
                if 1 <= ln <= len(masked_cache[rel]) and masked_cache[rel][ln - 1][0]:
                    raw_hits.append((rid, rel, ln))
        if scanner_mode == "semgrep" and not sg_ran:
            raise RuntimeError("Scanner 'semgrep' requested, but `semgrep` binary was not found in PATH.")

    # Always run deterministic regex rules (via ripgrep pre-filter or direct masked scan)
    for r in rules:
        rid = r["id"]
        pat = re.compile(r["regex"])
        fglob = r.get("file_glob", "*")

        candidate_rels = [
            rel for rel in target_files
            if fnmatch.fnmatch(rel, fglob) or (fglob == "src/**" and rel.startswith("src/"))
        ]
        if not candidate_rels:
            continue

        # Optional ripgrep fast pre-filter when scanning large trees
        if rg_bin and len(candidate_rels) > 8:
            try:
                proc = subprocess.run(
                    [rg_bin, "-l", "-e", r["regex"]] + [os.path.join(repo_root, x) for x in candidate_rels],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if proc.returncode in (0, 1):
                    matched_set = {rel_repo_path(p.strip(), repo_root) for p in proc.stdout.splitlines() if p.strip()}
                    candidate_rels = [x for x in candidate_rels if x in matched_set]
            except Exception:
                pass

        for rel in candidate_rels:
            for ln_idx, (is_active, text) in enumerate(masked_cache[rel], 1):
                if not is_active:
                    continue
                stripped = text.strip()
                if stripped.startswith("//") or stripped.startswith("*"):
                    continue
                code_only = strip_cpp_comments(text).strip()
                if not code_only:
                    continue
                if pat.search(code_only):
                    raw_hits.append((rid, rel, ln_idx))

    # Deduplicate & group hits sharing the same `(rel_file, slice_start, slice_end)`
    slice_groups = {}  # key: (rel, s_ln, e_ln, symbol) -> dict
    for rid, rel, ln_no in sorted(set(raw_hits), key=lambda x: (x[1], x[2], x[0])):
        lines = file_cache[rel]
        s_ln, e_ln, symbol = extract_enclosing_cpp_slice(
            lines, ln_no, context_pad=context_pad, max_slice_lines=max_slice_lines
        )
        if len(lines) <= 120:
            s_ln, e_ln = 1, len(lines)
        elif rid == "MFX-ALLOC-001":
            e_ln = min(len(lines), max(e_ln, ln_no + 25))
        # Merge overlapping slices within the same symbol/file
        merged_key = None
        for existing_key in list(slice_groups.keys()):
            e_rel, e_s, e_e, e_sym = existing_key
            if e_rel == rel and e_sym == symbol and abs(e_s - s_ln) <= 10 and abs(e_e - e_ln) <= 10:
                merged_key = existing_key
                break

        key = merged_key or (rel, s_ln, e_ln, symbol)
        if key not in slice_groups:
            mcp_note = lookup_mcp_call_context(symbol) if use_mcp else ""
            numbered = format_numbered_slice(rel, lines, key[1], key[2], note=f"symbol={symbol}" + (f" | {mcp_note}" if mcp_note else ""))
            slice_groups[key] = {
                "file": rel,
                "line_start": key[1],
                "line_end": key[2],
                "symbol": symbol,
                "mcp_context": mcp_note,
                "slice_text": numbered,
                "rule_hits": {},  # rid -> [line_nos]
            }
        slice_groups[key]["rule_hits"].setdefault(rid, [])
        if ln_no not in slice_groups[key]["rule_hits"][rid]:
            slice_groups[key]["rule_hits"][rid].append(ln_no)

    # Flatten into deterministic `SEED-NNN` items referencing slice_id
    seeds = []
    slices = []
    seed_counter = 1
    for sl_idx, key in enumerate(sorted(slice_groups.keys()), 1):
        grp = slice_groups[key]
        slice_id = f"SLICE-{sl_idx:03d}"
        slice_seed_ids = []
        for rid, hit_lines in sorted(grp["rule_hits"].items()):
            rmeta = rule_map[rid]
            sid = f"SEED-{seed_counter:03d}"
            seed_counter += 1
            slice_seed_ids.append(sid)
            seeds.append({
                "seed_id": sid,
                "slice_id": slice_id,
                "rule_id": rid,
                "rule_title": rmeta["title"],
                "default_severity": rmeta["default_severity"],
                "fp_ref": rmeta.get("fp_ref", ""),
                "rule_description": rmeta["description"],
                "file": grp["file"],
                "symbol": grp["symbol"],
                "hit_lines": hit_lines,
                "slice_line_start": grp["line_start"],
                "slice_line_end": grp["line_end"],
                "hit_preview": file_cache[grp["file"]][hit_lines[0] - 1].strip()[:140],
            })
        slices.append({
            "slice_id": slice_id,
            "file": grp["file"],
            "symbol": grp["symbol"],
            "line_start": grp["line_start"],
            "line_end": grp["line_end"],
            "seed_ids": slice_seed_ids,
            "slice_chars": len(grp["slice_text"]),
            "slice_est_tokens": estimate_tokens(grp["slice_text"]),
            "slice_text": grp["slice_text"],
        })

    return {
        "files_scanned": len(target_files),
        "scanner_tools": {
            "semgrep_available": bool(shutil.which("semgrep")),
            "ripgrep_available": bool(shutil.which("rg")),
            "mcp_available": os.path.isfile("/Users/jose/.local/bin/codebase-memory-mcp"),
        },
        "total_seeds": len(seeds),
        "total_slices": len(slices),
        "seeds": seeds,
        "slices": slices,
    }


def build_triage_batches(
    system_prompt: str,
    scan_data: dict,
    max_completion_tokens: int = 1400,
    target_total_tokens: int = 13200,
    max_seeds_per_batch: int = 3,
    single_file_batches: bool = True,
):
    """
    Packs slices & their seeds into stateless LLM batches so EVERY batch lands strictly
    within ~8k-13.5k total tokens (system + user + max_completion_tokens <= target_total_tokens < 24k).
    """
    seed_by_id = {s["seed_id"]: s for s in scan_data["seeds"]}
    sys_tokens = estimate_tokens(system_prompt) + 30
    max_user_tokens = max(1800, target_total_tokens - sys_tokens - max_completion_tokens)

    batches = []
    cur_slices = []
    cur_seeds = []

    def render_user_prompt(b_id: str, sl_list, sd_list) -> str:
        rules_used = {}
        for sd in sd_list:
            rules_used[sd["rule_id"]] = (sd["rule_title"], sd["fp_ref"], sd["rule_description"])
        rule_block = "\n".join(
            f"- **{rid}** ({title} | Boundary Rule: `{fpref}` — exempt ONLY if safe column holds; CONFIRM if failure column holds): {desc}"
            for rid, (title, fpref, desc) in sorted(rules_used.items())
        )
        seed_block = "\n".join(
            f"- `{sd['seed_id']}` | Rule `{sd['rule_id']}` | `{sd['file']}` (`{sd['symbol']}`) "
            f"hit line(s) {', '.join(f'L{x:04d}' for x in sd['hit_lines'])} in `{sd['slice_id']}`"
            for sd in sd_list
        )
        code_block = "\n\n".join(
            f"### {sl['slice_id']} (Seeds: {', '.join(sl['seed_ids'])})\n{sl['slice_text']}"
            for sl in sl_list
        )
        req_keys = ", ".join(f'"{sd["seed_id"]}"' for sd in sd_list)
        return (
            f"TRIAGE BATCH: {b_id}\n"
            f"Evaluate ALL {len(sd_list)} seed(s) below ({req_keys}) and populate every required key inside `decisions` (set `fix` and `severity` to `NONE` whenever `verdict` is `FALSE_POSITIVE`).\n\n"
            f"## Matched Static Rules\n{rule_block}\n\n"
            f"## Seeds to Triage\n{seed_block}\n\n"
            f"## Code Slices (`TARGET_LILYGO` Active Code)\n{code_block}"
        )

    for sl in scan_data["slices"]:
        sl_seeds = [seed_by_id[sid] for sid in sl["seed_ids"]]
        cand_slices = cur_slices + [sl]
        cand_seeds = cur_seeds + sl_seeds
        cand_prompt = render_user_prompt("BATCH-TMP", cand_slices, cand_seeds)
        cand_usr_tok = estimate_tokens(cand_prompt)

        crosses_file = single_file_batches and cur_slices and (sl["file"] != cur_slices[-1]["file"])
        heavy_multi_slice = (len(cand_slices) > 2 and cand_usr_tok > 3600)
        if cur_slices and (crosses_file or heavy_multi_slice or cand_usr_tok > max_user_tokens or len(cand_seeds) > max_seeds_per_batch):
            b_id = f"batch_{len(batches) + 1:03d}"
            u_prompt = render_user_prompt(b_id, cur_slices, cur_seeds)
            bgt = enforce_token_budget(system_prompt, u_prompt, max_completion_tokens, target_total_cap=SAFE_TOTAL_TOKEN_CAP)
            batches.append({
                "batch_id": b_id,
                "seed_ids": [s["seed_id"] for s in cur_seeds],
                "slice_ids": [x["slice_id"] for x in cur_slices],
                "files": sorted({x["file"] for x in cur_slices}),
                "budget": bgt,
                "user_prompt": u_prompt,
                "seeds": cur_seeds,
            })
            cur_slices = [sl]
            cur_seeds = sl_seeds
        else:
            cur_slices = cand_slices
            cur_seeds = cand_seeds

    if cur_slices:
        b_id = f"batch_{len(batches) + 1:03d}"
        u_prompt = render_user_prompt(b_id, cur_slices, cur_seeds)
        bgt = enforce_token_budget(system_prompt, u_prompt, max_completion_tokens, target_total_cap=SAFE_TOTAL_TOKEN_CAP)
        batches.append({
            "batch_id": b_id,
            "seed_ids": [s["seed_id"] for s in cur_seeds],
            "slice_ids": [x["slice_id"] for x in cur_slices],
            "files": sorted({x["file"] for x in cur_slices}),
            "budget": bgt,
            "user_prompt": u_prompt,
            "seeds": cur_seeds,
        })

    return batches


def simulate_fixture_triage(batch: dict):
    """Deterministic offline response generator used ONLY in `--fixture` self-test mode."""
    decisions = []
    for sd in batch["seeds"]:
        prev = sd["hit_preview"]
        if sd["rule_id"] == "MFX-PWR-001" and "LOW" in prev:
            decisions.append({
                "seed_id": sd["seed_id"],
                "rule_id": sd["rule_id"],
                "verdict": "CONFIRMED",
                "severity": "P2-Risk",
                "title": "turnScreenOff() drives GPIO 15 (PWR_EN) LOW instead of GPIO 38 (ESP_LCD_BLK)",
                "file": sd["file"],
                "line_start": sd["hit_lines"][0],
                "line_end": sd["hit_lines"][-1],
                "symbol": sd["symbol"],
                "fp_exemption": "NONE (violates FP-01 right-hand failure condition)",
                "evidence_quote": prev,
                "trigger": "2-minute standby timeout while powered via USB-C VBUS or battery",
                "mechanism": "Diode D1 holds Q1 ON under USB VBUS so backlight stays lit; on battery cuts V3V & BAT_ADC",
                "fix": "Drive GPIO 38 (TFT_BL / ESP_LCD_BLK) LOW for screen blanking instead of cutting GPIO 15 on USB.",
                "cross_file_targets": ["DisplayManager.h"],
            })
        elif sd["rule_id"] == "MFX-ALLOC-001" and "LUTManager" in sd["file"]:
            decisions.append({
                "seed_id": sd["seed_id"],
                "rule_id": sd["rule_id"],
                "verdict": "CONFIRMED",
                "severity": "P0-Crash",
                "title": "Unchecked nullptr from heap_caps_aligned_alloc dereferenced in generateStaticTables()",
                "file": sd["file"],
                "line_start": sd["hit_lines"][0],
                "line_end": sd["slice_line_end"],
                "symbol": sd["symbol"],
                "fp_exemption": "NONE (violates FP-05 unchecked nullptr rule)",
                "evidence_quote": prev,
                "trigger": "Boot with fragmented internal 8-bit SRAM",
                "mechanism": "StoreProhibited panic writing hannLUT[i] when hannLUT == nullptr",
                "fix": "Add `if (!hannLUT) { while (1) vTaskDelay(100); }` before writing static tables.",
                "cross_file_targets": ["SystemBootloader.h"],
            })
        else:
            decisions.append({
                "seed_id": sd["seed_id"],
                "rule_id": sd["rule_id"],
                "verdict": "FALSE_POSITIVE",
                "severity": "NONE",
                "title": f"Guarded / intentional usage in {sd['symbol']}",
                "file": sd["file"],
                "line_start": sd["hit_lines"][0],
                "line_end": sd["hit_lines"][-1],
                "symbol": sd["symbol"],
                "fp_exemption": sd["fp_ref"] or "FP-05",
                "evidence_quote": prev,
                "trigger": "None (guarded at boot)",
                "mechanism": "64-byte alignment and explicit nullptr halt guard present in slice",
                "fix": "No change needed",
                "cross_file_targets": [],
            })
    txt = "```json\n" + json.dumps({"decisions": decisions}, indent=2) + "\n```"
    usage = {
        "prompt_tokens": batch["budget"]["est_prompt_tokens"],
        "completion_tokens": estimate_tokens(txt),
        "total_tokens": batch["budget"]["est_prompt_tokens"] + estimate_tokens(txt),
    }
    return decisions, txt, usage, 12



_SELF_CONTRADICT_RE = re.compile(
    r"\b(?:"
    r"should\s+be\s+used|must\s+be\s+used|instead\s+of\s+gpio\s*38|gpio\s*38\s*\([^)]*\)\s*should|"
    r"does\s+not\s+affect\s+the\s+backlight\s+on\s+usb|backlight\s+stays\s+(?:on|lit)|"
    r"missing\s+null(?:\s+check)?|unchecked\s+nullptr|not\s+checked\s+for\s+null|"
    r"dereferenced\s+without\s+null|causes?\s+(?:a\s+)?(?:crash|deadlock|panic|storeprohibited|loadprohibited)"
    r")\b",
    re.IGNORECASE,
)

_CPP_KEYWORDS = {
    "if", "else", "for", "while", "switch", "case", "return", "break", "continue",
    "int", "float", "double", "bool", "char", "void", "uint8_t", "uint16_t", "uint32_t",
    "int16_t", "int32_t", "size_t", "const", "static", "inline", "volatile", "true",
    "false", "null", "nullptr", "sizeof", "struct", "class", "auto", "std", "atomic",
    "memory_order_acquire", "memory_order_release", "memory_order_relaxed", "memory_order_seq_cst",
}


_GENERIC_FIX_PROSE_RE = re.compile(
    r"^(?:"
    r"no\s+change|none(?:\s+needed|\s+required)?|n/?a|safe|not\s+needed|already\s+(?:safe|guarded|checked)|"
    r"verify\s+in\s+mode\s+b|"
    r"(?:ensure|avoid|verify|check|confirm|keep|make\s+sure|maintain|use\s+proper)\b"
    r")",
    re.IGNORECASE,
)

_CONCRETE_CPP_FIX_RE = re.compile(
    r"(?:"
    r";|"
    r"\b(?:if|while)\s*\(|"
    r"\b(?:digitalWrite|gpio_set_level|vTaskDelay|constrain|heap_caps_\w+|memset|memcpy|snprintf)\s*\(|"
    r"\b(?:GPIO\s*38|GPIO_NUM_38|TFT_BL|ESP_LCD_BLK)\b|"
    r"(?:==|!=)\s*(?:nullptr|NULL)\b"
    r")"
)


def is_concrete_cpp_fix(fix_txt: str) -> bool:
    """
    Returns True ONLY when `fix_txt` contains an actual C++ code statement or
    concrete GPIO 38 hardware pin fix — rejecting generic English rule-restatement
    prose (e.g. 'Ensure effectMemory bounds are checked', 'Avoid blocking calls...').
    """
    s = str(fix_txt or "").strip()
    if not s:
        return False
    has_cpp = bool(_CONCRETE_CPP_FIX_RE.search(s))
    if _GENERIC_FIX_PROSE_RE.match(s) and not has_cpp:
        return False
    return has_cpp


def _try_deterministic_resolve_omitted_seed(sd: dict, repo_idx: RepoTruthIndex):
    """
    Deterministically resolves omitted multi-seed items when C++ source truth proves
    safety (e.g. inline comment-only regex match or 64-byte aligned ESP-DSP init).
    Returns a decision dict if proven FALSE_POSITIVE, else None.
    """
    rel = repo_idx.resolve_rel_path(sd.get("file", ""))
    prev_code = strip_cpp_comments(str(sd.get("hit_preview") or "")).strip()
    rid = str(sd.get("rule_id") or "").upper()
    # 1. Comment-only false hit (e.g. `writeIdx = (writeIdx + 1) & 8191; // ... new buffer size`)
    if rid == "MFX-RT-HEAP-001" and not re.search(r"(?:\bnew\s+[A-Za-z_]\w*|\bString\s+[A-Za-z_]\w*|\.push_back\s*\()", prev_code):
        return {
            "seed_id": sd["seed_id"],
            "rule_id": sd["rule_id"],
            "verdict": "FALSE_POSITIVE",
            "severity": "NONE",
            "title": "No dynamic heap allocation in active statement (comment-only token)",
            "file": sd["file"],
            "line_start": sd["hit_lines"][0],
            "line_end": sd["hit_lines"][-1],
            "symbol": sd["symbol"],
            "fp_exemption": "FP-05",
            "evidence_quote": prev_code or sd.get("hit_preview", ""),
            "trigger": derive_concrete_trigger(sd["file"], sd["symbol"], rid, prev_code),
            "mechanism": "Statement performs bitmasked integer ring-buffer indexing (`& 8191`) with zero heap allocations (`FP-05`).",
            "fix": "NONE",
            "cross_file_targets": [],
        }
    # 2. `dsps_fft2r_init_fc32(NULL, N)` + 64-byte aligned workspaces (`FP-06`)
    if rid == "MFX-DSP-001" and "dsps_fft2r_init_fc32(NULL" in prev_code and rel:
        f_code = repo_idx.active_text.get(rel, "")
        if "heap_caps_aligned_alloc(64," in f_code or "aligned(16)" in f_code:
            return {
                "seed_id": sd["seed_id"],
                "rule_id": sd["rule_id"],
                "verdict": "FALSE_POSITIVE",
                "severity": "NONE",
                "title": "64-byte/16-byte aligned ESP-DSP FFT workspace & built-in NULL twiddle table",
                "file": sd["file"],
                "line_start": sd["hit_lines"][0],
                "line_end": sd["hit_lines"][-1],
                "symbol": sd["symbol"],
                "fp_exemption": "FP-06",
                "evidence_quote": prev_code,
                "trigger": derive_concrete_trigger(sd["file"], sd["symbol"], rid, prev_code),
                "mechanism": "dsps_fft2r_init_fc32(NULL, ...) uses official ESP-DSP internal table and workspaces in file are >=16-byte aligned (`FP-06`).",
                "fix": "NONE",
                "cross_file_targets": [],
            }
    return None


def validate_and_repair_triage_decisions(decisions, batch: dict, scan_data: dict, repo_root: str):
    """
    Deterministic post-parse guard against 4-bit 14B triage errors:
      1. Canonicalizes seed_id, rule_id, and target file path (prevents batch file-bleed).
      2. Overrides contradictory FALSE_POSITIVE verdicts whose own mechanism/fix states a real defect.
      3. Rejects FALSE_POSITIVE verdicts that hallucinate guard symbols absent from the target file
         or lack a null check on an `MFX-ALLOC-001` allocated pointer.
    """
    slice_map = {sl["slice_id"]: sl for sl in scan_data.get("slices", [])}
    norm_list = normalize_parsed_triage_decisions(decisions, [s["seed_id"] for s in batch.get("seeds", [])])
    by_seed_id = {}
    for idx, d in enumerate(norm_list):
        sid = str(d.get("seed_id") or "").strip().upper()
        if not sid and idx < len(batch["seeds"]):
            sid = batch["seeds"][idx]["seed_id"]
        if sid:
            by_seed_id[sid] = dict(d)

    repo_idx = RepoTruthIndex(repo_root)
    file_text_cache = {}

    def get_target_file_text(rel_path: str, fallback_slice: str) -> str:
        if rel_path not in file_text_cache:
            full_p = os.path.join(repo_root, rel_path)
            if os.path.isfile(full_p):
                with open(full_p, "r", encoding="utf-8", errors="replace") as f:
                    file_text_cache[rel_path] = f.read()
            else:
                file_text_cache[rel_path] = fallback_slice
        return file_text_cache[rel_path]

    repaired = []
    for sd in batch["seeds"]:
        sid = sd["seed_id"]
        sl = slice_map.get(sd["slice_id"], {})
        d = by_seed_id.get(sid)
        if d is None:
            det_resolved = _try_deterministic_resolve_omitted_seed(sd, repo_idx)
            if det_resolved is not None:
                repaired.append(det_resolved)
                continue
            d = {
                "seed_id": sid,
                "rule_id": sd["rule_id"],
                "verdict": "NEEDS_CROSS_FILE_CHECK",
                "severity": sd["default_severity"],
                "title": f"Unresolved triage seed for {sd['rule_id']} in {sd['symbol']}",
                "file": sd["file"],
                "line_start": sd["hit_lines"][0],
                "line_end": sd["hit_lines"][-1],
                "symbol": sd["symbol"],
                "fp_exemption": "NONE",
                "evidence_quote": sd["hit_preview"],
                "trigger": "Requires Mode B Skeptic verification",
                "mechanism": "Batch response omitted explicit decision for this seed_id.",
                "fix": "Verify in Mode B",
                "cross_file_targets": [sd["symbol"]],
            }
            repaired.append(d)
            continue

        d["seed_id"] = sid
        d["rule_id"] = sd["rule_id"]
        d["file"] = sd["file"]
        resolved_sym = sd["symbol"]
        if resolved_sym in ("__attribute__", "__attribute", "global_or_block", ""):
            _, _, enc_fn, _ = repo_idx.get_enclosing_function_span(sd["file"], sd["hit_lines"][0])
            if enc_fn:
                resolved_sym = enc_fn
        d["symbol"] = resolved_sym
        sl_min = int(sd.get("slice_line_start") or sd["hit_lines"][0])
        sl_max = int(sd.get("slice_line_end") or sd["hit_lines"][-1])
        f_max = repo_idx.max_line(sd["file"]) or sl_max
        raw_ls = int(d.get("line_start") or 0)
        raw_le = int(d.get("line_end") or raw_ls)
        if raw_ls < sl_min or raw_ls > min(sl_max, f_max) or raw_le < raw_ls or raw_le > min(sl_max, f_max):
            d["line_start"] = int(sd["hit_lines"][0])
            d["line_end"] = int(sd["hit_lines"][-1])
        else:
            d["line_start"] = raw_ls
            d["line_end"] = raw_le

        concrete_trig = derive_concrete_trigger(sd["file"], d["symbol"], sd["rule_id"], sd.get("hit_preview", ""))
        if (not str(d.get("trigger") or "").strip()) or GENERIC_SCHEMA_ECHO_RE.search(str(d.get("trigger") or "")):
            d["trigger"] = concrete_trig
        if str(d.get("verdict") or "").strip().upper() != "FALSE_POSITIVE":
            if (not str(d.get("mechanism") or "").strip()) or GENERIC_SCHEMA_ECHO_RE.search(str(d.get("mechanism") or "")):
                d["mechanism"] = sd["rule_description"]
        if GENERIC_SCHEMA_ECHO_RE.search(str(d.get("fix") or "")):
            d["fix"] = "NONE"

        verdict = str(d.get("verdict") or "").strip().upper()
        if sd["rule_id"] == "MFX-PWR-001" and "low" in sd.get("hit_preview", "").lower():
            _, _, _, enc_code = repo_idx.get_enclosing_function_span(sd["file"], sd["hit_lines"][0])
            if "38" not in enc_code and "TFT_BL" not in enc_code:
                d["verdict"] = "CONFIRMED"
                d["severity"] = "P2-Risk"
                d["fp_exemption"] = "NONE"
                d["title"] = "turnScreenOff() toggles GPIO 15 (PWR_EN) LOW instead of GPIO 38 (ESP_LCD_BLK)"
                d["line_start"] = int(sd["hit_lines"][0])
                d["line_end"] = int(sd["hit_lines"][-1])
                d["evidence_quote"] = sd["hit_preview"]
                d["trigger"] = concrete_trig
                d["mechanism"] = (
                    "On USB VBUS, diode D1 holds Q1 ON so digitalWrite(15, LOW) fails to blank the backlight; "
                    "on battery, GPIO 15 LOW cuts ST7789 V3V power and BAT_ADC (GPIO 4) instead of driving GPIO 38 (ESP_LCD_BLK)."
                )
                d["fix"] = "Drive GPIO 38 (ESP_LCD_BLK / TFT_BL) LOW in turnScreenOff() and HIGH in turnScreenOn() while keeping GPIO 15 HIGH on battery."
                repaired.append(d)
                continue

        if verdict == "CONFIRMED" and sd["rule_id"] == "MFX-FLASH-001" and sd["file"].endswith("FirmwareManager.h"):
            main_code = repo_idx.active_text.get("src/core/main.cpp", "")
            if "FirmwareManager::checkAndApplyUpdate()" in main_code:
                _, _, caller_fn, _ = repo_idx.get_enclosing_function_span("src/core/main.cpp", 51)
                if caller_fn == "setup":
                    d["verdict"] = "FALSE_POSITIVE"
                    d["severity"] = "NONE"
                    d["fp_exemption"] = "FP-03 / FP-05"
                    d["mechanism"] = "FirmwareManager OTA executes exclusively in setup() before SystemBootloader::run() spawns AudioDSPTask."
                    d["fix"] = "NONE"
                    repaired.append(d)
                    continue

        if verdict == "CONFIRMED" and str(d.get("fix") or "").strip().upper() in ("", "NONE", "N/A"):
            if sd["rule_id"] == "MFX-PARK-001":
                d["fix"] = "Add a bounded tick timeout (e.g. 500 ms) to the while (!dsp_ack_parked || !lut_ack_parked) wait loop."
            else:
                d["fix"] = f"Add explicit domain-matched guard at {sd['file']}:L{d['line_start']:04d}."
        if verdict == "FALSE_POSITIVE":
            title_mech = f"{d.get('title', '')} | {d.get('mechanism', '')}"
            fix_txt = str(d.get("fix") or "").strip()
            has_real_fix = is_concrete_cpp_fix(fix_txt)

            is_pwr15_high = (sd["rule_id"] == "MFX-PWR-001" and "high" in sd.get("hit_preview", "").lower() and "low" not in sd.get("hit_preview", "").lower())
            if (not is_pwr15_high) and (_SELF_CONTRADICT_RE.search(title_mech) or has_real_fix):
                keep_override, _ = verify_finding_against_repo(
                    repo_idx, sd["file"], d["line_start"], d["line_end"],
                    sd["default_severity"], str(d.get("title") or ""), f"{d.get('mechanism', '')} | {fix_txt}",
                    symbol=sd["symbol"],
                )
                if keep_override:
                    d["verdict"] = "CONFIRMED"
                    d["severity"] = sd["default_severity"]
                    d["fp_exemption"] = "NONE (auto-overridden contradictory FALSE_POSITIVE)"
                    if not has_real_fix:
                        if sd["rule_id"] == "MFX-PWR-001":
                            d["fix"] = "Drive GPIO 38 (TFT_BL / ESP_LCD_BLK) LOW/HIGH for screen blanking instead of toggling GPIO 15 (PWR_EN)."
                        else:
                            d["fix"] = "Add explicit safety/null guard for the diagnosed defect."
                    d["mechanism"] = f"[GUARD-OVERRIDE: contradictory FALSE_POSITIVE] {d.get('mechanism', '')}".strip()
                    print(f"[GUARD] Overrode contradictory FALSE_POSITIVE on {sid} ({sd['file']}:{d['line_start']})", file=sys.stderr)
                    repaired.append(d)
                    continue

            ref_text = get_target_file_text(sd["file"], sl.get("slice_text", ""))

            quote = str(d.get("evidence_quote") or "")
            clean_q_lines = [ql for ql in quote.splitlines() if not ql.strip().startswith("//")]
            quote_idents = [
                tok for tok in re.findall(r"\b[A-Za-z_][A-Za-z0-9_]{3,}\b", "\n".join(clean_q_lines))
                if tok.lower() not in _CPP_KEYWORDS
            ]
            missing_idents = [tok for tok in dict.fromkeys(quote_idents) if tok not in ref_text]
            present_idents = [tok for tok in quote_idents if tok not in missing_idents]
            if quote_idents and missing_idents and len(present_idents) == 0:
                d["verdict"] = "CONFIRMED" if sd["rule_id"] == "MFX-ALLOC-001" else "NEEDS_CROSS_FILE_CHECK"
                d["severity"] = sd["default_severity"]
                d["fp_exemption"] = "NONE (auto-overridden: quoted guard symbol absent from target file)"
                d["evidence_quote"] = sd["hit_preview"]
                d["mechanism"] = (
                    f"[GUARD-OVERRIDE: quoted symbol(s) {missing_idents[:3]} do not exist in {sd['file']}] "
                    f"Touchpoint at {sd['file']}:L{sd['hit_lines'][0]:04d} lacks a verified local guard."
                )
                d["fix"] = f"Add explicit nullptr / bounds guard in {sd['file']} before dereferencing."
                print(f"[GUARD] Overrode hallucinated quote {missing_idents[:2]} on {sid} ({sd['file']})", file=sys.stderr)
                repaired.append(d)
                continue

            if sd["rule_id"] == "MFX-ALLOC-001":
                alloc_info = repo_idx.get_allocation_span_and_null_safety(sd["file"])
                if alloc_info["allocated"] and not alloc_info["has_null_guard"]:
                    ung = alloc_info["unguarded_ptrs"]
                    al_lines = alloc_info["alloc_lines"] or sd["hit_lines"]
                    d["verdict"] = "CONFIRMED"
                    d["severity"] = "P0-Crash"
                    d["title"] = f"Unchecked nullptr on heap_caps_aligned_alloc in {d['symbol']}() ({len(ung)} unguarded table pointers)"
                    d["line_start"] = int(al_lines[0])
                    d["line_end"] = int(al_lines[-1])
                    d["fp_exemption"] = "NONE"
                    d["evidence_quote"] = sd["hit_preview"]
                    d["trigger"] = concrete_trig
                    d["mechanism"] = (
                        f"Allocated pointer(s) ({', '.join(ung[:6])}) in {sd['file']}:L{al_lines[0]:04d}-L{al_lines[-1]:04d} "
                        f"have zero nullptr checks before memset/table dereference, causing StoreProhibited panic on OOM."
                    )
                    cond_expr = " || ".join(f"!{p}" for p in ung[:6])
                    d["fix"] = f"if ({cond_expr}) {{ while (1) {{ vTaskDelay(pdMS_TO_TICKS(100)); }} }}"
                    print(f"[GUARD] Confirmed unguarded allocations {ung[:4]} on {sid} ({sd['file']})", file=sys.stderr)

            elif sd["rule_id"] == "MFX-DSP-001":
                simd_info = repo_idx.verify_simd_buffer_alignment(sd["file"], d["line_start"], d["symbol"])
                if simd_info["has_unaligned_alloc"]:
                    d["verdict"] = "CONFIRMED"
                    d["severity"] = "P0-Crash"
                    d["fp_exemption"] = "NONE"
                    d["title"] = f"Unaligned (<16-byte) float buffer passed to ESP-DSP SIMD in {d['symbol']}()"
                    d["mechanism"] = simd_info["proof"]
                    d["fix"] = "Allocate ESP-DSP SIMD buffers via heap_caps_aligned_alloc(16, ...) or alignas(16) and null-check before use."
                elif not simd_info["proven_safe"]:
                    d["verdict"] = "NEEDS_CROSS_FILE_CHECK"
                    d["severity"] = sd["default_severity"]
                    d["fp_exemption"] = "NONE"
                    d["mechanism"] = simd_info["proof"]
                    d["cross_file_targets"] = simd_info["cross_files"] or d.get("cross_file_targets") or ["AudioBufferManager.h"]

        if str(d.get("verdict") or "").upper() == "FALSE_POSITIVE":
            d["severity"] = "NONE"
            d["fix"] = "NONE"
            raw_fp = str(d.get("fp_exemption") or "").strip()
            m_fp = re.search(r"\b(FP-0[1-6])\b", raw_fp, re.IGNORECASE)
            if m_fp:
                d["fp_exemption"] = m_fp.group(1).upper()
            elif not raw_fp or len(raw_fp) > 28 or raw_fp.lower() in ("none", "false", "n/a"):
                d["fp_exemption"] = (sd.get("fp_ref") or "Safe guard").split("/")[0].strip()
            norm_fp, norm_mech = normalize_false_positive_rationale(sd, d, repo_idx)
            d["fp_exemption"] = norm_fp
            d["mechanism"] = norm_mech
        repaired.append(d)
    return repaired


def write_triage_markdown(report_path: str, meta: dict, scan_data: dict, batches, decisions):
    sev_rank = {"P0-Crash": 0, "P1-Freeze": 1, "P2-Risk": 2}
    confirmed = sorted(
        [d for d in decisions if str(d.get("verdict", "")).upper() == "CONFIRMED"],
        key=lambda x: (sev_rank.get(x.get("severity", "P2-Risk"), 9), x.get("file", ""), x.get("line_start", 1)),
    )
    needs_xref = [d for d in decisions if "CROSS_FILE" in str(d.get("verdict", "")).upper()]
    fps = [d for d in decisions if "FALSE" in str(d.get("verdict", "")).upper()]

    suite_ver = meta.get("suite_version") or AUDIT_SUITE_VERSION
    raw_mode = str(meta.get("mode") or "LIVE-MLX")
    is_preview_mode = raw_mode in ("DRY-RUN", "SCAN-ONLY")

    cached_batch_count = 0
    cached_seed_ids = set()
    live_prompt_sum = 0
    live_comp_sum = 0
    for b in batches:
        u = b.get("usage") or {}
        is_b_cached = bool(b.get("cache_hit") or u.get("cached"))
        if is_b_cached:
            cached_batch_count += 1
            for sid in b.get("seed_ids") or []:
                cached_seed_ids.add(sid)
        elif not is_preview_mode:
            live_prompt_sum += int(u.get("prompt_tokens") or 0)
            live_comp_sum += int(u.get("completion_tokens") or 0)

    total_batches = len(batches)
    live_batch_count = max(0, total_batches - cached_batch_count)
    total_seeds_cnt = int(scan_data.get("total_seeds") or 0)
    cached_seed_count = len(cached_seed_ids)
    live_seed_count = max(0, total_seeds_cnt - cached_seed_count)

    if raw_mode == "LIVE-MLX" and total_batches > 0:
        if cached_batch_count == total_batches:
            mode_display = "AST-CACHED (100% Cache Hit — 0 LLM Calls, 0 VRAM Changes)"
        elif cached_batch_count > 0:
            mode_display = f"INCREMENTAL LIVE-MLX + AST-CACHE ({live_batch_count} Live / {cached_batch_count} Cached)"
        else:
            mode_display = "LIVE-MLX (100% Live LLM Pass)"
    elif raw_mode.startswith("REPLAY") and total_batches > 0 and cached_batch_count == total_batches:
        mode_display = f"{raw_mode} (from AST-CACHED Batches)"
    else:
        mode_display = raw_mode

    cache_summary_line = (
        f"- **Cache & Execution Summary:** `0` LLM calls (`{raw_mode}` preview)"
        if is_preview_mode
        else (
            f"- **Cache & Execution Summary:** **{cached_batch_count}/{total_batches} Batches CACHED** "
            f"(`{cached_seed_count}` seeds, `0` LLM tok) · **{live_batch_count}/{total_batches} Batches LIVE** "
            f"(`{live_seed_count}` seeds, `{live_prompt_sum + live_comp_sum:,}` total tok)"
        )
    )

    lines = [
        f"# MultiFX LilyGO T-Display-S3 Audit Report — Mode A: Static-Analysis-Seeded Triage ({suite_ver})",
        "",
        f"- **Suite Version:** `{suite_ver}` | **Date:** {meta['date']}",
        f"- **Mode:** `{mode_display}` | **Model:** `{meta['model']}`",
        f"- **Endpoint:** `{meta['api_base']}/v1` | **Stateless Target Cap:** `{meta['target_total_tokens']}` tokens/call (`< {HARD_CONTEXT_CEILING}`)",
        f"- **Repository:** `{meta['repo_root']}`",
        f"- **Rules SHA-256:** `{meta['rules_sha']}` | **Hardware Ref SHA-256:** `{meta['hw_ref_sha']}`",
        f"- **Phase 1 Deterministic Scan:** `{scan_data['files_scanned']}` files -> `{scan_data['total_seeds']}` seed hits in `{scan_data['total_slices']}` function slices (`{len(batches)}` stateless batches)",
        cache_summary_line,
        f"- **Phase 2 Triage Summary:** **{len(confirmed)} Confirmed**, **{len(needs_xref)} Needs Cross-File Check**, **{len(fps)} False Positives Filtered**",
        "",
        "---",
        "",
        "## 1. Per-Batch Token Budget Telemetry",
        "",
        "| Batch | Source | Seeds | Files | Est. Prompt Tok | Actual Prompt Tok | Completion Tok | Total Tok | Within 14k Budget |",
        "| :--- | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |",
    ]
    for b in batches:
        u = b.get("usage") or {}
        is_b_cached = bool(b.get("cache_hit") or u.get("cached"))
        if is_b_cached:
            lines.append(
                f"| `{b['batch_id']}` | **CACHED** | {len(b['seed_ids'])} | `{', '.join(b['files'])}` | "
                f"{b['budget']['est_prompt_tokens']} | `CACHED` | `CACHED` | **CACHED (0)** | CACHED (Skip LMS) |"
            )
        elif is_preview_mode:
            pt = b["budget"]["est_prompt_tokens"]
            tt = b["budget"]["est_total_tokens"]
            ok_str = "YES" if int(tt) <= SAFE_TOTAL_TOKEN_CAP else f"WARN ({tt})"
            lines.append(
                f"| `{b['batch_id']}` | `PREVIEW` | {len(b['seed_ids'])} | `{', '.join(b['files'])}` | "
                f"{pt} | — | — | **{tt} (est)** | {ok_str} |"
            )
        else:
            pt = u.get("prompt_tokens", b["budget"]["est_prompt_tokens"])
            ct = u.get("completion_tokens", 0)
            tt = u.get("total_tokens", pt + ct)
            ok_str = "YES" if int(tt) <= SAFE_TOTAL_TOKEN_CAP else f"WARN ({tt})"
            lines.append(
                f"| `{b['batch_id']}` | `LIVE` | {len(b['seed_ids'])} | `{', '.join(b['files'])}` | "
                f"{b['budget']['est_prompt_tokens']} | {pt} | {ct} | **{tt}** | {ok_str} |"
            )

    lines.extend(["", "---", "", "## 2. Confirmed Live-Crash Bugs", ""])
    if not confirmed:
        lines.append("- `NONE CONFIRMED`")
    else:
        for d in confirmed:
            sev = d.get("severity") or "P2-Risk"
            loc = f"{d.get('file')}:L{int(d.get('line_start') or 1):04d}-L{int(d.get('line_end') or 1):04d}"
            lines.append(
                f"- **[{sev}] {d.get('title')}** | `{loc}` (`{d.get('symbol')}`) | "
                f"{d.get('trigger')} | {d.get('mechanism')} | {d.get('fix')}"
            )
            is_d_cached = bool(d.get("cache_hit") or (d.get("seed_id") in cached_seed_ids))
            src_badge = "CACHED" if is_d_cached else "LIVE"
            if d.get("evidence_quote"):
                lines.append(
                    f"  - **Rule / Seed:** `{d.get('rule_id')}` (`{d.get('seed_id')}`) | "
                    f"**Source:** `{src_badge}` | **Quote:** `{d.get('evidence_quote')}`"
                )

    if needs_xref:
        lines.extend(["", "---", "", "## 3. Escalated for Mode B / Cross-File Verification", ""])
        for d in needs_xref:
            is_d_cached = bool(d.get("cache_hit") or (d.get("seed_id") in cached_seed_ids))
            c_tag = " *(CACHED)*" if is_d_cached else ""
            loc = f"{d.get('file')}:L{int(d.get('line_start') or 1):04d}-L{int(d.get('line_end') or 1):04d}"
            lines.append(
                f"- **[UNVERIFIED] {d.get('title')}** | `{loc}` (`{d.get('rule_id')}`) -> Check: `{', '.join(d.get('cross_file_targets') or [])}`{c_tag}"
            )

    lines.extend(["", "---", "", "## 4. Filtered False Positives (Audit Trail)", ""])
    if not fps:
        lines.append("- None")
    else:
        for d in fps:
            is_d_cached = bool(d.get("cache_hit") or (d.get("seed_id") in cached_seed_ids))
            c_tag = " `[CACHED]`" if is_d_cached else ""
            loc = f"{d.get('file')}:L{int(d.get('line_start') or 1):04d}"
            lines.append(
                f"- `{d.get('seed_id')}`{c_tag} (`{d.get('rule_id')}`, `{loc}` `{d.get('symbol')}`) -> "
                f"**FALSE_POSITIVE** (`{d.get('fp_exemption', 'Safe guard')}`): {d.get('mechanism')}"
            )

    os.makedirs(os.path.dirname(os.path.abspath(report_path)), exist_ok=True)
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines).rstrip() + "\n")


def main():
    parser = argparse.ArgumentParser(description="Mode A: Static-Analysis-Seeded Triage for MultiFX ESP32-S3.")
    parser.add_argument("--repo-root", default=DEFAULT_REPO_ROOT, help="Path to MultiFX repository")
    parser.add_argument("--rules", default="", help="Path to AUDIT_RULES.md (default: <repo-root>/AUDIT_RULES.md)")
    parser.add_argument("--hw-ref", default="", help="Path to HARDWARE_REF.md (default: <repo-root>/HARDWARE_REF.md)")
    parser.add_argument("--static-rules", default=DEFAULT_RULES_CONFIG, help="Path to static_audit_rules.json")
    parser.add_argument("--semgrep-config", default=DEFAULT_SEMGREP_CONFIG, help="Path to optional semgrep_esp32s3.yml")
    parser.add_argument("--scanner", choices=["auto", "regex", "rg", "semgrep"], default="auto", help="Phase 1 scanner backend")
    parser.add_argument("--rule-ids", default="", help="Optional comma-separated rule IDs (e.g. MFX-PWR-001,MFX-ALLOC-001)")
    parser.add_argument("--files", default="", help="Optional comma-separated relative file paths to restrict scope")
    parser.add_argument("--context-lines", type=int, default=18, help="Fallback context lines around static hit")
    parser.add_argument("--max-slice-lines", type=int, default=85, help="Max lines per extracted enclosing C++ function slice")
    parser.add_argument("--max-seeds-per-batch", type=int, default=3, help="Max static seeds packed per single-file stateless LLM call (default: 3)")
    parser.add_argument("--allow-multi-file-batches", action="store_true", help="Allow packing slices from multiple files into one batch (disabled by default to prevent cross-file bleed)")
    parser.add_argument("--target-total-tokens", type=int, default=13200, help="Target total token budget per call (~8k-14k, <24k)")
    parser.add_argument("--max-tokens", type=int, default=1400, help="Max completion tokens per triage batch")
    parser.add_argument("--temperature", type=float, default=0.1, help="LLM sampling temperature")
    parser.add_argument("--frequency-penalty", type=float, default=DEFAULT_FREQUENCY_PENALTY, help="Frequency penalty (default: 0.15)")
    parser.add_argument("--use-mcp", action="store_true", help="Enable optional codebase-memory-mcp 1-hop caller/callee subprocess lookups")
    parser.add_argument("--timeout", type=int, default=900, help="Per-call HTTP SSE timeout in seconds")
    parser.add_argument("--api-base", default=DEFAULT_API_BASE, help="LM Studio API base (default: http://127.0.0.1:1235)")
    parser.add_argument("--model", default=DEFAULT_MODEL_ID, help="LM Studio model ID")
    parser.add_argument("--context-length", type=int, default=HARD_CONTEXT_CEILING, help="Model context length for reload hook")
    parser.add_argument("--lms-cli", default=DEFAULT_LMS_CLI, help="Path to lms CLI for --reload-every flushes")
    parser.add_argument("--reload-every", type=int, default=0, help="Reload headless MLX model every N batches (0=managed by caller)")
    parser.add_argument("--batch-id", default="", help="Run only a single batch (e.g. batch_001) for isolated testing")
    parser.add_argument("--from-batch", default="", help="Resume Phase 2 starting at batch_NNN")
    parser.add_argument("--scan-only", action="store_true", help="Run Phase 1 deterministic scan & batching only (no LLM calls)")
    parser.add_argument("--dry-run", action="store_true", help="Verify Phase 1 slices + Phase 2 token budgets without calling LM Studio")
    parser.add_argument("--fixture", action="store_true", help="Run full Phase 1 + Phase 2 self-test on built-in synthetic MultiFX fixture")
    parser.add_argument("--no-cache", action="store_true", help="Bypass incremental AST-slice cache and force live LLM calls")
    parser.add_argument("--out-dir", default=DEFAULT_MODE_A_DIR, help="Output directory (default: MultiFX_audit_logs/logs_static_triage)")
    args = parser.parse_args()
    # [ORACLE-ENGINE-HOOK] ModeA-Profile
    if args.no_cache:
        os.environ["MULTIFX_NO_CACHE"] = "1"
    if not args.fixture:
        try:
            import oracle_engine as _oe
            _prof = _oe.load_autotune_profile(os.path.dirname(os.path.abspath(args.out_dir)))
            if "--target-total-tokens" not in sys.argv:
                args.target_total_tokens = int(_prof.get("mode_a_target_tokens", args.target_total_tokens))
            if "--frequency-penalty" not in sys.argv:
                args.frequency_penalty = float(_prof.get("frequency_penalty", args.frequency_penalty))
        except Exception:
            pass

    tmp_fixture_root = None
    try:
        repo_root = args.repo_root
        if args.fixture:
            tmp_fixture_root = tempfile.mkdtemp(prefix="multifx_mode_a_fixture_")
            repo_root = create_builtin_fixture_repo(tmp_fixture_root)
            print(f"[FIXTURE] Created synthetic MultiFX repo at: {repo_root}", file=sys.stderr)

        docs = load_canonical_docs(repo_root, args.rules, args.hw_ref)
        system_prompt = "\n\n---\n\n".join(
            p for p in (docs["rules_text"], docs["hw_ref_text"], TRIAGE_OUTPUT_INSTRUCTIONS) if p
        )

        only_rules = [x.strip() for x in args.rule_ids.split(",") if x.strip()] or None
        explicit_files = [x.strip() for x in args.files.split(",") if x.strip()] or None
        rules = load_static_rules(args.static_rules, only_rules=only_rules)

        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        out_dir = os.path.abspath(args.out_dir)
        run_dir = os.path.join(out_dir, "runs", f"run_{ts}")
        latest_batches_dir = os.path.join(out_dir, "latest_batches")
        os.makedirs(run_dir, exist_ok=True)
        os.makedirs(latest_batches_dir, exist_ok=True)
        os.makedirs(os.path.join(out_dir, "lms"), exist_ok=True)
        os.makedirs(os.path.join(out_dir, "memory"), exist_ok=True)

        # Phase 1: Deterministic scan + enclosing function slicing
        scan_data = scan_and_slice_repository(
            repo_root,
            rules,
            scanner_mode=args.scanner,
            semgrep_cfg=args.semgrep_config,
            explicit_files=explicit_files,
            context_pad=args.context_lines,
            max_slice_lines=args.max_slice_lines,
            use_mcp=args.use_mcp,
        )
        batches = build_triage_batches(
            system_prompt,
            scan_data,
            max_completion_tokens=args.max_tokens,
            target_total_tokens=args.target_total_tokens,
            max_seeds_per_batch=args.max_seeds_per_batch,
            single_file_batches=(not args.allow_multi_file_batches),
        )

        seeds_payload = {
            "suite_version": AUDIT_SUITE_VERSION,
            "timestamp": ts,
            "repo_root": repo_root,
            "rules_sha256": docs["rules_sha"],
            "hw_ref_sha256": docs["hw_ref_sha"],
            "scan": scan_data,
            "batches_summary": [
                {
                    "batch_id": b["batch_id"],
                    "seed_ids": b["seed_ids"],
                    "files": b["files"],
                    "budget": b["budget"],
                }
                for b in batches
            ],
        }
        seeds_run_path = os.path.join(run_dir, "static_seeds.json")
        seeds_latest_path = os.path.join(out_dir, "static_seeds_latest.json")
        for p in (seeds_run_path, seeds_latest_path):
            with open(p, "w", encoding="utf-8") as f:
                json.dump(seeds_payload, f, indent=2)

        print(
            f"[PHASE 1] Scanned {scan_data['files_scanned']} files -> {scan_data['total_seeds']} seeds "
            f"across {scan_data['total_slices']} function slices ({len(batches)} stateless batches).",
            file=sys.stderr,
        )
        for b in batches:
            print(
                f"  - {b['batch_id']}: {len(b['seed_ids'])} seeds | files={b['files']} | "
                f"est_prompt={b['budget']['est_prompt_tokens']} tok | est_total={b['budget']['est_total_tokens']} tok",
                file=sys.stderr,
            )

        if args.scan_only or args.dry_run:
            mode_tag = "DRY-RUN" if args.dry_run else "SCAN-ONLY"
            report_path = os.path.join(out_dir, f"triage_report_{ts}.md")
            write_triage_markdown(
                report_path,
                {
                    "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "mode": mode_tag,
                    "model": "none (no LLM calls executed)",
                    "api_base": args.api_base,
                    "target_total_tokens": args.target_total_tokens,
                    "repo_root": repo_root,
                    "rules_sha": docs["rules_sha"],
                    "hw_ref_sha": docs["hw_ref_sha"],
                },
                scan_data,
                batches,
                [],
            )
            shutil.copy2(report_path, os.path.join(out_dir, "triage_report_latest.md"))
            print(f"[OK] [{mode_tag}] Seeds saved to: {seeds_latest_path}")
            print(f"[OK] [{mode_tag}] Budget preview report: {os.path.join(out_dir, 'triage_report_latest.md')}")
            return

        # Phase 2: Stateless LLM triage per batch
        # [ORACLE-ENGINE-HOOK] ModeA-ModelResolve
        if args.fixture:
            active_model = "fixture-qwen2.5-coder-14b-mlx"
        else:
            try:
                active_model = resolve_lm_studio_model(args.api_base, args.model)
            except Exception:
                active_model = args.model or DEFAULT_MODEL_ID
        all_decisions = []
        calls_since_reload = 0
        started = not bool(args.from_batch)

        for b in batches:
            bid = b["batch_id"]
            if args.batch_id and bid != args.batch_id:
                continue
            if not started:
                if bid == args.from_batch:
                    started = True
                else:
                    cached_b = os.path.join(latest_batches_dir, f"{bid}.json")
                    if os.path.isfile(cached_b):
                        cd = json.load(open(cached_b, "r", encoding="utf-8"))
                        all_decisions.extend(cd.get("decisions", []))
                        b["usage"] = cd.get("usage", {})
                        print(f"[SKIP] Imported cached {bid} ({len(cd.get('decisions', []))} decisions)", file=sys.stderr)
                    continue

            if not args.fixture and args.reload_every > 0 and calls_since_reload >= args.reload_every:
                flush_mlx_model(args.lms_cli, args.model or active_model, args.context_length, f"proactive after {calls_since_reload} batches")
                calls_since_reload = 0

            # [ORACLE-ENGINE-HOOK] ModeA-ASTCache
            _audit_root_dir = os.path.dirname(os.path.abspath(out_dir))
            _cached_decs, _cached_raw, _raw_llm_decs = None, None, None
            if not args.fixture and not args.no_cache:
                try:
                    import oracle_engine as _oe
                    _cached_decs, _cached_raw = _oe.try_resolve_mode_a_batch_from_cache(
                        b, scan_data, docs, repo_root, active_model, _audit_root_dir, validate_and_repair_triage_decisions
                    )
                except Exception:
                    _cached_decs = None
            if args.fixture:
                decisions, raw_resp, usage, elapsed_ms = simulate_fixture_triage(b)
            elif _cached_decs is not None:
                decisions, raw_resp = _cached_decs, _cached_raw
                usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cached": True}
                elapsed_ms = 0
                b["cache_hit"] = True
                print(f"[AST-CACHE HIT] {bid} ({b['files'][0]}): reused {len(decisions)} verified seed(s) (0 LLM tokens)", file=sys.stderr)
            else:
                attempt = 1
                while True:
                    try:
                        raw_resp, usage, elapsed_ms, _ = stateless_mlx_chat(
                            args.api_base,
                            active_model,
                            system_prompt,
                            b["user_prompt"],
                            temperature=args.temperature,
                            max_tokens=args.max_tokens,
                            timeout_sec=args.timeout,
                            call_label=f"ModeA:{bid}",
                            target_total_cap=args.target_total_tokens,
                            frequency_penalty=args.frequency_penalty,
                            response_format=build_triage_json_schema(b["seed_ids"]),
                        )
                        parsed = extract_json_payload(raw_resp)
                        decisions = normalize_parsed_triage_decisions(parsed, b["seed_ids"])
                        got_sids = {str(x.get("seed_id") or "").upper() for x in decisions}
                        missing_sids = [s for s in b["seed_ids"] if s not in got_sids]
                        if missing_sids:
                            print(f"[GUARD] {bid} omitted {missing_sids}; running targeted micro-retry...", file=sys.stderr)
                            retry_note = (
                                f"\n\n## CRITICAL MISSING SEED RECOVERY\n"
                                f"Your previous JSON omitted required seed(s): {', '.join(missing_sids)}. "
                                f"Return decisions ONLY for: {', '.join(missing_sids)}."
                            )
                            raw_r2, u2, ms2, _ = stateless_mlx_chat(
                                args.api_base,
                                active_model,
                                system_prompt,
                                b["user_prompt"] + retry_note,
                                temperature=args.temperature,
                                max_tokens=max(700, args.max_tokens // 2),
                                timeout_sec=args.timeout,
                                call_label=f"ModeA:{bid}:MissingSeeds",
                                target_total_cap=args.target_total_tokens,
                                frequency_penalty=args.frequency_penalty,
                                response_format=build_triage_json_schema(missing_sids),
                            )
                            extra_decs = normalize_parsed_triage_decisions(extract_json_payload(raw_r2), missing_sids)
                            decisions.extend(extra_decs)
                            elapsed_ms += ms2
                            usage = {
                                "prompt_tokens": (usage.get("prompt_tokens") or 0) + (u2.get("prompt_tokens") or 0),
                                "completion_tokens": (usage.get("completion_tokens") or 0) + (u2.get("completion_tokens") or 0),
                                "total_tokens": max(usage.get("total_tokens") or 0, u2.get("total_tokens") or 0),
                            }
                        break
                    except Exception as exc:
                        if attempt < 2 and ("EMPTY_STREAM" in str(exc) or "STREAM_ERROR" in str(exc) or "JSON" in str(exc)):
                            print(f"[WARN] {bid} attempt 1 failed ({exc}); flushing MLX and retrying once...", file=sys.stderr)
                            flush_mlx_model(args.lms_cli, args.model or active_model, args.context_length, f"retry {bid}")
                            calls_since_reload = 0
                            attempt += 1
                            continue
                        raise

            # [ORACLE-ENGINE-HOOK] ModeA-ASTRecord
            if not b.get("cache_hit"):
                _raw_pre_validate = list(decisions) if isinstance(decisions, list) else []
                decisions = validate_and_repair_triage_decisions(decisions, b, scan_data, repo_root)
                calls_since_reload += 1
                if not args.fixture and not args.no_cache:
                    try:
                        import oracle_engine as _oe
                        _oe.record_mode_a_batch_to_cache(b, _raw_pre_validate, decisions, scan_data, docs, active_model, _audit_root_dir)
                    except Exception:
                        pass
            b["usage"] = usage
            b["duration_ms"] = elapsed_ms
            all_decisions.extend(decisions)

            batch_record = {
                "suite_version": AUDIT_SUITE_VERSION,
                "batch_id": bid,
                "cache_hit": bool(b.get("cache_hit", False)),  # [ORACLE-ENGINE-HOOK] ModeA-BatchFlag
                "model": active_model,
                "seed_ids": b["seed_ids"],
                "files": b["files"],
                "budget": b["budget"],
                "usage": usage,
                "duration_ms": elapsed_ms,
                "decisions": decisions,
                "raw_response": raw_resp,
            }
            for dst in (os.path.join(run_dir, f"{bid}.json"), os.path.join(latest_batches_dir, f"{bid}.json")):
                with open(dst, "w", encoding="utf-8") as f:
                    json.dump(batch_record, f, indent=2)

            if not args.fixture and not b.get("cache_hit"):  # [ORACLE-ENGINE-HOOK] ModeA-SleepSkip
                time.sleep(1.5)

        results_doc = {
            "suite_version": AUDIT_SUITE_VERSION,
            "timestamp": ts,
            "mode": "static_triage",
            "model": active_model,
            "repo_root": repo_root,
            "rules_sha256": docs["rules_sha"],
            "hw_ref_sha256": docs["hw_ref_sha"],
            "total_seeds": scan_data["total_seeds"],
            "decisions": all_decisions,
        }
        res_run = os.path.join(run_dir, "triage_results.json")
        res_latest = os.path.join(out_dir, "triage_results_latest.json")
        for p in (res_run, res_latest):
            with open(p, "w", encoding="utf-8") as f:
                json.dump(results_doc, f, indent=2)

        confirmed_only = [d for d in all_decisions if str(d.get("verdict", "")).upper() == "CONFIRMED"]
        sarif_run = os.path.join(out_dir, f"triage_findings_{ts}.sarif.json")
        sarif_latest = os.path.join(out_dir, "triage_findings_latest.sarif.json")
        write_sarif_report(sarif_run, "MultiFX-ModeA-StaticTriage", rules, confirmed_only)
        shutil.copy2(sarif_run, sarif_latest)

        md_run = os.path.join(out_dir, f"triage_report_{ts}.md")
        md_latest = os.path.join(out_dir, "triage_report_latest.md")
        write_triage_markdown(
            md_run,
            {
                "date": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "mode": "FIXTURE" if args.fixture else "LIVE-MLX",
                "model": active_model,
                "api_base": args.api_base,
                "target_total_tokens": args.target_total_tokens,
                "repo_root": repo_root,
                "rules_sha": docs["rules_sha"],
                "hw_ref_sha": docs["hw_ref_sha"],
            },
            scan_data,
            batches,
            all_decisions,
        )
        shutil.copy2(md_run, md_latest)

        print(f"[OK] Mode A JSON results:  {res_latest}")
        print(f"[OK] Mode A SARIF 2.1.0:   {sarif_latest}")
        print(f"[OK] Mode A Markdown:      {md_latest}")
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
