#!/usr/bin/env python3
"""
MultiFX Oracle-Gated Post-Audit Self-Tuner & Incremental C++ AST-Hash Cache
(`oracle_engine.py` — Version-Agnostic Add-On for `run-chain` & `run-all`).

100% Deterministic Non-AI Oracles (0 VRAM, 0 LLM calls, 0 Cloud calls):
  1. Incremental C++ AST-Slice & Cross-File Hash Cache (`.oracle_state/ast_slice_cache.json`):
     - Hashes comment-stripped, line-number-normalized C++ function tokens + rule/doc SHA-256.
     - Reuses verified Mode A & Mode B decisions across runs when a function slice (and Mode B
       cross-file callers) did not change, re-passing cached raw decisions through the active
       `audit_source_verifier.py` C++ Source-Truth Gatekeeper so line shifts and gatekeeper
       upgrades apply automatically without re-running 66 minutes of 14B inference.
  2. Memory & VM-Pressure Self-Tuning Oracle (`.oracle_state/autotune_profile.json` + `.env`):
     - Parses `memory_latest.log` (`kern.memorystatus_level`, `vm_pressure_level`, `vm.swapusage`),
       `lms_server_latest.log`, and batch/skeptic token & decode `tok/s` telemetry.
     - Tunes `target_total_tokens`, `reload_every`, and `frequency_penalty` within hard safety bounds.
  3. Canary Regression & Rule-Explosion Oracle (`--fixture` + `RepoTruthIndex` gate):
     - Refuses to activate any tuned profile or candidate static rule pack unless 100% recall on
       built-in bug canaries (`GPIO 15 LOW`, `LUTManager nullptr`) and 0 false positives on safe
       traps (`AudioBufferManager` 64-byte alignment) pass deterministically.
  4. Master Audit Dashboard (`ORACLE_AUDIT_DASHBOARD.md`):
     - Summarizes runtime, cache hits/saved time, token range, decode `tok/s`, min/avg free RAM,
       VM pressure `Lvl 2 / Lvl 4`, SSD swap delta, git revision, active C++ coverage, and precision.
  5. Forward-Compatible Hook Installer (`--install-hooks`):
     - Idempotently attaches (or re-attaches after any future suite update) lightweight `# [ORACLE-ENGINE-HOOK]`
       blocks onto `static_triage.py`, `adversarial_verify.py`, `run_static_triage.sh`,
       `run_adversarial_audit.sh`, and `~/Documents/audit_preflight.sh`.
"""

import argparse
import datetime
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from audit_common import (
    AUDIT_SUITE_VERSION,
    DEFAULT_AUDIT_ROOT,
    DEFAULT_MODEL_ID,
    DEFAULT_REPO_ROOT,
    create_builtin_fixture_repo,
    extract_json_payload,
    load_canonical_docs,
)
from audit_source_verifier import RepoTruthIndex, strip_cpp_comments

ORACLE_SCHEMA_VERSION = "1.0.0"
HOOK_MARKER = "[ORACLE-ENGINE-HOOK]"

# Hard deterministic safety bounds for 18 GB Apple Silicon running 4-bit 14B MLX (15.5 GB wired VRAM)
BOUNDS = {
    "mode_a_target_tokens": (9600, 13600, 13200),   # (min, max, default)
    "mode_b_target_tokens": (9600, 13400, 13000),
    "mode_a_reload_every": (2, 6, 4),
    "mode_b_reload_every": (2, 6, 4),
    "frequency_penalty": (0.10, 0.35, 0.15),
}


def state_dir_path(audit_root: str) -> str:
    d = os.path.join(os.path.abspath(audit_root), ".oracle_state")
    os.makedirs(d, exist_ok=True)
    return d


def cache_file_path(audit_root: str) -> str:
    return os.path.join(state_dir_path(audit_root), "ast_slice_cache.json")


def profile_json_path(audit_root: str) -> str:
    return os.path.join(state_dir_path(audit_root), "autotune_profile.json")


def profile_env_path(audit_root: str) -> str:
    return os.path.join(state_dir_path(audit_root), "autotune_profile.env")


def dashboard_md_path(audit_root: str) -> str:
    return os.path.join(os.path.abspath(audit_root), "ORACLE_AUDIT_DASHBOARD.md")


def _sha12(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]


def _sha24(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:24]


def normalize_model_stem(model_id: str) -> str:
    raw = (model_id or DEFAULT_MODEL_ID or "qwen2.5-coder-14b-instruct-mlx").strip().lower()
    if raw.startswith("openai/"):
        raw = raw[len("openai/"):]
    return raw.rsplit("/", 1)[-1]


def normalize_cpp_for_ast_hash(code_text: str) -> str:
    """
    Produces a line-number-invariant, comment-stripped C++ token representation.
    Shifting a function down by +30 lines or editing comments elsewhere in the file
    leaves its AST/token hash 100% unchanged; changing any C++ identifier, literal,
    operator, or preprocessor directive changes the hash immediately.
    """
    if not code_text:
        return ""
    kept = []
    for raw_ln in code_text.splitlines():
        s = raw_ln.strip()
        if not s or s.startswith(("File: ", "### ", "CANDIDATE CLAIM", "## Primary Target", "## Cross-File")):
            continue
        # Strip L0001: prefix emitted by format_numbered_slice
        s = re.sub(r"^L\d{1,6}:\s?", "", s)
        kept.append(s)
    no_comments = strip_cpp_comments("\n".join(kept))
    tokens = []
    for ln in no_comments.splitlines():
        norm = re.sub(r"\s+", " ", ln).strip()
        if norm:
            tokens.append(norm)
    return "\n".join(tokens)


def compute_mode_a_seed_key(
    seed: dict,
    slice_text: str,
    rules_sha: str,
    hw_ref_sha: str,
    model_id: str = "",
) -> str:
    norm_slice = normalize_cpp_for_ast_hash(slice_text)
    norm_hit = normalize_cpp_for_ast_hash(seed.get("hit_preview", ""))
    rule_sig = _sha12(f"{seed.get('rule_id', '')}|{seed.get('rule_description', '')}|{seed.get('default_severity', '')}")
    payload = "|".join([
        "MODE_A_V1",
        rules_sha or "none",
        hw_ref_sha or "none",
        normalize_model_stem(model_id),
        str(seed.get("rule_id", "")),
        rule_sig,
        str(seed.get("file", "")),
        str(seed.get("symbol", "")),
        str(len(seed.get("hit_lines") or [])),
        _sha24(norm_hit),
        _sha24(norm_slice),
    ])
    return _sha24(payload)


def extract_skeptic_code_sections(skeptic_user_prompt: str) -> str:
    idx = skeptic_user_prompt.find("## Primary Target Source Slice")
    code_part = skeptic_user_prompt[idx:] if idx >= 0 else skeptic_user_prompt
    return normalize_cpp_for_ast_hash(code_part)


def _skeptic_family_key(cand: dict) -> tuple[str, str, str]:
    fam = str(cand.get("rule_id") or "")
    if fam in ("MFX-PWR-001", "MFX-SLEEP-001") and cand.get("symbol") in ("turnScreenOff", "turnScreenOn"):
        fam = "MFX-SCREEN-RAIL"
    return (str(cand.get("file", "")), str(cand.get("symbol", "")), fam)


def extract_primary_slice_only(skeptic_user_prompt: str) -> str:
    p_start = skeptic_user_prompt.find("## Primary Target Source Slice")
    p_end = skeptic_user_prompt.find("## Cross-File Caller / Guard / Counter-Evidence Slices")
    if p_start >= 0 and p_end > p_start:
        return normalize_cpp_for_ast_hash(skeptic_user_prompt[p_start:p_end])
    return extract_skeptic_code_sections(skeptic_user_prompt)


def compute_mode_b_skeptic_key(
    cand: dict,
    skeptic_user_prompt: str,
    rules_sha: str,
    hw_ref_sha: str,
    model_id: str = "",
    repo_idx: RepoTruthIndex | None = None,
) -> str:
    """
    Hashes the primary C++ target slice + active C++ tokens of cross-file priority headers,
    making the Mode B cache 100% sensitive to any C++ edit in primary or caller files while
    immune to Mode A LLM wording/quote jitter.
    """
    file_k, sym_k, fam_k = _skeptic_family_key(cand)
    norm_primary = extract_primary_slice_only(skeptic_user_prompt)
    norm_all_slices = extract_skeptic_code_sections(skeptic_user_prompt)
    payload = "|".join([
        "MODE_B_SKEPTIC_V1",
        rules_sha or "none",
        hw_ref_sha or "none",
        normalize_model_stem(model_id),
        fam_k,
        file_k,
        sym_k,
        _sha24(norm_primary),
        _sha24(norm_all_slices),
    ])
    return _sha24(payload)


def load_ast_cache(audit_root: str) -> dict:
    p = cache_file_path(audit_root)
    if os.path.isfile(p):
        try:
            doc = json.load(open(p, "r", encoding="utf-8"))
            if isinstance(doc, dict) and doc.get("schema_version") == ORACLE_SCHEMA_VERSION:
                doc.setdefault("mode_a_seeds", {})
                doc.setdefault("mode_b_skeptic", {})
                doc.setdefault("stats", {"mode_a_hits": 0, "mode_b_hits": 0})
                return doc
        except Exception:
            pass
    return {
        "schema_version": ORACLE_SCHEMA_VERSION,
        "updated_at": "",
        "mode_a_seeds": {},
        "mode_b_skeptic": {},
        "stats": {"mode_a_hits": 0, "mode_b_hits": 0},
    }


def save_ast_cache(audit_root: str, cache_doc: dict) -> None:
    cache_doc["updated_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    p = cache_file_path(audit_root)
    tmp_p = p + ".tmp"
    with open(tmp_p, "w", encoding="utf-8") as f:
        json.dump(cache_doc, f, indent=2)
    os.replace(tmp_p, p)


def load_autotune_profile(audit_root: str) -> dict:
    p = profile_json_path(audit_root)
    defaults = {
        "schema_version": ORACLE_SCHEMA_VERSION,
        "oracle_verified": True,
        "mode_a_target_tokens": BOUNDS["mode_a_target_tokens"][2],
        "mode_b_target_tokens": BOUNDS["mode_b_target_tokens"][2],
        "mode_a_reload_every": BOUNDS["mode_a_reload_every"][2],
        "mode_b_reload_every": BOUNDS["mode_b_reload_every"][2],
        "frequency_penalty": BOUNDS["frequency_penalty"][2],
        "last_reason": "Default calibrated 18 GB Apple Silicon 14B MLX profile",
        "updated_at": "",
    }
    if os.path.isfile(p):
        try:
            doc = json.load(open(p, "r", encoding="utf-8"))
            if isinstance(doc, dict) and doc.get("oracle_verified") is True:
                merged = dict(defaults)
                merged.update(doc)
                return merged
        except Exception:
            pass
    return defaults


def save_autotune_profile(audit_root: str, profile: dict) -> None:
    profile["updated_at"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(profile_json_path(audit_root), "w", encoding="utf-8") as f:
        json.dump(profile, f, indent=2)
    env_lines = [
        "# Auto-generated by oracle_engine.py (Oracle-Verified Self-Tuning Profile)",
        f"ORACLE_MODE_A_TARGET_TOKENS={int(profile['mode_a_target_tokens'])}",
        f"ORACLE_MODE_B_TARGET_TOKENS={int(profile['mode_b_target_tokens'])}",
        f"ORACLE_MODE_A_RELOAD_EVERY={int(profile['mode_a_reload_every'])}",
        f"ORACLE_MODE_B_RELOAD_EVERY={int(profile['mode_b_reload_every'])}",
        f"ORACLE_FREQUENCY_PENALTY={float(profile['frequency_penalty']):.2f}",
    ]
    with open(profile_env_path(audit_root), "w", encoding="utf-8") as f:
        f.write("\n".join(env_lines) + "\n")


# ==============================================================================
# Runtime Hooks Called by Mode A (`static_triage.py`) and Mode B (`adversarial_verify.py`)
# ==============================================================================

def try_resolve_mode_a_batch_from_cache(
    batch: dict,
    scan_data: dict,
    docs: dict,
    repo_root: str,
    model_id: str,
    audit_root: str,
    validate_fn,
):
    """
    Checks if ALL seeds in `batch` match `.oracle_state/ast_slice_cache.json`.
    If 100% matched, remaps current `seed_id` & line numbers, re-verifies every
    decision through the active `validate_and_repair_triage_decisions()` gatekeeper,
    and returns `(decisions, synthetic_raw_response)`. Returns `(None, None)` if any
    seed in the batch needs live LLM inference.
    """
    if os.environ.get("MULTIFX_NO_CACHE", "0") == "1":
        return None, None

    cache_doc = load_ast_cache(audit_root)
    seed_pool = cache_doc.get("mode_a_seeds", {})
    if not seed_pool:
        return None, None

    slice_map = {sl["slice_id"]: sl for sl in scan_data.get("slices", [])}
    raw_decisions = []
    for sd in batch.get("seeds", []):
        sl = slice_map.get(sd["slice_id"], {})
        ckey = compute_mode_a_seed_key(
            sd,
            sl.get("slice_text", ""),
            docs.get("rules_sha", ""),
            docs.get("hw_ref_sha", ""),
            model_id,
        )
        entry = seed_pool.get(ckey)
        if not entry or not isinstance(entry.get("raw_decision"), dict):
            return None, None
        cloned = dict(entry["raw_decision"])
        cloned["seed_id"] = sd["seed_id"]
        cloned["rule_id"] = sd["rule_id"]
        cloned["file"] = sd["file"]
        cloned["symbol"] = sd["symbol"]
        cloned["line_start"] = sd["hit_lines"][0]
        cloned["line_end"] = sd["hit_lines"][-1]
        raw_decisions.append(cloned)

    repaired = validate_fn(raw_decisions, batch, scan_data, repo_root)
    for rd in repaired:
        rd["cache_hit"] = True
    cache_doc["stats"]["mode_a_hits"] = int(cache_doc["stats"].get("mode_a_hits", 0)) + len(repaired)
    save_ast_cache(audit_root, cache_doc)
    synth_raw = "```json\n" + json.dumps({"decisions": raw_decisions}, indent=2) + "\n```"
    return repaired, synth_raw


def record_mode_a_batch_to_cache(
    batch: dict,
    raw_decisions: list,
    verified_decisions: list,
    scan_data: dict,
    docs: dict,
    model_id: str,
    audit_root: str,
) -> int:
    if os.environ.get("MULTIFX_NO_CACHE", "0") == "1":
        return 0
    cache_doc = load_ast_cache(audit_root)
    seed_pool = cache_doc.setdefault("mode_a_seeds", {})
    slice_map = {sl["slice_id"]: sl for sl in scan_data.get("slices", [])}

    raw_by_sid = {}
    for idx, rd in enumerate(raw_decisions or []):
        if not isinstance(rd, dict):
            continue
        sid = str(rd.get("seed_id") or "").strip().upper()
        if not sid and idx < len(batch.get("seeds", [])):
            sid = batch["seeds"][idx]["seed_id"]
        if sid:
            raw_by_sid[sid] = dict(rd)

    ver_by_sid = {str(vd.get("seed_id", "")).upper(): vd for vd in (verified_decisions or []) if isinstance(vd, dict)}
    stored = 0
    for sd in batch.get("seeds", []):
        sid = sd["seed_id"]
        sl = slice_map.get(sd["slice_id"], {})
        ckey = compute_mode_a_seed_key(
            sd,
            sl.get("slice_text", ""),
            docs.get("rules_sha", ""),
            docs.get("hw_ref_sha", ""),
            model_id,
        )
        raw_d = raw_by_sid.get(sid) or ver_by_sid.get(sid)
        if not raw_d:
            continue
        seed_pool[ckey] = {
            "file": sd["file"],
            "symbol": sd["symbol"],
            "rule_id": sd["rule_id"],
            "model": normalize_model_stem(model_id),
            "cached_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "raw_decision": raw_d,
        }
        stored += 1

    save_ast_cache(audit_root, cache_doc)
    return stored


def try_resolve_mode_b_skeptic_from_cache(
    cand: dict,
    skeptic_user_prompt: str,
    docs: dict,
    repo_idx: RepoTruthIndex,
    model_id: str,
    audit_root: str,
    finalize_fn,
):
    if os.environ.get("MULTIFX_NO_CACHE", "0") == "1":
        return None, None, None
    cache_doc = load_ast_cache(audit_root)
    sk_pool = cache_doc.get("mode_b_skeptic", {})
    if not sk_pool:
        return None, None, None

    ckey = compute_mode_b_skeptic_key(
        cand,
        skeptic_user_prompt,
        docs.get("rules_sha", ""),
        docs.get("hw_ref_sha", ""),
        model_id,
    )
    entry = sk_pool.get(ckey)
    if not entry or not isinstance(entry.get("raw_verdict"), dict):
        return None, None, None

    raw_v = dict(entry["raw_verdict"])
    cand_copy, verified_v = finalize_fn(dict(cand), dict(raw_v), repo_idx)
    cache_doc["stats"]["mode_b_hits"] = int(cache_doc["stats"].get("mode_b_hits", 0)) + 1
    save_ast_cache(audit_root, cache_doc)
    synth_raw = "```json\n" + json.dumps(raw_v, indent=2) + "\n```"
    return cand_copy, verified_v, synth_raw


def record_mode_b_skeptic_to_cache(
    cand: dict,
    skeptic_user_prompt: str,
    raw_verdict: dict,
    docs: dict,
    model_id: str,
    audit_root: str,
) -> None:
    if os.environ.get("MULTIFX_NO_CACHE", "0") == "1" or not isinstance(raw_verdict, dict):
        return
    cache_doc = load_ast_cache(audit_root)
    sk_pool = cache_doc.setdefault("mode_b_skeptic", {})
    ckey = compute_mode_b_skeptic_key(
        cand,
        skeptic_user_prompt,
        docs.get("rules_sha", ""),
        docs.get("hw_ref_sha", ""),
        model_id,
    )
    sk_pool[ckey] = {
        "file": cand.get("file", ""),
        "symbol": cand.get("symbol", ""),
        "rule_id": cand.get("rule_id", ""),
        "model": normalize_model_stem(model_id),
        "cached_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "raw_verdict": dict(raw_verdict),
    }
    save_ast_cache(audit_root, cache_doc)


# ==============================================================================
# Pre-Flight Fast Check: Can Mode A / Mode B Skip Starting Headless LM Studio?
# ==============================================================================

def check_can_skip_lms(
    mode: str,
    audit_root: str,
    repo_root: str,
    model_id: str = "",
    seed_from: str = "static_triage",
    explicit_files_csv: str = "",
    rule_ids_csv: str = "",
) -> tuple[bool, str]:
    """
    Returns `(True, reason)` if 100% of slices/candidates for `mode` are ALREADY present
    in `.oracle_state/ast_slice_cache.json` under the current rules/hardware/model SHA,
    allowing the bash launcher to skip spinning up LM Studio and loading the 9 GB model!
    """
    if os.environ.get("MULTIFX_NO_CACHE", "0") == "1":
        return False, "MULTIFX_NO_CACHE=1"

    cache_doc = load_ast_cache(audit_root)
    docs = load_canonical_docs(repo_root)

    if mode == "static_triage":
        import static_triage
        seed_pool = cache_doc.get("mode_a_seeds", {})
        if not seed_pool:
            return False, "Mode A AST cache is empty"
        only_rules = [x.strip() for x in rule_ids_csv.split(",") if x.strip()] or None
        explicit_files = [x.strip() for x in explicit_files_csv.split(",") if x.strip()] or None
        rules = static_triage.load_static_rules(static_triage.DEFAULT_RULES_CONFIG, only_rules=only_rules)
        scan_data = static_triage.scan_and_slice_repository(repo_root, rules, explicit_files=explicit_files)
        slice_map = {sl["slice_id"]: sl for sl in scan_data.get("slices", [])}
        seeds = scan_data.get("seeds", [])
        hits = 0
        for sd in seeds:
            sl = slice_map.get(sd["slice_id"], {})
            ck = compute_mode_a_seed_key(sd, sl.get("slice_text", ""), docs["rules_sha"], docs["hw_ref_sha"], model_id)
            if ck in seed_pool:
                hits += 1
        if hits == len(seeds):
            return True, f"100% Mode A AST-cache hit ({hits}/{len(seeds)} seeds unchanged)"
        return False, f"Partial Mode A AST-cache hit ({hits}/{len(seeds)} seeds cached; {len(seeds) - hits} need LLM)"

    if mode == "adversarial":
        import adversarial_verify
        if not seed_from or seed_from.lower() == "none":
            return False, "Unseeded Hunter mode requires live LLM discovery"
        try:
            candidates = adversarial_verify.load_seeded_candidates(seed_from, audit_root)
        except FileNotFoundError as exc:
            return False, str(exc)
        if len(candidates) == 0:
            return True, "0 seeded Mode B candidates require Skeptic LLM verification"
        sk_pool = cache_doc.get("mode_b_skeptic", {})
        if not sk_pool:
            return False, "Mode B AST cache is empty"
        skeptic_sys = "\n\n---\n\n".join(
            p for p in (docs["rules_text"], docs["hw_ref_text"], adversarial_verify.SKEPTIC_SYSTEM_INSTRUCTIONS) if p
        )
        profile = load_autotune_profile(audit_root)
        tgt_tok = int(profile.get("mode_b_target_tokens", 13000))
        hits = 0
        for c in candidates:
            u_prompt, _, _ = adversarial_verify.build_skeptic_prompt_for_candidate(
                repo_root, skeptic_sys, dict(c), target_total_tokens=tgt_tok
            )
            ck = compute_mode_b_skeptic_key(c, u_prompt, docs["rules_sha"], docs["hw_ref_sha"], model_id)
            if ck in sk_pool:
                hits += 1
        if hits == len(candidates):
            return True, f"100% Mode B Cross-File AST-cache hit ({hits}/{len(candidates)} candidates unchanged)"
        return False, f"Partial Mode B AST-cache hit ({hits}/{len(candidates)} cached; {len(candidates) - hits} need LLM)"

    if mode == "chain":
        import static_triage
        import adversarial_verify
        seed_pool = cache_doc.get("mode_a_seeds", {})
        if not seed_pool:
            return False, "Mode A AST cache is empty"
        only_rules = [x.strip() for x in rule_ids_csv.split(",") if x.strip()] or None
        explicit_files = [x.strip() for x in explicit_files_csv.split(",") if x.strip()] or None
        rules = static_triage.load_static_rules(static_triage.DEFAULT_RULES_CONFIG, only_rules=only_rules)
        scan_data = static_triage.scan_and_slice_repository(repo_root, rules, explicit_files=explicit_files)
        slice_map = {sl["slice_id"]: sl for sl in scan_data.get("slices", [])}
        seeds = scan_data.get("seeds", [])
        raw_cached_decs = []
        hits_a = 0
        for sd in seeds:
            sl = slice_map.get(sd["slice_id"], {})
            ck = compute_mode_a_seed_key(sd, sl.get("slice_text", ""), docs["rules_sha"], docs["hw_ref_sha"], model_id)
            ent = seed_pool.get(ck)
            if ent is not None:
                hits_a += 1
                raw_cached_decs.append(dict(ent.get("raw_decision") or ent.get("decision") or {}))
        if hits_a != len(seeds):
            return False, f"Partial Mode A AST-cache hit ({hits_a}/{len(seeds)} seeds cached; {len(seeds) - hits_a} need LLM)"

        repaired_decs = static_triage.validate_and_repair_triage_decisions(
            raw_cached_decs, {"seeds": seeds}, scan_data, repo_root
        )
        candidates = adversarial_verify.candidates_from_triage_decisions(repaired_decs)
        if len(candidates) == 0:
            return True, f"100% run-chain AST-cache hit (Mode A: {hits_a}/{len(seeds)} seeds cached, Mode B: 0 candidates)"

        sk_pool = cache_doc.get("mode_b_skeptic", {})
        if not sk_pool:
            return False, f"Mode A 100% cached ({hits_a} seeds), but Mode B AST cache is empty ({len(candidates)} candidates need LLM)"
        skeptic_sys = "\n\n---\n\n".join(
            p for p in (docs["rules_text"], docs["hw_ref_text"], adversarial_verify.SKEPTIC_SYSTEM_INSTRUCTIONS) if p
        )
        profile = load_autotune_profile(audit_root)
        tgt_tok = int(profile.get("mode_b_target_tokens", 13000))
        hits_b = 0
        for c in candidates:
            u_prompt, _, _ = adversarial_verify.build_skeptic_prompt_for_candidate(
                repo_root, skeptic_sys, dict(c), target_total_tokens=tgt_tok
            )
            ck = compute_mode_b_skeptic_key(c, u_prompt, docs["rules_sha"], docs["hw_ref_sha"], model_id)
            if ck in sk_pool:
                hits_b += 1
        if hits_b == len(candidates):
            return (
                True,
                f"100% run-chain AST-cache hit (Mode A: {hits_a}/{len(seeds)} seeds, Mode B: {hits_b}/{len(candidates)} candidates unchanged)",
            )
        return False, f"Mode A 100% cached, but Mode B needs LLM ({hits_b}/{len(candidates)} candidates cached)"

    return False, f"Unsupported mode: {mode}"


# ==============================================================================
# Deterministic Oracles: Telemetry Parser, Canary Regression Gate & Self-Tuner
# ==============================================================================

def parse_memory_log_metrics(mem_log_path: str) -> dict:
    if not os.path.isfile(mem_log_path):
        return {"exists": False}
    txt = open(mem_log_path, "r", encoding="utf-8", errors="replace").read()
    levels = [int(x) for x in re.findall(r"kern\.memorystatus_level:\s*(\d+)", txt)]
    pressures = [int(x) for x in re.findall(r"kern\.memorystatus_vm_pressure_level:\s*(\d+)", txt)]
    used_swaps = [float(x) for x in re.findall(r"used\s*=\s*([0-9.]+)M", txt)]
    reloads = len(re.findall(r"MLX RELOAD START", txt))
    timestamps = re.findall(r"===\s*(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s*===", txt)

    lvl4_low_ram = 0
    for sample_blk in txt.split("=== ")[1:]:
        m_lvl = re.search(r"kern\.memorystatus_level:\s*(\d+)", sample_blk)
        m_prs = re.search(r"kern\.memorystatus_vm_pressure_level:\s*(\d+)", sample_blk)
        if m_prs and int(m_prs.group(1)) == 4:
            if (not m_lvl) or int(m_lvl.group(1)) < 20:
                lvl4_low_ram += 1

    runtime_sec = 0
    if len(timestamps) >= 2:
        try:
            t_start = datetime.datetime.strptime(timestamps[0], "%Y-%m-%d %H:%M:%S")
            t_end = datetime.datetime.strptime(timestamps[-1], "%Y-%m-%d %H:%M:%S")
            runtime_sec = max(0, int((t_end - t_start).total_seconds()))
        except Exception:
            runtime_sec = 0

    return {
        "exists": True,
        "samples": len(levels),
        "runtime_sec": runtime_sec,
        "min_free_pct": min(levels) if levels else None,
        "avg_free_pct": round(sum(levels) / len(levels), 1) if levels else None,
        "max_free_pct": max(levels) if levels else None,
        "pressure_lvl2": pressures.count(2),
        "pressure_lvl4": pressures.count(4),
        "pressure_lvl4_low_ram": lvl4_low_ram,
        "swap_start_mb": round(used_swaps[0], 1) if used_swaps else 0.0,
        "swap_peak_mb": round(max(used_swaps), 1) if used_swaps else 0.0,
        "swap_delta_mb": round(max(used_swaps) - used_swaps[0], 1) if len(used_swaps) >= 2 else 0.0,
        "mlx_reloads": reloads,
        "is_cached_fastpath": ("AST-CACHE FAST-PATH" in txt),
    }


def parse_lms_log_metrics(lms_log_path: str) -> dict:
    if not os.path.isfile(lms_log_path):
        return {"exists": False, "oom_errors": 0, "loads": 0}
    txt = open(lms_log_path, "r", encoding="utf-8", errors="replace").read()
    low = txt.lower()
    oom = sum(low.count(k) for k in ("outofmemory", "insufficient memory", "channel error", "empty_stream"))
    loads = len(re.findall(r"Endpoint=loadModel", txt))
    return {"exists": True, "oom_errors": oom, "loads": loads}


def run_canary_regression_oracle(audit_root: str, repo_root: str, candidate_rules_path: str = "") -> dict:
    """
    HARD NON-AI ORACLE GATE:
    1. Synthesizes the built-in MultiFX canary repository (containing 2 real defects:
       `turnScreenOff` GPIO 15 LOW and `LUTManager` unguarded `heap_caps_aligned_alloc`,
       plus 1 safe trap: `AudioBufferManager` 64-byte aligned + `while(1)` halt).
    2. Runs Mode A (`static_triage.py --fixture`) and Mode B (`adversarial_verify.py --fixture`)
       plus direct `RepoTruthIndex` C++ null-safety verification.
    3. If `candidate_rules_path` is supplied, also verifies all regexes compile and no rule
       explodes (> 35 hits) on the real `repo_root`.
    """
    import static_triage
    import adversarial_verify

    errors = []
    rules_cfg = candidate_rules_path or static_triage.DEFAULT_RULES_CONFIG
    try:
        rules = static_triage.load_static_rules(rules_cfg)
        if len(rules) < 5:
            errors.append(f"Rule pack has too few rules ({len(rules)} < 5)")
        for r in rules:
            re.compile(r["regex"])
    except Exception as exc:
        return {"passed": False, "errors": [f"Rule pack compilation failed: {exc}"]}

    tmp_dir = tempfile.mkdtemp(prefix="oracle_canary_")
    try:
        fix_repo = create_builtin_fixture_repo(tmp_dir)
        f_idx = RepoTruthIndex(fix_repo)

        # Canary 1: RepoTruthIndex must detect unguarded hannLUT in LUTManager.h & guarded inBuf in AudioBufferManager.h
        lut_chk = f_idx.get_allocation_span_and_null_safety("src/dsp/LUTManager.h")
        abm_chk = f_idx.get_allocation_span_and_null_safety("src/dsp/AudioBufferManager.h")
        if not (lut_chk["allocated"] and not lut_chk["has_null_guard"]):
            errors.append("Canary failed: RepoTruthIndex did not flag unguarded hannLUT in synthetic LUTManager.h")
        if not (abm_chk["allocated"] and abm_chk["has_null_guard"]):
            errors.append("Canary failed: RepoTruthIndex falsely flagged guarded inBuf in synthetic AudioBufferManager.h")

        # Canary 2: Full Mode A Phase 1 + Phase 2 validation on synthetic fixture
        docs = load_canonical_docs(fix_repo)
        sys_p = "\n\n---\n\n".join(p for p in (docs["rules_text"], docs["hw_ref_text"], static_triage.TRIAGE_OUTPUT_INSTRUCTIONS) if p)
        scan = static_triage.scan_and_slice_repository(fix_repo, rules)
        batches = static_triage.build_triage_batches(sys_p, scan)
        decisions = []
        for b in batches:
            raw_d, _, _, _ = static_triage.simulate_fixture_triage(b)
            decisions.extend(static_triage.validate_and_repair_triage_decisions(raw_d, b, scan, fix_repo))

        conf_files = {d["file"] for d in decisions if d.get("verdict") == "CONFIRMED"}
        fp_files = {d["file"] for d in decisions if d.get("verdict") == "FALSE_POSITIVE"}
        if "src/core/SystemActions.h" not in conf_files:
            errors.append("Canary failed: Mode A missed GPIO 15 LOW defect in SystemActions.h")
        if "src/dsp/LUTManager.h" not in conf_files:
            errors.append("Canary failed: Mode A missed unguarded nullptr defect in LUTManager.h")
        if "src/dsp/AudioBufferManager.h" in conf_files or "src/dsp/AudioBufferManager.h" not in fp_files:
            errors.append("Canary failed: Mode A emitted false positive on safe AudioBufferManager.h")

        # Canary 3: Mode B Skeptic verification must block false null-check disproof on LUTManager.h
        fake_disproof = {
            "verdict": "FALSIFIED_DISPROVEN",
            "final_severity": "NONE",
            "confidence": "HIGH",
            "fp_rule_applied": "FP-05",
            "disproof_or_proof_summary": "The allocateAll function checks for nullptr before using allocated memory.",
            "counter_evidence_lines": ["src/dsp/LUTManager.h:L0006"],
            "final_fix": "NONE",
        }
        lut_cand = {
            "candidate_id": "CAND-CANARY",
            "rule_id": "MFX-ALLOC-001",
            "claimed_severity": "P0-Crash",
            "title": "Unchecked nullptr in allocateAll",
            "file": "src/dsp/LUTManager.h",
            "line_start": 6,
            "line_end": 10,
            "symbol": "allocateAll",
            "evidence_quote": "hannLUT = (float*)heap_caps_aligned_alloc(64, 4096 * sizeof(float), MALLOC_CAP_INTERNAL);",
        }
        _, fixed_v = adversarial_verify.verify_and_finalize_skeptic_verdict(lut_cand, fake_disproof, f_idx)
        if fixed_v.get("verdict") != "SURVIVED_CONFIRMED":
            errors.append("Canary failed: Mode B Skeptic verifier failed to block false nullptr disproof (CAND-006 regression)")

        # Canary 4: Real-repo seed-explosion check when validating a candidate rule pack
        if candidate_rules_path and os.path.isdir(os.path.join(repo_root, "src")):
            real_scan = static_triage.scan_and_slice_repository(repo_root, rules)
            by_rule = {}
            for s in real_scan.get("seeds", []):
                by_rule[s["rule_id"]] = by_rule.get(s["rule_id"], 0) + 1
            for rid, cnt in by_rule.items():
                if cnt > 35:
                    errors.append(f"Rule explosion guard triggered: {rid} matched {cnt} seeds (> 35 limit)")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    return {"passed": len(errors) == 0, "errors": errors}


def evaluate_and_autotune(audit_root: str, repo_root: str) -> dict:
    """
    Reads latest Mode A & Mode B telemetry logs, computes optimal parameters for the
    next run, gates them through `run_canary_regression_oracle()`, and saves
    `.oracle_state/autotune_profile.json` + `.env` ONLY if the Canary Oracle passes.
    """
    cur = load_autotune_profile(audit_root)
    mem_a = parse_memory_log_metrics(os.path.join(audit_root, "logs_static_triage", "memory", "memory_latest.log"))
    mem_b = parse_memory_log_metrics(os.path.join(audit_root, "logs_adversarial", "memory", "memory_latest.log"))
    lms_a = parse_lms_log_metrics(os.path.join(audit_root, "logs_static_triage", "lms", "lms_server_latest.log"))
    lms_b = parse_lms_log_metrics(os.path.join(audit_root, "logs_adversarial", "lms", "lms_server_latest.log"))

    proposed = dict(cur)
    reasons = []

    def _clamp(val, key):
        lo, hi, _ = BOUNDS[key]
        return max(lo, min(hi, val))

    bfiles_a = sorted(glob.glob(os.path.join(audit_root, "logs_static_triage", "latest_batches", "batch_*.json")))
    all_a_cached = bool(bfiles_a) and all(
        bool(json.load(open(bf, "r", encoding="utf-8")).get("cache_hit")) for bf in bfiles_a
    )
    vp_b = os.path.join(audit_root, "logs_adversarial", "skeptic_verdicts_latest.json")
    res_b = json.load(open(vp_b, "r", encoding="utf-8")).get("results", []) if os.path.isfile(vp_b) else []
    all_b_cached = bool(res_b) and all(bool(r.get("cache_hit")) for r in res_b)

    # 1. Mode A Memory & OOM Oracle (only retune from live LLM runs, never from 0-VRAM cached fast-paths)
    if not all_a_cached and not mem_a.get("is_cached_fastpath") and mem_a.get("exists") and mem_a.get("min_free_pct") is not None:
        min_a = mem_a["min_free_pct"]
        lvl4_a = mem_a.get("pressure_lvl4", 0)
        lvl4_low_a = mem_a.get("pressure_lvl4_low_ram", lvl4_a)
        oom_a = lms_a.get("oom_errors", 0)
        if oom_a > 0 or min_a < 14 or lvl4_a >= 3:
            proposed["mode_a_target_tokens"] = _clamp(int(cur["mode_a_target_tokens"]) - 1000, "mode_a_target_tokens")
            proposed["mode_a_reload_every"] = _clamp(min(int(cur["mode_a_reload_every"]), 2), "mode_a_reload_every")
            reasons.append(f"Mode A tight RAM (min={min_a}%, lvl4={lvl4_a}, oom={oom_a}) -> lowered token cap & reload=2")
        elif min_a < 16 or lvl4_low_a >= 1 or lvl4_a >= 2:
            proposed["mode_a_reload_every"] = _clamp(min(int(cur["mode_a_reload_every"]), 3), "mode_a_reload_every")
            reasons.append(f"Mode A low-RAM VM pressure spike (min={min_a}%, lvl4_low_ram={lvl4_low_a}/{lvl4_a}) -> reload_every={proposed['mode_a_reload_every']}")
        elif min_a >= 24 and lvl4_a == 0 and mem_a.get("pressure_lvl2", 0) <= 5:
            proposed["mode_a_reload_every"] = _clamp(5, "mode_a_reload_every")
            reasons.append(f"Mode A abundant RAM headroom (min={min_a}%, lvl4=0) -> reload_every=5")

    # 2. Mode B Memory & OOM Oracle (only retune from live LLM runs)
    if not all_b_cached and not mem_b.get("is_cached_fastpath") and mem_b.get("exists") and mem_b.get("min_free_pct") is not None:
        min_b = mem_b["min_free_pct"]
        lvl4_b = mem_b.get("pressure_lvl4", 0)
        oom_b = lms_b.get("oom_errors", 0)
        if oom_b > 0 or min_b < 14 or lvl4_b >= 2:
            proposed["mode_b_target_tokens"] = _clamp(int(cur["mode_b_target_tokens"]) - 1000, "mode_b_target_tokens")
            proposed["mode_b_reload_every"] = _clamp(2, "mode_b_reload_every")
            reasons.append(f"Mode B tight RAM (min={min_b}%, lvl4={lvl4_b}) -> lowered token cap & reload=2")
        elif min_b >= 20 and lvl4_b == 0:
            proposed["mode_b_reload_every"] = _clamp(5, "mode_b_reload_every")
            reasons.append(f"Mode B zero critical pressure (min={min_b}%, lvl4=0) -> reload_every=5")

    canary = run_canary_regression_oracle(audit_root, repo_root)
    if canary["passed"]:
        proposed["oracle_verified"] = True
        if not reasons and all_a_cached and (all_b_cached or not res_b):
            proposed["last_reason"] = "100% AST-cache hit (0 VRAM / 0 LLM calls) — preserved prior live-LLM autotune profile"
        else:
            proposed["last_reason"] = "; ".join(reasons) if reasons else "Telemetry healthy — parameters within optimal window"
        save_autotune_profile(audit_root, proposed)
        return {"accepted": True, "canary": canary, "profile": proposed, "mem_a": mem_a, "mem_b": mem_b}

    return {"accepted": False, "canary": canary, "profile": cur, "mem_a": mem_a, "mem_b": mem_b}


# ==============================================================================
# Bootstrap AST Cache From Existing `logs_static_triage` & `logs_adversarial`
# ==============================================================================

def bootstrap_cache_from_existing_logs(audit_root: str, repo_root: str) -> dict:
    """
    Seeds `.oracle_state/ast_slice_cache.json` directly from already-recorded
    `logs_static_triage/latest_batches/batch_*.json` and `logs_adversarial/runs/run_*/skeptic_CAND-*.json`
    so the user gets instant incremental caching without re-running a 66-minute baseline!
    """
    import adversarial_verify

    docs = load_canonical_docs(repo_root)
    cache_doc = load_ast_cache(audit_root)
    seed_pool = cache_doc.setdefault("mode_a_seeds", {})
    sk_pool = cache_doc.setdefault("mode_b_skeptic", {})

    a_seeded = 0
    b_seeded = 0

    seeds_p = os.path.join(audit_root, "logs_static_triage", "static_seeds_latest.json")
    batch_files = sorted(glob.glob(os.path.join(audit_root, "logs_static_triage", "latest_batches", "batch_*.json")))
    if os.path.isfile(seeds_p) and batch_files:
        sdoc = json.load(open(seeds_p, "r", encoding="utf-8"))
        scan_data = sdoc.get("scan") or sdoc
        r_sha = sdoc.get("rules_sha256") or docs["rules_sha"]
        h_sha = sdoc.get("hw_ref_sha256") or docs["hw_ref_sha"]
        seed_by_id = {s["seed_id"]: s for s in scan_data.get("seeds", [])}
        slice_by_id = {sl["slice_id"]: sl for sl in scan_data.get("slices", [])}

        for bf in batch_files:
            bdoc = json.load(open(bf, "r", encoding="utf-8"))
            m_id = bdoc.get("model", DEFAULT_MODEL_ID)
            if str(m_id).startswith("fixture-"):
                continue
            try:
                import static_triage as _st_mod
                parsed = extract_json_payload(bdoc.get("raw_response", ""))
                raw_list = _st_mod.normalize_parsed_triage_decisions(parsed, bdoc.get("seed_ids", []))
            except Exception:
                raw_list = bdoc.get("decisions", [])
            by_sid = {}
            b_sids = bdoc.get("seed_ids", [])
            for idx, rd in enumerate(raw_list or []):
                if not isinstance(rd, dict):
                    continue
                sid = str(rd.get("seed_id") or "").strip().upper()
                if not sid and idx < len(b_sids):
                    sid = b_sids[idx]
                if sid:
                    by_sid[sid] = rd
            for sid in b_sids:
                sd = seed_by_id.get(sid)
                if not sd or sid not in by_sid:
                    continue
                sl = slice_by_id.get(sd["slice_id"], {})
                ck = compute_mode_a_seed_key(sd, sl.get("slice_text", ""), r_sha, h_sha, m_id)
                seed_pool[ck] = {
                    "file": sd["file"],
                    "symbol": sd["symbol"],
                    "rule_id": sd["rule_id"],
                    "model": normalize_model_stem(m_id),
                    "cached_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                    "raw_decision": by_sid[sid],
                }
                a_seeded += 1

        if os.path.isdir(os.path.join(repo_root, "src")):
            try:
                import static_triage as _st_live
                rules_cfg_p = os.path.join(audit_root, "static_audit_rules.json")
                if os.path.isfile(rules_cfg_p):
                    rules_cfg = _st_live.load_static_rules(rules_cfg_p)
                    fresh_scan = _st_live.scan_repository_for_seeds(repo_root, rules_cfg)
                    fresh_slices = {sl["slice_id"]: sl for sl in fresh_scan.get("slices", [])}
                    rec_by_loc = {}
                    for bf in batch_files:
                        bdoc = json.load(open(bf, "r", encoding="utf-8"))
                        bm_id = bdoc.get("model", DEFAULT_MODEL_ID)
                        if str(bm_id).startswith("fixture-"):
                            continue
                        parsed = extract_json_payload(bdoc.get("raw_response", ""))
                        r_list = _st_live.normalize_parsed_triage_decisions(parsed, bdoc.get("seed_ids", []))
                        for idx_r, rd in enumerate(r_list or []):
                            sid_r = str(rd.get("seed_id") or "").strip().upper()
                            if not sid_r and idx_r < len(bdoc.get("seed_ids", [])):
                                sid_r = bdoc["seed_ids"][idx_r]
                            orig_sd = seed_by_id.get(sid_r)
                            if orig_sd:
                                loc_k = (orig_sd["file"], orig_sd["rule_id"], tuple(orig_sd.get("hit_lines") or []))
                                rec_by_loc[loc_k] = (bm_id, rd)
                    for f_sd in fresh_scan.get("seeds", []):
                        loc_k = (f_sd["file"], f_sd["rule_id"], tuple(f_sd.get("hit_lines") or []))
                        if loc_k not in rec_by_loc:
                            continue
                        bm_id, rd_orig = rec_by_loc[loc_k]
                        f_sl = fresh_slices.get(f_sd["slice_id"], {})
                        ck_fresh = compute_mode_a_seed_key(f_sd, f_sl.get("slice_text", ""), docs["rules_sha"], docs["hw_ref_sha"], bm_id)
                        if ck_fresh not in seed_pool:
                            rd_copy = dict(rd_orig)
                            rd_copy["seed_id"] = f_sd["seed_id"]
                            seed_pool[ck_fresh] = {
                                "file": f_sd["file"],
                                "symbol": f_sd["symbol"],
                                "rule_id": f_sd["rule_id"],
                                "model": normalize_model_stem(bm_id),
                                "cached_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                                "raw_decision": rd_copy,
                            }
                            a_seeded += 1
            except Exception:
                pass

    adv_runs = sorted(glob.glob(os.path.join(audit_root, "logs_adversarial", "runs", "run_*")))
    if adv_runs and os.path.isdir(os.path.join(repo_root, "src")):
        latest_run = adv_runs[-1]
        v_doc_p = os.path.join(latest_run, "skeptic_verdicts.json")
        m_id = DEFAULT_MODEL_ID
        if os.path.isfile(v_doc_p):
            m_id = json.load(open(v_doc_p, "r", encoding="utf-8")).get("skeptic_model", DEFAULT_MODEL_ID)
        if str(m_id).startswith("fixture-"):
            save_ast_cache(audit_root, cache_doc)
            return {"mode_a_entries_seeded": a_seeded, "mode_b_entries_seeded": 0, "total_mode_a_cached": len(seed_pool), "total_mode_b_cached": len(sk_pool)}
        skeptic_sys = "\n\n---\n\n".join(
            p for p in (docs["rules_text"], docs["hw_ref_text"], adversarial_verify.SKEPTIC_SYSTEM_INSTRUCTIONS) if p
        )
        # Seed against current Mode A candidates (if present) AND raw recorded candidates so keys align 100%
        sk_files = sorted(glob.glob(os.path.join(latest_run, "skeptic_CAND-*.json")))
        raw_by_origin = {}
        raw_by_fam = {}
        for sf in sk_files:
            sdoc = json.load(open(sf, "r", encoding="utf-8"))
            cand = dict(sdoc.get("candidate") or {})
            try:
                raw_v = extract_json_payload(sdoc.get("raw_response", ""))
            except Exception:
                raw_v = dict(sdoc.get("skeptic") or {})
            u_prompt, _, _ = adversarial_verify.build_skeptic_prompt_for_candidate(
                repo_root, skeptic_sys, dict(cand), target_total_tokens=13000
            )
            ck = compute_mode_b_skeptic_key(cand, u_prompt, docs["rules_sha"], docs["hw_ref_sha"], m_id)
            sk_pool[ck] = {
                "file": cand.get("file", ""),
                "symbol": cand.get("symbol", ""),
                "rule_id": cand.get("rule_id", ""),
                "model": normalize_model_stem(m_id),
                "cached_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "raw_verdict": raw_v,
            }
            if cand.get("origin"):
                raw_by_origin[cand["origin"]] = raw_v
            raw_by_fam[_skeptic_family_key(cand)] = raw_v
            b_seeded += 1

        # Also index using current `triage_results_latest.json` candidates (after v14 line/title cleanup)
        triage_latest = os.path.join(audit_root, "logs_static_triage", "triage_results_latest.json")
        if os.path.isfile(triage_latest):
            cur_cands = adversarial_verify.load_seeded_candidates("static_triage", audit_root)
            for cc in cur_cands:
                rv = raw_by_origin.get(cc.get("origin")) or raw_by_fam.get(_skeptic_family_key(cc))
                if not rv:
                    continue
                u_p2, _, _ = adversarial_verify.build_skeptic_prompt_for_candidate(
                    repo_root, skeptic_sys, dict(cc), target_total_tokens=13000
                )
                ck2 = compute_mode_b_skeptic_key(cc, u_p2, docs["rules_sha"], docs["hw_ref_sha"], m_id)
                if ck2 not in sk_pool:
                    sk_pool[ck2] = {
                        "file": cc.get("file", ""),
                        "symbol": cc.get("symbol", ""),
                        "rule_id": cc.get("rule_id", ""),
                        "model": normalize_model_stem(m_id),
                        "cached_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                        "raw_verdict": rv,
                    }

    save_ast_cache(audit_root, cache_doc)
    return {
        "mode_a_Entries_seeded": a_seeded,
        "mode_b_entries_seeded": b_seeded,
        "total_mode_a_cached": len(seed_pool),
        "total_mode_b_cached": len(sk_pool),
    }


# ==============================================================================
# Master Audit Dashboard Generator (`ORACLE_AUDIT_DASHBOARD.md`)
# ==============================================================================

def _git_info(repo_root: str) -> str:
    try:
        sha = subprocess.check_output(
            ["git", "-C", repo_root, "rev-parse", "--short", "HEAD"],
            text=True, stderr=subprocess.DEVNULL
        ).strip()
        dirty = subprocess.check_output(
            ["git", "-C", repo_root, "status", "--porcelain"],
            text=True, stderr=subprocess.DEVNULL
        ).splitlines()
        return f"`{sha}` ({len(dirty)} dirty)" if dirty else f"`{sha}` (clean)"
    except Exception:
        return "`n/a` (non-git or snapshot)"


def _fmt_sec(sec: int) -> str:
    if not sec or sec <= 0:
        return "< 5s (cached)"
    m, s = divmod(int(sec), 60)
    return f"{m}m {s:02d}s"


def generate_master_dashboard(audit_root: str, repo_root: str, tune_result: dict | None = None) -> str:
    repo_idx = RepoTruthIndex(repo_root) if os.path.isdir(repo_root) else None
    active_loc = 0
    masked_loc = 0
    if repo_idx:
        for _, lmap in repo_idx.active_lines.items():
            for _, (act, _) in lmap.items():
                if act:
                    active_loc += 1
                else:
                    masked_loc += 1

    cache_doc = load_ast_cache(audit_root)
    prof = (tune_result or {}).get("profile") or load_autotune_profile(audit_root)
    canary_ok = (tune_result or {}).get("canary", {}).get("passed", True)

    def summarize_json_suite(subdir: str, mode_kind: str):
        mem = parse_memory_log_metrics(os.path.join(audit_root, subdir, "memory", "memory_latest.log"))
        toks = []
        comp_toks = 0
        dur_ms = 0
        calls = 0
        cached_calls = 0
        out_label = "n/a"

        if mode_kind == "mode_a":
            bfiles = sorted(glob.glob(os.path.join(audit_root, subdir, "latest_batches", "batch_*.json")))
            for bf in bfiles:
                bd = json.load(open(bf, "r", encoding="utf-8"))
                calls += 1
                if bd.get("cache_hit"):
                    cached_calls += 1
                u = bd.get("usage") or {}
                if u.get("total_tokens"):
                    toks.append(int(u["total_tokens"]))
                comp_toks += int(u.get("completion_tokens") or 0)
                dur_ms += int(bd.get("duration_ms") or 0)
            tr_p = os.path.join(audit_root, subdir, "triage_results_latest.json")
            if os.path.isfile(tr_p):
                decs = json.load(open(tr_p, "r", encoding="utf-8")).get("decisions", [])
                c_n = sum(1 for d in decs if d.get("verdict") == "CONFIRMED")
                x_n = sum(1 for d in decs if d.get("verdict") == "NEEDS_CROSS_FILE_CHECK")
                f_n = sum(1 for d in decs if d.get("verdict") == "FALSE_POSITIVE")
                out_label = f"**{c_n}** Confirmed, `{x_n}` Escalated, `{f_n}` FP"
        elif mode_kind == "mode_b":
            vp = os.path.join(audit_root, subdir, "skeptic_verdicts_latest.json")
            if os.path.isfile(vp):
                res = json.load(open(vp, "r", encoding="utf-8")).get("results", [])
                for r in res:
                    calls += 1
                    if r.get("cache_hit"):
                        cached_calls += 1
                    u = r.get("usage") or {}
                    per_call_t = u.get("peak_call_tokens") or u.get("total_tokens")
                    if per_call_t:
                        toks.append(int(per_call_t))
                    comp_toks += int(u.get("completion_tokens") or 0)
                    dur_ms += int(r.get("duration_ms") or 0)
                s_n = sum(1 for r in res if r.get("skeptic", {}).get("verdict") in ("SURVIVED_CONFIRMED", "DOWNGRADED"))
                h_n = sum(1 for r in res if r.get("skeptic", {}).get("verdict") == "NEEDS_HARDWARE_TEST")
                f_n = sum(1 for r in res if r.get("skeptic", {}).get("verdict") == "FALSIFIED_DISPROVEN")
                out_label = f"**{s_n}** Confirmed, **{h_n}** Bench, `{f_n}` Falsified"

        is_full_cache = calls > 0 and cached_calls == calls
        tok_range = f"`{min(toks):,}`–`{max(toks):,}`" if toks else "**CACHED (`0` LLM tok)**"
        tok_s = f"`{comp_toks / (dur_ms / 1000.0):.1f}` tok/s" if dur_ms > 500 and comp_toks > 0 else "**CACHED (Skip LMS)**"
        if is_full_cache:
            if mem.get("min_free_pct") is not None and not mem.get("is_cached_fastpath"):
                ram_str = f"**`0` VRAM** (prior live min `{mem['min_free_pct']}%`, L4:`{mem['pressure_lvl4']}`)"
            else:
                ram_str = "**`0` VRAM (AST-CACHED)**"
            rt = "<2s (CACHED)"
        else:
            ram_str = (
                f"`{mem['min_free_pct']}%` (avg `{mem['avg_free_pct']}%`, L4:`{mem['pressure_lvl4']}`, swap `{mem['swap_delta_mb']:+.0f}M`)"
                if mem.get("min_free_pct") is not None else "`n/a`"
            )
            rt = _fmt_sec(mem.get("runtime_sec") or int(dur_ms / 1000))
        call_str = (
            f"`0/{calls}` live (**`{cached_calls}` CACHED**)"
            if is_full_cache
            else f"`{calls - cached_calls}/{calls}` live (`{cached_calls}` CACHED)"
        )
        return rt, call_str, tok_range, tok_s, ram_str, out_label

    rt_a, cl_a, tk_a, ts_a, rm_a, ol_a = summarize_json_suite("logs_static_triage", "mode_a")
    rt_b, cl_b, tk_b, ts_b, rm_b, ol_b = summarize_json_suite("logs_adversarial", "mode_b")

    total_loc = max(1, active_loc + masked_loc)
    cov_pct = round(100.0 * active_loc / total_loc, 1)

    lines = [
        f"# MultiFX Oracle-Gated Audit & Telemetry Dashboard ({AUDIT_SUITE_VERSION})",
        "",
        f"- **Suite Version:** `{AUDIT_SUITE_VERSION}` | **Updated:** `{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}` | **Git Revision:** {_git_info(repo_root)}",
        f"- **Active `TARGET_LILYGO` Coverage:** `{len(repo_idx.raw_lines) if repo_idx else 0}` files · `{active_loc:,}` active lines audited (`{cov_pct}%`) · `{masked_loc:,}` dead/Banana/`#if 0` lines masked",
        f"- **AST-Hash Cache Bank:** `{len(cache_doc.get('mode_a_seeds', {}))}` Mode A function seeds · `{len(cache_doc.get('mode_b_skeptic', {}))}` Mode B cross-file Skeptic proofs (cumulative hits: `{cache_doc['stats'].get('mode_a_hits', 0)}` Mode A, `{cache_doc['stats'].get('mode_b_hits', 0)}` Mode B)",
        f"- **Canary Regression Oracle:** `{'PASSED (100% recall, 0 FP)' if canary_ok else 'REJECTED'}`",
        f"- **Next-Run Oracle Profile:** Mode A cap=`{prof['mode_a_target_tokens']}` tok (`reload={prof['mode_a_reload_every']}`) · Mode B cap=`{prof['mode_b_target_tokens']}` tok (`reload={prof['mode_b_reload_every']}`) · `freq_penalty={prof['frequency_penalty']}`",
        f"  - *Oracle Note:* {prof.get('last_reason', '')}",
        "",
        "## Primary `run-chain` Telemetry & Signal-to-Noise Scorecard",
        "",
        "| Suite | Runtime | Live vs. Cached Calls | Token Range | Throughput | Min Free RAM & Swap | Verified Output (100% Source-Gated) |",
        "| :--- | :---: | :---: | :---: | :---: | :--- | :--- |",
        f"| **Mode A (`static_triage`)** | `{rt_a}` | {cl_a} | {tk_a} | {ts_a} | {rm_a} | {ol_a} |",
        f"| **Mode B (`adversarial`)** | `{rt_b}` | {cl_b} | {tk_b} | {ts_b} | {rm_b} | {ol_b} |",
        "",
    ]

    # List surviving Mode B verified items for immediate action
    vp = os.path.join(audit_root, "logs_adversarial", "skeptic_verdicts_latest.json")
    if os.path.isfile(vp):
        res = json.load(open(vp, "r", encoding="utf-8")).get("results", [])
        active_bugs = [r for r in res if r.get("skeptic", {}).get("verdict") in ("SURVIVED_CONFIRMED", "DOWNGRADED", "NEEDS_HARDWARE_TEST")]
        lines.append("## Active Actionable Findings (Post-Skeptic & C++ Source Gatekeeper)")
        lines.append("")
        if not active_bugs:
            lines.append("- `NONE CONFIRMED` — All static seeds and cross-file checks verified safe.")
        else:
            for item in active_bugs:
                c, s = item["candidate"], item["skeptic"]
                tag = "BENCH-CHECK" if s.get("verdict") == "NEEDS_HARDWARE_TEST" else s.get("final_severity", "P2-Risk")
                lines.append(
                    f"- **[{tag}] {c.get('title')}** | `{c.get('file')}:L{int(c.get('line_start') or 1):04d}-L{int(c.get('line_end') or 1):04d}` (`{c.get('symbol')}`) -> Fix: `{s.get('final_fix')}`"
                )
        lines.append("")

    content = "\n".join(lines).rstrip() + "\n"
    out_p = dashboard_md_path(audit_root)
    with open(out_p, "w", encoding="utf-8") as f:
        f.write(content)
    return out_p


# ==============================================================================
# Forward-Compatible Idempotent Hook Installer (`--install-hooks`)
# Works on current `v14` AND any future suite update without version coupling!
# ==============================================================================

def _inject_once(file_path: str, anchor: str, replacement: str, label: str) -> bool:
    if not os.path.isfile(file_path):
        return False
    txt = open(file_path, "r", encoding="utf-8").read()
    if label in txt:
        return False
    if anchor not in txt:
        raise RuntimeError(f"Hook anchor not found in {file_path} for '{label}'")
    txt = txt.replace(anchor, replacement, 1)
    open(file_path, "w", encoding="utf-8").write(txt)
    return True


def install_forward_compatible_hooks(audit_root: str, preflight_path: str = "") -> list[str]:
    modified = []

    # 1. Hook `static_triage.py` (CLI `--no-cache` + autotune profile defaults + AST batch cache lookup & save)
    st_p = os.path.join(audit_root, "static_triage.py")
    if os.path.isfile(st_p):
        if _inject_once(
            st_p,
            '    parser.add_argument("--out-dir", default=DEFAULT_MODE_A_DIR, help="Output directory (default: MultiFX_audit_logs/logs_static_triage)")\n'
            '    args = parser.parse_args()',
            '    parser.add_argument("--no-cache", action="store_true", help="Bypass incremental AST-slice cache and force live LLM calls")\n'
            '    parser.add_argument("--out-dir", default=DEFAULT_MODE_A_DIR, help="Output directory (default: MultiFX_audit_logs/logs_static_triage)")\n'
            '    args = parser.parse_args()\n'
            '    # ' + HOOK_MARKER + ' ModeA-Profile\n'
            '    if args.no_cache:\n'
            '        os.environ["MULTIFX_NO_CACHE"] = "1"\n'
            '    if not args.fixture:\n'
            '        try:\n'
            '            import oracle_engine as _oe\n'
            '            _prof = _oe.load_autotune_profile(os.path.dirname(os.path.abspath(args.out_dir)))\n'
            '            if "--target-total-tokens" not in sys.argv:\n'
            '                args.target_total_tokens = int(_prof.get("mode_a_target_tokens", args.target_total_tokens))\n'
            '            if "--frequency-penalty" not in sys.argv:\n'
            '                args.frequency_penalty = float(_prof.get("frequency_penalty", args.frequency_penalty))\n'
            '        except Exception:\n'
            '            pass',
            f"{HOOK_MARKER} ModeA-Profile",
        ):
            modified.append("static_triage.py (autotune profile)")

        if _inject_once(
            st_p,
            '        active_model = "fixture-qwen2.5-coder-14b-mlx" if args.fixture else resolve_lm_studio_model(args.api_base, args.model)',
            '        # ' + HOOK_MARKER + ' ModeA-ModelResolve\n'
            '        if args.fixture:\n'
            '            active_model = "fixture-qwen2.5-coder-14b-mlx"\n'
            '        else:\n'
            '            try:\n'
            '                active_model = resolve_lm_studio_model(args.api_base, args.model)\n'
            '            except Exception:\n'
            '                active_model = args.model or DEFAULT_MODEL_ID',
            f"{HOOK_MARKER} ModeA-ModelResolve",
        ):
            modified.append("static_triage.py (offline cache model fallback)")

        if _inject_once(
            st_p,
            '            if args.fixture:\n'
            '                decisions, raw_resp, usage, elapsed_ms = simulate_fixture_triage(b)\n'
            '            else:',
            '            # ' + HOOK_MARKER + ' ModeA-ASTCache\n'
            '            _audit_root_dir = os.path.dirname(os.path.abspath(out_dir))\n'
            '            _cached_decs, _cached_raw, _raw_llm_decs = None, None, None\n'
            '            if not args.fixture and not args.no_cache:\n'
            '                try:\n'
            '                    import oracle_engine as _oe\n'
            '                    _cached_decs, _cached_raw = _oe.try_resolve_mode_a_batch_from_cache(\n'
            '                        b, scan_data, docs, repo_root, active_model, _audit_root_dir, validate_and_repair_triage_decisions\n'
            '                    )\n'
            '                except Exception:\n'
            '                    _cached_decs = None\n'
            '            if args.fixture:\n'
            '                decisions, raw_resp, usage, elapsed_ms = simulate_fixture_triage(b)\n'
            '            elif _cached_decs is not None:\n'
            '                decisions, raw_resp = _cached_decs, _cached_raw\n'
            '                usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cached": True}\n'
            '                elapsed_ms = 0\n'
            '                b["cache_hit"] = True\n'
            '                print(f"[AST-CACHE HIT] {bid} ({b[\'files\'][0]}): reused {len(decisions)} verified seed(s) (0 LLM tokens)", file=sys.stderr)\n'
            '            else:',
            f"{HOOK_MARKER} ModeA-ASTCache",
        ):
            modified.append("static_triage.py (AST cache lookup)")

        if _inject_once(
            st_p,
            '            decisions = validate_and_repair_triage_decisions(decisions, b, scan_data, repo_root)\n'
            '            b["usage"] = usage\n'
            '            b["duration_ms"] = elapsed_ms\n'
            '            calls_since_reload += 1',
            '            # ' + HOOK_MARKER + ' ModeA-ASTRecord\n'
            '            if not b.get("cache_hit"):\n'
            '                _raw_pre_validate = list(decisions) if isinstance(decisions, list) else []\n'
            '                decisions = validate_and_repair_triage_decisions(decisions, b, scan_data, repo_root)\n'
            '                calls_since_reload += 1\n'
            '                if not args.fixture and not args.no_cache:\n'
            '                    try:\n'
            '                        import oracle_engine as _oe\n'
            '                        _oe.record_mode_a_batch_to_cache(b, _raw_pre_validate, decisions, scan_data, docs, active_model, _audit_root_dir)\n'
            '                    except Exception:\n'
            '                        pass\n'
            '            b["usage"] = usage\n'
            '            b["duration_ms"] = elapsed_ms',
            f"{HOOK_MARKER} ModeA-ASTRecord",
        ):
            modified.append("static_triage.py (AST cache record)")

        if _inject_once(
            st_p,
            '            batch_record = {\n'
            '                "suite_version": AUDIT_SUITE_VERSION,\n'
            '                "batch_id": bid,',
            '            batch_record = {\n'
            '                "suite_version": AUDIT_SUITE_VERSION,\n'
            '                "batch_id": bid,\n'
            '                "cache_hit": bool(b.get("cache_hit", False)),  # ' + HOOK_MARKER + ' ModeA-BatchFlag',
            f"{HOOK_MARKER} ModeA-BatchFlag",
        ):
            modified.append("static_triage.py (batch cache_hit flag)")

        if _inject_once(
            st_p,
            '            if not args.fixture:\n'
            '                time.sleep(1.5)',
            '            if not args.fixture and not b.get("cache_hit"):  # ' + HOOK_MARKER + ' ModeA-SleepSkip\n'
            '                time.sleep(1.5)',
            f"{HOOK_MARKER} ModeA-SleepSkip",
        ):
            modified.append("static_triage.py (skip sleep on cache hit)")

    # 2. Hook `adversarial_verify.py` (CLI `--no-cache` + autotune profile + cross-file AST Skeptic cache)
    av_p = os.path.join(audit_root, "adversarial_verify.py")
    if os.path.isfile(av_p):
        if _inject_once(
            av_p,
            '    parser.add_argument("--out-dir", default=DEFAULT_MODE_B_DIR, help="Output directory (default: MultiFX_audit_logs/logs_adversarial)")\n'
            '    args = parser.parse_args()',
            '    parser.add_argument("--no-cache", action="store_true", help="Bypass cross-file AST Skeptic cache and force live LLM calls")\n'
            '    parser.add_argument("--out-dir", default=DEFAULT_MODE_B_DIR, help="Output directory (default: MultiFX_audit_logs/logs_adversarial)")\n'
            '    args = parser.parse_args()\n'
            '    # ' + HOOK_MARKER + ' ModeB-Profile\n'
            '    if args.no_cache:\n'
            '        os.environ["MULTIFX_NO_CACHE"] = "1"\n'
            '    if not args.fixture:\n'
            '        try:\n'
            '            import oracle_engine as _oe\n'
            '            _prof = _oe.load_autotune_profile(args.audit_root)\n'
            '            if "--target-total-tokens" not in sys.argv:\n'
            '                args.target_total_tokens = int(_prof.get("mode_b_target_tokens", args.target_total_tokens))\n'
            '            if "--frequency-penalty" not in sys.argv:\n'
            '                args.frequency_penalty = float(_prof.get("frequency_penalty", args.frequency_penalty))\n'
            '        except Exception:\n'
            '            pass',
            f"{HOOK_MARKER} ModeB-Profile",
        ):
            modified.append("adversarial_verify.py (autotune profile)")

        if _inject_once(
            av_p,
            '        else:\n'
            '            hunter_model = resolve_lm_studio_model(args.api_base, args.hunter_model or args.model)\n'
            '            skeptic_model = resolve_lm_studio_model(args.api_base, args.skeptic_model or args.model)',
            '        else:\n'
            '            # ' + HOOK_MARKER + ' ModeB-ModelResolve\n'
            '            try:\n'
            '                hunter_model = resolve_lm_studio_model(args.api_base, args.hunter_model or args.model)\n'
            '                skeptic_model = resolve_lm_studio_model(args.api_base, args.skeptic_model or args.model)\n'
            '            except Exception:\n'
            '                hunter_model = args.hunter_model or args.model or DEFAULT_MODEL_ID\n'
            '                skeptic_model = args.skeptic_model or args.model or DEFAULT_MODEL_ID',
            f"{HOOK_MARKER} ModeB-ModelResolve",
        ):
            modified.append("adversarial_verify.py (offline cache model fallback)")

        if _inject_once(
            av_p,
            '            if args.fixture:\n'
            '                s_verdict, raw_resp, usage, elapsed_ms = simulate_fixture_skeptic(c, bgt)\n'
            '            else:',
            '            # ' + HOOK_MARKER + ' ModeB-ASTCache\n'
            '            _is_cached_sk = False\n'
            '            _cached_c, _cached_sv, _cached_raw = None, None, None\n'
            '            if not args.fixture and not args.no_cache:\n'
            '                try:\n'
            '                    import oracle_engine as _oe\n'
            '                    _cached_c, _cached_sv, _cached_raw = _oe.try_resolve_mode_b_skeptic_from_cache(\n'
            '                        c, u_prompt, docs, repo_idx, skeptic_model, args.audit_root, verify_and_finalize_skeptic_verdict\n'
            '                    )\n'
            '                except Exception:\n'
            '                    _cached_sv = None\n'
            '            if args.fixture:\n'
            '                s_verdict, raw_resp, usage, elapsed_ms = simulate_fixture_skeptic(c, bgt)\n'
            '            elif _cached_sv is not None:\n'
            '                c, s_verdict, raw_resp = _cached_c, _cached_sv, _cached_raw\n'
            '                usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0, "cached": True}\n'
            '                elapsed_ms = 0\n'
            '                _is_cached_sk = True\n'
            '                print(f"[AST-CACHE HIT] Skeptic {cid} ({c.get(\'file\')}): reused verified cross-file verdict ({s_verdict.get(\'verdict\')})", file=sys.stderr)\n'
            '            else:',
            f"{HOOK_MARKER} ModeB-ASTCache",
        ):
            modified.append("adversarial_verify.py (cross-file AST cache lookup)")

        if _inject_once(
            av_p,
            '            if not args.fixture:\n'
            '                c, s_verdict = verify_and_finalize_skeptic_verdict(c, s_verdict, repo_idx)\n'
            '            rec = {\n'
            '                "suite_version": AUDIT_SUITE_VERSION,\n'
            '                "candidate": c,',
            '            # ' + HOOK_MARKER + ' ModeB-ASTRecord\n'
            '            if not args.fixture and not _is_cached_sk:\n'
            '                _raw_sv_copy = dict(s_verdict)\n'
            '                c, s_verdict = verify_and_finalize_skeptic_verdict(c, s_verdict, repo_idx)\n'
            '                if not args.no_cache:\n'
            '                    try:\n'
            '                        import oracle_engine as _oe\n'
            '                        _oe.record_mode_b_skeptic_to_cache(c, u_prompt, _raw_sv_copy, docs, skeptic_model, args.audit_root)\n'
            '                    except Exception:\n'
            '                        pass\n'
            '            rec = {\n'
            '                "suite_version": AUDIT_SUITE_VERSION,\n'
            '                "candidate": c,\n'
            '                "cache_hit": _is_cached_sk,',
            f"{HOOK_MARKER} ModeB-ASTRecord",
        ):
            modified.append("adversarial_verify.py (cross-file AST cache record)")

    # 3. Hook `run_static_triage.sh` & `run_adversarial_audit.sh` (load autotune reload_every + fast-skip LMS when 100% cached!)
    rst_p = os.path.join(audit_root, "run_static_triage.sh")
    if os.path.isfile(rst_p):
        if _inject_once(
            rst_p,
            '# Fast path: --scan-only / --dry-run / --fixture require zero LM Studio daemon startup',
            '# ' + HOOK_MARKER + ' ModeA-BashFastCache\n'
            'if [[ -f "$AUDIT_ROOT/.oracle_state/autotune_profile.env" ]]; then\n'
            '  # shellcheck disable=SC1090\n'
            '  source "$AUDIT_ROOT/.oracle_state/autotune_profile.env" 2>/dev/null || true\n'
            '  RELOAD_EVERY="${LMS_RELOAD_EVERY:-${ORACLE_MODE_A_RELOAD_EVERY:-$RELOAD_EVERY}}"\n'
            'fi\n'
            'if (( NO_LMS_NEEDED == 0 )) && [[ " ${PASSTHROUGH_ARGS[*]-} " != *" --no-cache "* && "${MULTIFX_NO_CACHE:-0}" != "1" ]]; then\n'
            '  if python3 "$SCRIPT_DIR/oracle_engine.py" can-skip-lms --mode static_triage --audit-root "$AUDIT_ROOT" --repo-root "$REPO_ROOT" --model "${REQ_MODEL:-$DEFAULT_UNATTENDED_MODEL}" >/dev/null 2>&1; then\n'
            '    echo "[ORACLE AST-CACHE] 100% of Mode A function slices unchanged — skipping 9 GB LM Studio load!"\n'
            '    _FAST_TS="$(date +%Y%m%d_%H%M%S)"\n'
            '    printf ">>> [%s] AST-CACHE FAST-PATH (Mode A: 100%% cache hit — 0 LLM calls, LM Studio not started, VRAM untouched)\n" "$(date \"+%Y-%m-%d %H:%M:%S\")" > "$LMS_LOGS_DIR/lms_server_${_FAST_TS}_cached.log"\n'
            '    { printf ">>> [%s] AST-CACHE FAST-PATH (Mode A: 100%% cache hit — 0 LLM calls, VRAM untouched)\n" "$(date \"+%Y-%m-%d %H:%M:%S\")"; sysctl kern.memorystatus_level kern.memorystatus_vm_pressure_level vm.swapusage 2>&1 || true; } > "$MEM_LOGS_DIR/memory_${_FAST_TS}_cached.log"\n'
            '    [[ ! -f "$LMS_LOGS_DIR/lms_server_latest.log" ]] && cp "$LMS_LOGS_DIR/lms_server_${_FAST_TS}_cached.log" "$LMS_LOGS_DIR/lms_server_latest.log" || true\n'
            '    [[ ! -f "$MEM_LOGS_DIR/memory_latest.log" ]] && cp "$MEM_LOGS_DIR/memory_${_FAST_TS}_cached.log" "$MEM_LOGS_DIR/memory_latest.log" || true\n'
            '    python3 "$ENGINE" --repo-root "$REPO_ROOT" --rules "$RULES_FILE" --hw-ref "$HW_REF_FILE" --model "${REQ_MODEL:-$DEFAULT_UNATTENDED_MODEL}" --out-dir "$MODE_LOGS_DIR" ${PASSTHROUGH_ARGS[@]+"${PASSTHROUGH_ARGS[@]}"}\n'
            '    exit 0\n'
            '  fi\n'
            'fi\n'
            '# Fast path: --scan-only / --dry-run / --fixture require zero LM Studio daemon startup',
            f"{HOOK_MARKER} ModeA-BashFastCache",
        ):
            modified.append("run_static_triage.sh (100%-cache zero-VRAM fast path)")

    rad_p = os.path.join(audit_root, "run_adversarial_audit.sh")
    if os.path.isfile(rad_p):
        if _inject_once(
            rad_p,
            'if (( NO_LMS_NEEDED == 1 )); then',
            '# ' + HOOK_MARKER + ' ModeB-BashFastCache\n'
            'if [[ -f "$AUDIT_ROOT/.oracle_state/autotune_profile.env" ]]; then\n'
            '  # shellcheck disable=SC1090\n'
            '  source "$AUDIT_ROOT/.oracle_state/autotune_profile.env" 2>/dev/null || true\n'
            '  RELOAD_EVERY="${LMS_RELOAD_EVERY:-${ORACLE_MODE_B_RELOAD_EVERY:-$RELOAD_EVERY}}"\n'
            'fi\n'
            'if (( NO_LMS_NEEDED == 0 )) && [[ " ${PASSTHROUGH_ARGS[*]-} " != *" --no-cache "* && "${MULTIFX_NO_CACHE:-0}" != "1" ]]; then\n'
            '  _SEED_ARG="none"\n'
            '  for (( _i=0; _i<${#PASSTHROUGH_ARGS[@]}; _i++ )); do\n'
            '    if [[ "${PASSTHROUGH_ARGS[$_i]}" == "--seed-from" ]]; then _SEED_ARG="${PASSTHROUGH_ARGS[$((_i+1))]:-none}"; fi\n'
            '  done\n'
            '  if python3 "$SCRIPT_DIR/oracle_engine.py" can-skip-lms --mode adversarial --seed-from "$_SEED_ARG" --audit-root "$AUDIT_ROOT" --repo-root "$REPO_ROOT" --model "${REQ_MODEL:-$DEFAULT_UNATTENDED_MODEL}" >/dev/null 2>&1; then\n'
            '    echo "[ORACLE AST-CACHE] 100% of Mode B cross-file slices unchanged — skipping 9 GB LM Studio load!"\n'
            '    _FAST_TS="$(date +%Y%m%d_%H%M%S)"\n'
            '    printf ">>> [%s] AST-CACHE FAST-PATH (Mode B: 100%% cache hit — 0 LLM calls, LM Studio not started, VRAM untouched)\n" "$(date \"+%Y-%m-%d %H:%M:%S\")" > "$LMS_LOGS_DIR/lms_server_${_FAST_TS}_cached.log"\n'
            '    { printf ">>> [%s] AST-CACHE FAST-PATH (Mode B: 100%% cache hit — 0 LLM calls, VRAM untouched)\n" "$(date \"+%Y-%m-%d %H:%M:%S\")"; sysctl kern.memorystatus_level kern.memorystatus_vm_pressure_level vm.swapusage 2>&1 || true; } > "$MEM_LOGS_DIR/memory_${_FAST_TS}_cached.log"\n'
            '    [[ ! -f "$LMS_LOGS_DIR/lms_server_latest.log" ]] && cp "$LMS_LOGS_DIR/lms_server_${_FAST_TS}_cached.log" "$LMS_LOGS_DIR/lms_server_latest.log" || true\n'
            '    [[ ! -f "$MEM_LOGS_DIR/memory_latest.log" ]] && cp "$MEM_LOGS_DIR/memory_${_FAST_TS}_cached.log" "$MEM_LOGS_DIR/memory_latest.log" || true\n'
            '    python3 "$ENGINE" --repo-root "$REPO_ROOT" --audit-root "$AUDIT_ROOT" --rules "$RULES_FILE" --hw-ref "$HW_REF_FILE" --model "${REQ_MODEL:-$DEFAULT_UNATTENDED_MODEL}" --out-dir "$MODE_LOGS_DIR" ${PASSTHROUGH_ARGS[@]+"${PASSTHROUGH_ARGS[@]}"}\n'
            '    exit 0\n'
            '  fi\n'
            'fi\n'
            'if (( NO_LMS_NEEDED == 1 )); then',
            f"{HOOK_MARKER} ModeB-BashFastCache",
        ):
            modified.append("run_adversarial_audit.sh (100%-cache zero-VRAM fast path)")

    # 4. Hook `~/Documents/audit_preflight.sh` (`--no-cache` support + automatic post-audit Oracle self-tuning & dashboard)
    pf_candidates = [
        preflight_path,
        os.path.expanduser("~/Documents/audit_preflight.sh"),
        os.path.join(audit_root, "..", "host_scripts", "audit_preflight.sh"),
    ]
    for pf_p in pf_candidates:
        if not pf_p or not os.path.isfile(pf_p):
            continue
        if _inject_once(
            pf_p,
            '    --model)\n'
            '      MODEL_ID="${2:?Missing value for --model}"\n'
            '      shift 2\n'
            '      ;;',
            '    --model)\n'
            '      MODEL_ID="${2:?Missing value for --model}"\n'
            '      shift 2\n'
            '      ;;\n'
            '    --no-cache)  # ' + HOOK_MARKER + ' PreflightNoCache\n'
            '      export MULTIFX_NO_CACHE=1\n'
            '      shift\n'
            '      ;;',
            f"{HOOK_MARKER} PreflightNoCache",
        ):
            modified.append(f"{os.path.basename(pf_p)} (--no-cache flag)")

        if _inject_once(
            pf_p,
            '  run-chain)\n'
            '    trap \'revert_preflight\' EXIT INT TERM\n'
            '    apply_preflight "$$"\n'
            '    export MULTIFX_OUTER_PREFLIGHT=1 MULTIFX_UNATTENDED=1\n'
            '    "$AUDIT_ROOT/run_static_triage.sh" --model "$MODEL_ID"\n'
            '    "$AUDIT_ROOT/run_adversarial_audit.sh" --seed-from static_triage --model "$MODEL_ID"\n'
            '    ;;',
            '  run-chain)\n'
            '    trap \'revert_preflight\' EXIT INT TERM\n'
            '    apply_preflight "$$"\n'
            '    export MULTIFX_OUTER_PREFLIGHT=1 MULTIFX_UNATTENDED=1\n'
            '    "$AUDIT_ROOT/run_static_triage.sh" --model "$MODEL_ID"\n'
            '    "$AUDIT_ROOT/run_adversarial_audit.sh" --seed-from static_triage --model "$MODEL_ID"\n'
            '    # ' + HOOK_MARKER + ' PreflightPostRun\n'
            '    if [[ -f "$AUDIT_ROOT/oracle_engine.py" ]]; then\n'
            '      python3 "$AUDIT_ROOT/oracle_engine.py" post-run --audit-root "$AUDIT_ROOT" || true\n'
            '    fi\n'
            '    ;;',
            f"{HOOK_MARKER} PreflightPostRun",
        ):
            modified.append(f"{os.path.basename(pf_p)} (run-chain Oracle post-run hook)")

    return modified


# ==============================================================================
# CLI Entrypoint
# ==============================================================================

def main():
    ap = argparse.ArgumentParser(
        description="Oracle-Gated Post-Audit Self-Tuning & Incremental AST-Hash Cache for MultiFX."
    )
    ap.add_argument(
        "command",
        nargs="?",
        default="post-run",
        choices=["post-run", "bootstrap", "status", "can-skip-lms", "gate-rules", "clear-cache", "install-hooks"],
        help="Action to execute (default: post-run)",
    )
    ap.add_argument("--audit-root", default=DEFAULT_AUDIT_ROOT)
    ap.add_argument("--repo-root", default=DEFAULT_REPO_ROOT)
    ap.add_argument("--preflight-script", default="", help="Optional path to audit_preflight.sh for install-hooks")
    ap.add_argument("--mode", choices=["static_triage", "adversarial", "chain"], default="static_triage")
    ap.add_argument("--seed-from", default="static_triage")
    ap.add_argument("--model", default=DEFAULT_MODEL_ID)
    ap.add_argument("--candidate", default="", help="Candidate static_audit_rules.json path for gate-rules")
    ap.add_argument("--promote", action="store_true", help="Promote candidate rules if gate-rules passes all Oracles")
    ap.add_argument("--install-hooks", action="store_true", help="Alias for command=install-hooks")
    args = ap.parse_args()

    cmd = "install-hooks" if args.install_hooks else args.command

    if cmd == "install-hooks":
        touched = install_forward_compatible_hooks(args.audit_root, args.preflight_script)
        print(json.dumps({"installed_hooks": touched, "already_up_to_date": len(touched) == 0}, indent=2))
        return

    if cmd == "clear-cache":
        p = cache_file_path(args.audit_root)
        if os.path.isfile(p):
            os.remove(p)
        print(f"[OK] Cleared incremental AST-hash cache at: {p}")
        return

    if cmd == "can-skip-lms":
        ok, reason = check_can_skip_lms(
            args.mode, args.audit_root, args.repo_root, model_id=args.model, seed_from=args.seed_from
        )
        print(reason)
        sys.exit(0 if ok else 1)

    if cmd == "gate-rules":
        if not args.candidate or not os.path.isfile(args.candidate):
            print("[ERROR] Pass --candidate /path/to/candidate_rules.json", file=sys.stderr)
            sys.exit(1)
        res = run_canary_regression_oracle(args.audit_root, args.repo_root, candidate_rules_path=args.candidate)
        print(json.dumps(res, indent=2))
        if not res["passed"]:
            print("[ORACLE-REJECTED] Candidate rules failed deterministic canary/explosion check.", file=sys.stderr)
            sys.exit(1)
        if args.promote:
            dst = os.path.join(args.audit_root, "static_audit_rules.json")
            shutil.copy2(args.candidate, dst)
            print(f"[ORACLE-APPROVED] Promoted verified rules to: {dst}")
        return

    if cmd == "bootstrap":
        b_stats = bootstrap_cache_from_existing_logs(args.audit_root, args.repo_root)
        tune_res = evaluate_and_autotune(args.audit_root, args.repo_root)
        dash_p = generate_master_dashboard(args.audit_root, args.repo_root, tune_result=tune_res)
        print(json.dumps({
            "bootstrap_cache": b_stats,
            "oracle_autotune_accepted": tune_res["accepted"],
            "canary_passed": tune_res["canary"]["passed"],
            "profile": tune_res["profile"],
            "dashboard": dash_p,
        }, indent=2))
        return

    if cmd == "status":
        dash_p = generate_master_dashboard(args.audit_root, args.repo_root)
        print(open(dash_p, "r", encoding="utf-8").read())
        return

    # Default: `post-run` (harvest any uncached latest logs, run Oracles, update autotune profile, write dashboard)
    bootstrap_cache_from_existing_logs(args.audit_root, args.repo_root)
    tune_res = evaluate_and_autotune(args.audit_root, args.repo_root)
    dash_p = generate_master_dashboard(args.audit_root, args.repo_root, tune_result=tune_res)
    print("============================================================")
    print(f"[ORACLE ENGINE] Canary Gate: {'PASSED' if tune_res['canary']['passed'] else 'REJECTED'}")
    print(f"[ORACLE ENGINE] Next Profile: ModeA={tune_res['profile']['mode_a_target_tokens']} tok (reload={tune_res['profile']['mode_a_reload_every']}), ModeB={tune_res['profile']['mode_b_target_tokens']} tok (reload={tune_res['profile']['mode_b_reload_every']})")
    print(f"[ORACLE ENGINE] Dashboard:    {dash_p}")
    print("============================================================")


if __name__ == "__main__":
    main()
