#!/usr/bin/env python3
"""
Instant Offline Real-World Replay & Simulation Harness (`replay_simulate.py` — v17+).

Replays recorded raw `qwen2.5-coder-14b-instruct-mlx` responses from:
  1. Mode A (`logs_static_triage/latest_batches/batch_*.json` + `static_seeds_latest.json`)
  2. Mode B (`logs_adversarial/runs/<latest>/skeptic_CAND-*.json`)
  3. Pipeline (`logs_pipeline/latest_stages/stage_*.json`)
  4. Aider (`logs_aider/aider_stage_*.md`)
through the v14 Deterministic C++ Source-Truth Gatekeeper in < 1 second (0 VRAM, no LM Studio needed).
Pass `--write-reports` to rewrite `*_latest.md` and `*_latest.json` with the verified outputs.
"""

import argparse
import datetime
import glob
import json
import os
import re
import sys
import time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from audit_common import AUDIT_SUITE_VERSION, DEFAULT_AUDIT_ROOT, DEFAULT_REPO_ROOT, extract_json_payload
from audit_source_verifier import RepoTruthIndex, filter_stage_markdown_with_repo
import static_triage
import adversarial_verify
import run_stage


def count_md_bugs(md_text: str) -> list[str]:
    bugs = []
    in_s2 = False
    for ln in md_text.splitlines():
        st = ln.strip()
        if re.match(r"^(?:#{1,4}\s*)?2\.\s*Confirmed\s+Live-Crash", st, re.I):
            in_s2 = True
            continue
        if in_s2 and st.startswith(("## Stage ", "---", "Tokens:")):
            in_s2 = False
            continue
        if in_s2 and re.match(r"^[-*+•]\s*(?:[`*_~]+)?\[P[012]-(?:Crash|Freeze|Risk)\]", st, re.I):
            bugs.append(st)
    return bugs


def main():
    ap = argparse.ArgumentParser(description="Replay recorded local-LLM audit logs through C++ Source-Truth Gatekeeper (<1s).")
    ap.add_argument("--audit-root", default=DEFAULT_AUDIT_ROOT)
    ap.add_argument("--repo-root", default=DEFAULT_REPO_ROOT)
    ap.add_argument("--write-reports", action="store_true", help="Write cleaned reports to logs_*/")
    args = ap.parse_args()

    t0 = time.time()
    repo_idx = RepoTruthIndex(args.repo_root)
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    summary = {"suite_version": AUDIT_SUITE_VERSION}

    # 1. Replay Mode A (Static Triage)
    seeds_p = os.path.join(args.audit_root, "logs_static_triage", "static_seeds_latest.json")
    batch_files = sorted(glob.glob(os.path.join(args.audit_root, "logs_static_triage", "latest_batches", "batch_*.json")))
    old_triage_p = os.path.join(args.audit_root, "logs_static_triage", "triage_results_latest.json")
    if os.path.isfile(seeds_p) and batch_files:
        sdoc = json.load(open(seeds_p, "r", encoding="utf-8"))
        scan_data = sdoc.get("scan") or sdoc
        seed_by_id = {s["seed_id"]: s for s in scan_data.get("seeds", [])}
        old_decisions = json.load(open(old_triage_p, "r", encoding="utf-8")).get("decisions", []) if os.path.isfile(old_triage_p) else []
        old_conf = [d for d in old_decisions if d.get("verdict") == "CONFIRMED"]

        new_decisions = []
        batch_meta_list = []
        for bf in batch_files:
            bdoc = json.load(open(bf, "r", encoding="utf-8"))
            raw_resp = bdoc.get("raw_response", "")
            parsed = extract_json_payload(raw_resp)
            raw_list = static_triage.normalize_parsed_triage_decisions(parsed, bdoc.get("seed_ids", []))
            batch_stub = {"seeds": [seed_by_id[sid] for sid in bdoc.get("seed_ids", []) if sid in seed_by_id]}
            is_b_cached = bool(bdoc.get("cache_hit") or (bdoc.get("usage") or {}).get("cached"))
            repaired = static_triage.validate_and_repair_triage_decisions(raw_list, batch_stub, scan_data, args.repo_root)
            for rd in repaired:
                rd["cache_hit"] = is_b_cached
            new_decisions.extend(repaired)
            batch_meta_list.append({
                "batch_id": bdoc.get("batch_id", os.path.basename(bf).replace(".json", "")),
                "cache_hit": is_b_cached,
                "seed_ids": bdoc.get("seed_ids", []),
                "files": bdoc.get("files", []),
                "budget": bdoc.get("budget", {"est_prompt_tokens": 0}),
                "usage": bdoc.get("usage", {}),
            })

        new_conf = [d for d in new_decisions if d.get("verdict") == "CONFIRMED"]
        new_xref = [d for d in new_decisions if d.get("verdict") == "NEEDS_CROSS_FILE_CHECK"]
        new_fp = [d for d in new_decisions if d.get("verdict") == "FALSE_POSITIVE"]
        summary["mode_a"] = {
            "batches_replayed": len(batch_files),
            "before_confirmed": len(old_conf),
            "after_confirmed": len(new_conf),
            "after_needs_xref": len(new_xref),
            "after_fp": len(new_fp),
            "confirmed_items": [
                f"[{d['severity']}] {d['title']} | {d['file']}:L{d['line_start']:04d}-L{d['line_end']:04d} ({d['symbol']}) | trig={d['trigger']}"
                for d in new_conf
            ],
        }
        if args.write_reports and os.path.isfile(old_triage_p):
            tdoc = json.load(open(old_triage_p, "r", encoding="utf-8"))
            tdoc["suite_version"] = AUDIT_SUITE_VERSION
            tdoc["decisions"] = new_decisions
            json.dump(tdoc, open(old_triage_p, "w", encoding="utf-8"), indent=2)
            md_meta = {
                "suite_version": AUDIT_SUITE_VERSION,
                "date": now_str,
                "mode": f"REPLAY-{AUDIT_SUITE_VERSION.upper()}",
                "model": tdoc.get("model", "qwen2.5-coder-14b-instruct-mlx"),
                "api_base": "http://127.0.0.1:1235",
                "target_total_tokens": 13200,
                "repo_root": args.repo_root,
                "rules_sha": tdoc.get("rules_sha256", ""),
                "hw_ref_sha": tdoc.get("hw_ref_sha256", ""),
            }
            static_triage.write_triage_markdown(
                os.path.join(args.audit_root, "logs_static_triage", "triage_report_latest.md"),
                md_meta,
                scan_data,
                batch_meta_list,
                new_decisions,
            )

    # 2. Replay Mode B (Adversarial Skeptic)
    adv_runs = sorted(glob.glob(os.path.join(args.audit_root, "logs_adversarial", "runs", "run_*")))
    if adv_runs:
        latest_adv_run = adv_runs[-1]
        sk_files = sorted(glob.glob(os.path.join(latest_adv_run, "skeptic_CAND-*.json")))
        before_surv, after_surv, after_hw, after_fals = [], [], [], []
        evaluated_recs = []
        for sf in sk_files:
            sdoc = json.load(open(sf, "r", encoding="utf-8"))
            cand = dict(sdoc["candidate"])
            old_v = sdoc["skeptic"].get("verdict")
            if old_v in ("SURVIVED_CONFIRMED", "DOWNGRADED"):
                before_surv.append(cand["candidate_id"])
            s_verdict = extract_json_payload(sdoc["raw_response"])
            cand, s_verdict = adversarial_verify.verify_and_finalize_skeptic_verdict(cand, s_verdict, repo_idx)
            is_s_cached = bool(sdoc.get("cache_hit") or (sdoc.get("usage") or {}).get("cached"))
            bgt_s = sdoc.get("budget", {"est_prompt_tokens": 0, "est_total_tokens": 0})
            norm_u = adversarial_verify.normalize_skeptic_usage(sdoc.get("usage", {}), int(bgt_s.get("est_total_tokens") or 0))
            evaluated_recs.append({
                "candidate": cand,
                "cache_hit": is_s_cached,
                "budget": bgt_s,
                "xref_count": sdoc.get("xref_count", 0),
                "usage": norm_u,
                "duration_ms": sdoc.get("duration_ms", 0),
                "skeptic": s_verdict,
            })
            v_up = s_verdict["verdict"]
            if v_up in ("SURVIVED_CONFIRMED", "DOWNGRADED"):
                after_surv.append(
                    f"[{s_verdict['final_severity']}] {cand['title']} | {cand['file']}:L{cand['line_start']:04d}-L{cand['line_end']:04d} ({cand['symbol']}) | fix={s_verdict['final_fix']}"
                )
            elif v_up == "NEEDS_HARDWARE_TEST":
                after_hw.append(
                    f"[{s_verdict['final_severity']}] {cand['title']} | {cand['file']}:L{cand['line_start']:04d}-L{cand['line_end']:04d}"
                )
            else:
                after_fals.append(cand["candidate_id"])
        summary["mode_b"] = {
            "skeptic_calls_replayed": len(sk_files),
            "before_survived": len(before_surv),
            "after_survived": len(after_surv),
            "after_bench_test": len(after_hw),
            "after_falsified": len(after_fals),
            "survived_items": after_surv,
            "bench_items": after_hw,
        }
        if args.write_reports:
            v_latest_p = os.path.join(args.audit_root, "logs_adversarial", "skeptic_verdicts_latest.json")
            v_doc = json.load(open(v_latest_p, "r", encoding="utf-8")) if os.path.isfile(v_latest_p) else {}
            v_doc["suite_version"] = AUDIT_SUITE_VERSION
            v_doc["results"] = evaluated_recs
            json.dump(v_doc, open(v_latest_p, "w", encoding="utf-8"), indent=2)
            adv_meta = {
                "suite_version": AUDIT_SUITE_VERSION,
                "date": now_str,
                "mode": f"REPLAY-{AUDIT_SUITE_VERSION.upper()}",
                "pass_mode": "both",
                "seed_from": v_doc.get("seed_from", "static_triage"),
                "hunter_model": v_doc.get("hunter_model", "qwen2.5-coder-14b-instruct-mlx"),
                "skeptic_model": v_doc.get("skeptic_model", "qwen2.5-coder-14b-instruct-mlx"),
                "target_total_tokens": 13000,
                "repo_root": args.repo_root,
                "rules_sha": "",
                "hw_ref_sha": "",
            }
            adversarial_verify.write_adversarial_markdown(
                os.path.join(args.audit_root, "logs_adversarial", "adversarial_report_latest.md"),
                adv_meta,
                [],
                evaluated_recs,
            )

    # 3. Replay Pipeline (15 Stages)
    stage_order = ["1", "2a", "2b", "3", "4a1", "4a2", "4b1", "4b2", "5", "6", "7a", "7b", "8", "9a", "9b"]
    st_dir = os.path.join(args.audit_root, "logs_pipeline", "latest_stages")
    if os.path.isdir(st_dir):
        before_pipe, after_pipe, dropped_pipe = [], [], []
        rebuilt_chunks = []
        for st in stage_order:
            sp = os.path.join(st_dir, f"stage_{st}.json")
            if not os.path.isfile(sp):
                continue
            sdoc = json.load(open(sp, "r", encoding="utf-8"))
            raw_md = sdoc.get("response", "")
            before_pipe.extend(count_md_bugs(raw_md))
            step1 = run_stage.resolve_literal_file_placeholders(raw_md, sdoc.get("snippets") or {}, sdoc.get("files") or [])
            step2, d_notes = filter_stage_markdown_with_repo(step1, repo_idx)
            step3 = run_stage.sanitize_stage_markdown(step2, truncated_at_limit=False)
            dropped_pipe.extend(d_notes)
            after_pipe.extend(count_md_bugs(step3))
            rebuilt_chunks.append((st, sdoc, step3))
        summary["pipeline"] = {
            "stages_replayed": len(rebuilt_chunks),
            "before_findings": len(before_pipe),
            "after_findings": len(after_pipe),
            "dropped_false_positives": len(dropped_pipe),
            "surviving_items": after_pipe,
        }
        if args.write_reports and rebuilt_chunks:
            out_md = os.path.join(args.audit_root, "logs_pipeline", "full_audit_report_latest.md")
            with open(out_md, "w", encoding="utf-8") as f:
                f.write(f"# MultiFX LilyGO T-Display-S3 Full Local Audit Report (Pipeline {AUDIT_SUITE_VERSION} — Source-Verified)\n\n- **Suite Version:** `{AUDIT_SUITE_VERSION}`\n\n---\n")
                for st, sdoc, clean_md in rebuilt_chunks:
                    f.write(f"\n## Stage {st}\n\n- **Targets:** `{', '.join(sdoc.get('files') or [])}`\n\n{clean_md}\n\n---\n")

    # 4. Replay Aider (15 Stages)
    aider_dir = os.path.join(args.audit_root, "logs_aider")
    aider_files = sorted(glob.glob(os.path.join(aider_dir, "aider_stage_*.md")))
    if aider_files:
        before_aid, after_aid, dropped_aid = [], [], []
        combined_parts = [f"# MultiFX LilyGO T-Display-S3 Consolidated Aider Audit Report ({AUDIT_SUITE_VERSION} — Source-Verified)\n\n- **Suite Version:** `{AUDIT_SUITE_VERSION}`\n\n---"]
        for af in aider_files:
            raw_md = open(af, "r", encoding="utf-8", errors="replace").read()
            before_aid.extend(count_md_bugs(raw_md))
            clean_md, d_notes = filter_stage_markdown_with_repo(raw_md, repo_idx)
            dropped_aid.extend(d_notes)
            after_aid.extend(count_md_bugs(clean_md))
            pad = os.path.basename(af).replace("aider_stage_", "").replace(".md", "")
            combined_parts.append(f"\n## Stage {pad}\n\n{clean_md}\n\n---")
            if args.write_reports:
                open(af, "w", encoding="utf-8").write(clean_md + "\n")
        if args.write_reports:
            open(os.path.join(aider_dir, "full_aider_report_latest.md"), "w", encoding="utf-8").write("\n".join(combined_parts) + "\n")
        summary["aider"] = {
            "stages_replayed": len(aider_files),
            "before_findings": len(before_aid),
            "after_findings": len(after_aid),
            "dropped_false_positives": len(dropped_aid),
            "surviving_items": after_aid,
        }

    elapsed = (time.time() - t0) * 1000.0
    summary["simulation_time_ms"] = round(elapsed, 1)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
