#!/usr/bin/env python3
"""
Deterministic C++ Source-Truth Gatekeeper for MultiFX Local LLM Audits (v14).

Shifts objective C++ code-fact verification out of the 4-bit 14B LLM and into
deterministic Python repository analysis across ALL 4 audit suites:
  - Mode A (`static_triage.py`)
  - Mode B (`adversarial_verify.py`)
  - Approach 1 Pipeline (`run_stage.py`)
  - Approach 2 Aider (`aider_stages/run_aider_stage.sh`)
"""

import argparse
import os
import re
import shutil
import sys
from audit_common import iter_target_lilygo_files, mask_inactive_preprocessor_lines


GENERIC_SCHEMA_ECHO_RE = re.compile(
    r"(?:"
    r"concrete\s+live-rig\s+event\s+reaching\s+this\s+line|"
    r"unreachable\s*/\s*boot-only|"
    r"concrete\s+esp32-s3\s+crash/rail\s+mechanism|"
    r"live-rig\s+trigger\s*\(or\s+why\s+unreachable\)|"
    r"exact\s+esp32-s3\s*/\s*schematic\s+mechanism|"
    r"minimal\s+1-line\s+c\+\+\s+fix|"
    r"see\s+slice\s+context|"
    r"unverified\s*[—-]+\s*needs\s+cross-file\s+check"
    r")",
    re.IGNORECASE,
)


def strip_cpp_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    return "\n".join(re.sub(r"//.*$", "", ln) for ln in text.splitlines())


class RepoTruthIndex:
    """Indexes active TARGET_LILYGO C++ source lines, null-guards, bitmasks, and call contexts."""

    def __init__(self, repo_root: str):
        self.repo_root = os.path.abspath(repo_root)
        self.raw_lines = {}
        self.active_lines = {}
        self.active_text = {}

        stress_disabled = True
        st_state_p = os.path.join(self.repo_root, "src", "core", "SystemState.h")
        if os.path.isfile(st_state_p):
            st_txt = open(st_state_p, "r", encoding="utf-8", errors="replace").read()
            if re.search(r"#define\s+ENABLE_STRESS_TESTER\s+(?:true|1)\b", st_txt):
                stress_disabled = False
        self.stress_disabled = stress_disabled

        all_rels = list(iter_target_lilygo_files(self.repo_root))
        st_rel = os.path.join("src", "system", "StressTester.h")
        if os.path.isfile(os.path.join(self.repo_root, st_rel)) and st_rel not in all_rels:
            all_rels.append(st_rel)

        for rel in sorted(all_rels):
            fp = os.path.join(self.repo_root, rel)
            if not os.path.isfile(fp):
                continue
            lines = open(fp, "r", encoding="utf-8", errors="replace").read().splitlines()
            self.raw_lines[rel] = lines
            if rel.endswith("StressTester.h") and self.stress_disabled:
                masked = [(False, ln) for ln in lines]
            elif rel.endswith((".h", ".hpp", ".cpp", ".c", ".ino")):
                masked = mask_inactive_preprocessor_lines(lines)
            else:
                masked = [(True, ln) for ln in lines]
            self.active_lines[rel] = {i + 1: masked[i] for i in range(len(masked))}
            act_only = "\n".join(txt for act, txt in masked if act)
            self.active_text[rel] = strip_cpp_comments(act_only)

        bhal = self.active_text.get("src/hardware/BoardHAL.h", "")
        self.serial0_detached = ("Serial0.end()" in bhal) and ("Serial0.begin" not in bhal)

        self.gpio15_low_sites = []
        for rel, lmap in self.active_lines.items():
            for lno, (act, txt) in lmap.items():
                if act and re.search(
                    r"\b(?:digitalWrite|gpio_set_level)\s*\(\s*(?:15|PWR_EN)\s*,\s*(?:LOW|0)\b",
                    strip_cpp_comments(txt),
                ):
                    self.gpio15_low_sites.append((rel, lno))

    def resolve_rel_path(self, file_hint: str) -> str:
        if not file_hint:
            return ""
        clean = file_hint.strip().strip("`'\"").split(":")[0].strip()
        if clean in self.raw_lines:
            return clean
        base = os.path.basename(clean)
        matches = [r for r in self.raw_lines if os.path.basename(r) == base]
        return matches[0] if len(matches) == 1 else clean

    def max_line(self, rel_file: str) -> int:
        rel = self.resolve_rel_path(rel_file)
        return len(self.raw_lines.get(rel, []))

    def get_enclosing_function_span(self, rel_file: str, line_no: int):
        rel = self.resolve_rel_path(rel_file)
        lines = self.raw_lines.get(rel, [])
        if not lines:
            return 1, 1, "", ""
        ln = max(1, min(int(line_no or 1), len(lines)))

        sig_re = re.compile(
            r"^\s*(?:[\w:<>*&\s]+\s+)?([A-Za-z_~][A-Za-z0-9_:]*)\s*\([^;]*\)\s*(?:const\s*)?(?:override\s*)?(?:__attribute__\s*\(\([^)]*\)\)\s*)?\{"
        )
        ctrl_kw = {"if", "for", "while", "switch", "catch"}
        start_ln = max(1, ln - 35)
        fn_name = ""
        for cand in range(ln, 0, -1):
            s = strip_cpp_comments(lines[cand - 1]).strip()
            m = sig_re.match(s)
            if m and m.group(1) not in ctrl_kw:
                start_ln = cand
                fn_name = m.group(1).split("::")[-1]
                break

        depth = 0
        opened = False
        end_ln = min(len(lines), max(ln + 25, start_ln + 60))
        for idx in range(start_ln, len(lines) + 1):
            code = strip_cpp_comments(lines[idx - 1])
            for ch in code:
                if ch == "{":
                    depth += 1
                    opened = True
                elif ch == "}":
                    depth -= 1
            if opened and depth <= 0 and idx >= ln:
                end_ln = idx
                break

        lmap = self.active_lines.get(rel, {})
        active_fn_code = strip_cpp_comments(
            "\n".join(lmap[i][1] for i in range(start_ln, end_ln + 1) if i in lmap and lmap[i][0])
        )
        return start_ln, end_ln, fn_name, active_fn_code

    def find_symbol_line(self, rel_file: str, symbol: str) -> int:
        rel = self.resolve_rel_path(rel_file)
        if not symbol or rel not in self.raw_lines:
            return 1
        short = symbol.split("::")[-1].strip("()` ")
        if not short:
            return 1
        pat = re.compile(rf"\b{re.escape(short)}\s*\(")
        for idx, ln in enumerate(self.raw_lines[rel], 1):
            if pat.search(strip_cpp_comments(ln)):
                return idx
        return 1

    def is_range_all_inactive(self, rel_file: str, l_start: int, l_end: int) -> bool:
        rel = self.resolve_rel_path(rel_file)
        lmap = self.active_lines.get(rel)
        if not lmap:
            return False
        s = max(1, int(l_start or 1))
        e = min(len(lmap), max(s, int(l_end or s)))
        active_nonblank = [
            i for i in range(s, e + 1)
            if lmap[i][0] and strip_cpp_comments(lmap[i][1]).strip()
        ]
        return len(active_nonblank) == 0

    def count_external_active_callers(self, fn_name: str, defining_rel: str = "") -> list[tuple[str, int]]:
        if not fn_name or fn_name in ("setup", "loop", "AudioDSPTask", "LUTUpdateTask", "usbMscWorkerTask"):
            return [("root_entry", 1)]
        call_re = re.compile(rf"\b{re.escape(fn_name)}\s*\(")
        def_re = re.compile(
            rf"\b(?:void|bool|int|float|uint\w+|int\w+|size_t|static|inline)\s+(?:[\w:]+\s+)*{re.escape(fn_name)}\s*\("
        )
        sites = []
        for rel, lmap in self.active_lines.items():
            for lno, (act, txt) in lmap.items():
                if not act:
                    continue
                clean = strip_cpp_comments(txt)
                if not call_re.search(clean):
                    continue
                if rel == defining_rel and def_re.search(clean) and "{" in clean:
                    continue
                sites.append((rel, lno))
        return sites

    def get_allocation_span_and_null_safety(self, rel_file: str, ptr_name: str = "") -> dict:
        """
        Deterministically inspects heap/PSRAM/sprite allocations in `rel_file` and checks
        whether every dereferenced pointer has a syntactic C++ null check.
        """
        rel = self.resolve_rel_path(rel_file)
        code = self.active_text.get(rel, "")
        lmap = self.active_lines.get(rel, {})
        if not code:
            return {
                "allocated": False,
                "has_null_guard": True,
                "ptrs": [],
                "unguarded_ptrs": [],
                "alloc_lines": [],
                "deref_lines": [],
            }

        alloc_re = re.compile(
            r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\([^;=\n]+\)\s*)?(?:heap_caps_\w*alloc|ps_malloc|ps_calloc|malloc|calloc)\s*\("
        )
        sprite_re = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\.createSprite\s*\(")

        alloc_lines = []
        found_ptrs = []
        for lno, (act, txt) in sorted(lmap.items()):
            if not act:
                continue
            cl = strip_cpp_comments(txt)
            for m in alloc_re.finditer(cl):
                found_ptrs.append(m.group(1))
                alloc_lines.append(lno)
            for m in sprite_re.finditer(cl):
                found_ptrs.append(m.group(1))
                alloc_lines.append(lno)

        candidates = [ptr_name] if ptr_name else list(dict.fromkeys(found_ptrs))
        if not candidates:
            return {
                "allocated": False,
                "has_null_guard": True,
                "ptrs": [],
                "unguarded_ptrs": [],
                "alloc_lines": [],
                "deref_lines": [],
            }

        cross_code = code + "\n" + self.active_text.get("src/core/SystemBootloader.h", "")
        unguarded = []
        deref_lines = []
        for p in candidates:
            pe = re.escape(p)
            has_guard = bool(
                re.search(
                    rf"\bif\s*\([^)]*(?:!\s*{pe}\b|\b{pe}\s*(?:==|!=)\s*(?:nullptr|NULL|0)\b|!\s*{pe}\.getPointer\s*\()",
                    cross_code,
                )
                or re.search(rf"\bif\s*\(\s*{pe}\s*(?:\)|&&|\|\|)", cross_code)
                or re.search(rf"\bwhile\s*\([^)]*\b{pe}\s*==\s*(?:nullptr|NULL)\b", cross_code)
                or re.search(rf"\b{pe}\s*\?\s*{pe}\s*\[", cross_code)
            )
            p_derefs = []
            for lno, (act, txt) in sorted(lmap.items()):
                if not act:
                    continue
                cl = strip_cpp_comments(txt)
                if (
                    re.search(rf"\b(?:memset|memcpy)\s*\(\s*{pe}\b", cl)
                    or re.search(rf"\b{pe}\s*\[", cl)
                    or re.search(rf"\b{pe}\.(?:pushSprite|fillSprite|draw\w+)\s*\(", cl)
                ):
                    p_derefs.append(lno)
            if p_derefs and not has_guard:
                unguarded.append(p)
                deref_lines.extend(p_derefs)

        return {
            "allocated": True,
            "has_null_guard": len(unguarded) == 0,
            "ptrs": candidates,
            "unguarded_ptrs": unguarded,
            "alloc_lines": sorted(set(alloc_lines)),
            "deref_lines": sorted(set(deref_lines)),
        }


def derive_concrete_trigger(rel_file: str, symbol: str, rule_id: str = "", hit_preview: str = "") -> str:
    sym = (symbol or "").strip()
    low_sym = sym.lower()
    if rule_id in ("MFX-PWR-001", "MFX-SLEEP-001") and ("low" in hit_preview.lower() or low_sym == "turnscreenoff"):
        return "2-minute inactivity timeout calling goToLightSleep() -> turnScreenOff()"
    if low_sym in (
        "setup", "run", "allocateall", "allocate", "allocatebuffers",
        "init", "begin", "initdualrole", "checkandapplyupdate", "scanandflashrawpartition",
    ):
        return f"Boot-time initialization executing {sym}() on TARGET_LILYGO"
    if "audiodsptask" in low_sym or ("process" in low_sym and "src/dsp/" in rel_file):
        return f"Core 0 Priority-20 real-time audio block executing {sym}()"
    if sym and sym != "global_or_block":
        return f"Runtime Core 1 execution of {sym}() in {os.path.basename(rel_file)}"
    return f"Active TARGET_LILYGO execution path in {os.path.basename(rel_file)}"


def verify_finding_against_repo(
    repo_idx: RepoTruthIndex,
    rel_file: str,
    l_start: int,
    l_end: int,
    severity: str,
    title: str,
    body: str,
    symbol: str = "",
) -> tuple[bool, str]:
    """
    Universal deterministic C++ code-fact filter for single-pass LLM findings
    (used by both Pipeline `run_stage.py` and Aider `run_aider_stage.sh`).
    """
    rel = repo_idx.resolve_rel_path(rel_file)
    if not rel or rel not in repo_idx.raw_lines:
        return True, ""

    max_ln = repo_idx.max_line(rel)
    eff_sym = (symbol or "").split("::")[-1].strip("()` ")
    if (not l_start or l_start <= 1) and eff_sym:
        l_start = repo_idx.find_symbol_line(rel, eff_sym)
        l_end = max(int(l_end or l_start), l_start)

    ls = int(l_start or 1)
    le = int(l_end or ls)
    if ls > max_ln:
        return False, f"out-of-range line L{ls} (file {rel} has {max_ln} lines)"
    le = min(max_ln, max(ls, le))

    blob = f"{title} | {body}"
    low = blob.lower()

    # 1. Disabled StressTester.h or masked inactive preprocessor block
    if rel.endswith("StressTester.h") and repo_idx.stress_disabled:
        return False, "StressTester.h is disabled in TARGET_LILYGO (ENABLE_STRESS_TESTER == false)"
    if repo_idx.is_range_all_inactive(rel, ls, le) and (le - ls) < 40:
        return False, f"cited lines {rel}:L{ls}-L{le} are inside an inactive preprocessor block"

    _, _, enc_fn, fn_code = repo_idx.get_enclosing_function_span(rel, ls)
    eff_sym = eff_sym or enc_fn

    # 2. Uncalled dead helper methods (`PedalManager::process` behind `return; #if 0`, `PowerManager::fetchADCDMA`)
    if rel.endswith("PedalManager.h"):
        im_code = repo_idx.active_text.get("src/control/InputManager.h", "")
        if "pedals.process" not in im_code:
            return False, "PedalManager::process() is disabled in TARGET_LILYGO (InputManager::processPedals returns before #if 0)"
    if eff_sym == "fetchADCDMA" or (rel.endswith("PowerManager.h") and "adc_continuous_read" in fn_code):
        if not repo_idx.count_external_active_callers("fetchADCDMA", rel):
            return False, "PowerManager::fetchADCDMA() has 0 active callers in TARGET_LILYGO"

    # 3. Compile-time debug macro toggle inversion (`#if ENABLE_SERIAL_DEBUG` -> `#if !ENABLE_SERIAL_DEBUG`)
    if "enable_serial_debug" in low and ("!enable_serial_debug" in low or "collision" in low):
        if repo_idx.serial0_detached:
            return False, "ENABLE_SERIAL_DEBUG is 0 in TARGET_LILYGO and BoardHAL::init() detaches Serial0.end() (FP-02)"

    # 4. Detached Serial0 UART0 false conflict (`FP-02`)
    if ("serial0" in low or "uart" in low) and repo_idx.serial0_detached:
        if "Serial0.begin" not in fn_code:
            return False, "BoardHAL::init() calls Serial0.end(); Serial0.print* is a detached no-op (FP-02)"

    # 5. Division-by-zero without an unguarded `/` or `%` on the cited lines
    if "division by zero" in low or "divide by zero" in low:
        lmap = repo_idx.active_lines.get(rel, {})
        win_code = strip_cpp_comments(
            "\n".join(lmap[i][1] for i in range(max(1, ls - 2), min(max_ln, le + 2) + 1) if i in lmap and lmap[i][0])
        )
        if ("/" not in win_code) and ("%" not in win_code):
            return False, f"no '/' or '%' division operator in {rel}:L{ls}-L{le}"
        if rel.endswith("MonoPolyTracker.h") and re.search(r"\bif\s*\(\s*T0\s*<=", fn_code):
            return False, f"denominator T0 is already guarded by early return in {eff_sym}()"

    # 6. Non-loop or fixed-bound loop claimed as "Infinite Loop" / `commitDSPState` non-blocking check
    if "commitdspstate" in low and ("deadlock" in low or "hang" in low or "timeout" in low):
        if "while" not in fn_code and "if (!dspAckCommit.load" in fn_code:
            return False, "commitDSPState() already returns false immediately without blocking when !dspAckCommit"
    if "infinite loop" in low or "infinite spin" in low:
        if ("while" not in fn_code) and ("for" not in fn_code):
            return False, f"{eff_sym}() contains no loop statements"
        if eff_sym == "render" and "if (!spr.getPointer()" in fn_code:
            return False, "DisplayManager::render() early-return null guard is not a loop"
        if eff_sym == "trackPitch" and "while" not in fn_code:
            return False, "MonoPolyTracker::trackPitch() uses strictly bounded integer for-loops"

    # 7. Guard-inversion: I2S enableChannels() before dsp_is_paused.store(false), or disableAndDestroyChannels() after park
    if "enablechannels" in low or ("i2s" in low and ("unpark" in low or "re-enabled" in low or "re-init" in low)):
        pos_en = fn_code.find("I2SManager::enableChannels()")
        pos_unpark = fn_code.find("dsp_is_paused.store(false")
        if pos_en != -1 and pos_unpark != -1 and pos_en < pos_unpark:
            return False, f"{eff_sym}() already calls I2SManager::enableChannels() before dsp_is_paused.store(false)"
    if "disableanddestroychannels" in low or "channel destruction" in low:
        pos_park_wait = fn_code.find("dsp_ack_parked.load")
        pos_destroy = fn_code.find("I2SManager::disableAndDestroyChannels()")
        if pos_park_wait != -1 and pos_destroy != -1 and pos_park_wait < pos_destroy:
            return False, f"{eff_sym}() already waits for dsp_ack_parked && lut_ack_parked before disableAndDestroyChannels()"

    # 8. Null-pointer / allocation claims where null-guard is already present in source
    if any(k in low for k in ("nullptr", "null pointer", "null check", "allocation failure", "malloc failure", "createsprite")):
        ptr_chk = repo_idx.get_allocation_span_and_null_safety(rel)
        if rel.endswith("FirmwareManager.h") and "if (!buf)" in fn_code:
            return False, "FirmwareManager::checkAndApplyUpdate() already checks if (!buf) and cleans up on OOM"
        if rel.endswith("DisplayManager.h") and "if (!spr.getPointer() || !bgSpr.getPointer()) return;" in repo_idx.active_text.get(rel, ""):
            return False, "DisplayManager::render() already guards !spr.getPointer() || !bgSpr.getPointer() before drawing"
        if ptr_chk["allocated"] and ptr_chk["has_null_guard"]:
            return False, f"all heap/PSRAM allocations in {rel} already have null checks before dereference"

    # 9. Boot-only `GPIO 15 HIGH` falsely flagged as `GPIO 15 LOW` conflict (`DisplayManager::begin`, `main.cpp:setup`)
    if ("gpio 15" in low or "pwr_en" in low) and ("digitalWrite(15, LOW)" not in fn_code):
        if "digitalWrite(15, HIGH)" in fn_code:
            return False, f"{eff_sym}() only latches GPIO 15 HIGH at boot/wake (no digitalWrite(15, LOW) in function)"

    # 10. `BAT_ADC` (`analogRead(4)`) in `BoardHAL::fetchADC` claimed reachable while `GPIO 15` is `LOW`
    if ("bat_adc" in low or "battery adc" in low or "analogread(4)" in low) and rel.endswith("BoardHAL.h"):
        if all(r.endswith("SystemActions.h") for r, _ in repo_idx.gpio15_low_sites):
            sa_code = repo_idx.active_text.get("src/core/SystemActions.h", "")
            if "turnScreenOff();" in sa_code and "turnScreenOn();" in sa_code:
                return False, "GPIO 15 LOW only occurs inside blocking goToLightSleep(), which restores turnScreenOn() (GPIO 15 HIGH) before fetchADC() runs"

    # 11. Boot-only `FirmwareManager` OTA, DSP-parked `SettingsManager::save`, byte-blob NVS alignment, & `vsnprintf`
    if rel.endswith("FirmwareManager.h") and any(k in low for k in ("live audio", "i2s dma", "dsp operation", "during ota")):
        main_code = repo_idx.active_text.get("src/core/main.cpp", "")
        if "FirmwareManager::checkAndApplyUpdate()" in main_code:
            _, _, main_fn, _ = repo_idx.get_enclosing_function_span("src/core/main.cpp", 51)
            if main_fn == "setup":
                return False, "FirmwareManager runs exclusively in setup() before AudioDSPTask or I2S DMA are started"
    if rel.endswith("SettingsManager.h"):
        if "alignment" in low or "loadstorealignment" in low:
            if "dsps_" not in repo_idx.active_text.get(rel, ""):
                return False, "Preferences NVS byte-array getBytes/putBytes uses memcpy/nvs_blob (1-byte aligned, no SIMD dsps_* calls)"
        if "live audio" in low or "dsp operation" in low:
            return False, "all active callers of SettingsManager::save() park Core 0 DSP and destroy I2S channels first"
    if ("vsnprintf" in fn_code or "snprintf" in fn_code) and "buffer overflow" in low and "sizeof(" in fn_code:
        return False, f"{eff_sym}() uses size-bounded vsnprintf/snprintf(..., sizeof(buf), ...)"

    # 12. Single-threaded Core 1 sequential statements in `InputManager::processInputs` claimed to race with each other
    if rel.endswith("InputManager.h") and "race condition" in low and eff_sym == "processInputs":
        return False, "InputManager::processInputs() executes sequentially on Core 1 loop(); consecutive statements in the same thread do not race"

    # 13. Bitmask / modulo / constrain() array-bounds false positives (e.g. Aider Stage 04b2 FX_*.h)
    if any(k in low for k in ("oob", "out-of-bounds", "out of bounds", "exceeds buffer size", "beyond")):
        has_mask_or_wrap = bool(
            re.search(r"&\s*(?:0x1FFF|0xFFFF|8191|4095|2047|1023|511)\b", fn_code)
            or re.search(r"%\s*(?:safeFreezeLen|aLen)\b", fn_code)
            or re.search(r"\bif\s*\(\s*\+\+\w+\s*>=\s*(?:safeFreezeLen|aLen|1009|863)\s*\)\s*\w+\s*=\s*0", fn_code)
            or ("getLfoInterpolated(" in fn_code and "& 1023" in repo_idx.active_text.get("src/dsp/DSPEngine.h", ""))
        )
        if has_mask_or_wrap and rel.startswith("src/dsp/effects/FX_"):
            return False, f"ring-buffer/LUT index in {os.path.basename(rel)} is already bitmasked/wrapped to exact allocation bounds (FP-04)"

    return True, ""


def filter_stage_markdown_with_repo(markdown_text: str, repo_idx: RepoTruthIndex) -> tuple[str, list[str]]:
    """
    Filters Section-2 Markdown findings (from Pipeline `run_stage.py` or Aider `run_aider_stage.sh`)
    against `RepoTruthIndex` BEFORE any duplicate range-merging runs.
    """
    loc_re = re.compile(
        r"(?:`|\b)([A-Za-z0-9_./-]+\.(?:h|hpp|cpp|c|ino|ini|csv))`?(?::L?(\d+)(?:-L?(\d+))?)?(?:\s*\(`?([A-Za-z_~][A-Za-z0-9_:]*)`?\))?"
    )
    bullet_re = re.compile(
        r"^[-*+•]\s*(?:[`*_~]+)?\[(P[012]-(?:Crash|Freeze|Risk))\]\s*([^|\n]+)\|(.*)$",
        re.IGNORECASE,
    )

    lines = markdown_text.splitlines()
    out = []
    dropped_notes = []
    in_sec2 = False
    kept_sec2 = 0
    dropped_sec2 = 0
    skipping_subblock = False
    in_skipped_fence = False

    for ln in lines:
        st = ln.strip()
        if re.match(r"^(?:#{1,4}\s*)?2\.\s*Confirmed\s+Live-Crash", st, re.IGNORECASE):
            in_sec2 = True
            skipping_subblock = False
            in_skipped_fence = False
            out.append(ln)
            continue

        if in_sec2 and st.startswith(("Tokens:", "## Stage ", "---")):
            if kept_sec2 == 0 and dropped_sec2 > 0:
                out.append("- NONE CONFIRMED")
                dropped_sec2 = 0
            in_sec2 = False
            skipping_subblock = False
            in_skipped_fence = False
            out.append(ln)
            continue

        if in_sec2:
            if skipping_subblock:
                if st.startswith("```"):
                    in_skipped_fence = not in_skipped_fence
                    continue
                if in_skipped_fence:
                    continue
                if not st or ln.startswith(("  ", "\t")):
                    continue
                skipping_subblock = False

            mb = bullet_re.match(st)
            if mb:
                sev, raw_title, rest = mb.group(1), mb.group(2).strip().strip("*` "), mb.group(3)
                ml = loc_re.search(ln)
                rel_f = ml.group(1) if ml else ""
                l1 = int(ml.group(2)) if (ml and ml.group(2)) else 0
                l2 = int(ml.group(3)) if (ml and ml.group(3)) else l1
                sym = ml.group(4) if (ml and ml.group(4)) else ""
                keep, why = verify_finding_against_repo(repo_idx, rel_f, l1, l2, sev, raw_title, rest, symbol=sym)
                if not keep:
                    dropped_sec2 += 1
                    skipping_subblock = True
                    dropped_notes.append(f"[{sev}] {raw_title} ({rel_f or '?'}) -> DROPPED: {why}")
                    continue
                kept_sec2 += 1
                out.append(ln)
                continue

        out.append(ln)

    if in_sec2 and kept_sec2 == 0 and dropped_sec2 > 0:
        out.append("- NONE CONFIRMED")

    return "\n".join(out), dropped_notes


def create_masked_repo_mirror(repo_root: str, mirror_dir: str) -> None:
    """
    Creates a lightweight read-only mirror of active `TARGET_LILYGO` files with inactive
    `#ifdef TARGET_BANANA`, `#if 0`, `#if ENABLE_SERIAL_DEBUG` (when 0), and disabled
    `StressTester.h` bodies replaced by `// [inactive in TARGET_LILYGO]` while preserving
    exact 1-based line counts and relative file paths for Aider `--read`.
    """
    idx = RepoTruthIndex(repo_root)
    if os.path.exists(mirror_dir):
        shutil.rmtree(mirror_dir)
    os.makedirs(mirror_dir, exist_ok=True)
    for rel, lmap in idx.active_lines.items():
        dst = os.path.join(mirror_dir, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        rendered = [
            (txt if act else "// [inactive preprocessor block in TARGET_LILYGO]")
            for _, (act, txt) in sorted(lmap.items())
        ]
        with open(dst, "w", encoding="utf-8") as f:
            f.write("\n".join(rendered) + "\n")
    for doc_name in ("AUDIT_RULES.md", "HARDWARE_REF.md", ".aider.conf.yml"):
        src_doc = os.path.join(repo_root, doc_name)
        if os.path.isfile(src_doc):
            shutil.copy2(src_doc, os.path.join(mirror_dir, doc_name))


def main():
    ap = argparse.ArgumentParser(description="Deterministic C++ Source-Truth Verifier for MultiFX audits.")
    ap.add_argument("--repo-root", default="/Users/jose/Documents/Git/MultiFX")
    ap.add_argument("--filter-markdown", default="", help="In-place filter a Stage / Aider Markdown report file")
    ap.add_argument("--create-masked-mirror", default="", help="Create a pre-masked TARGET_LILYGO mirror directory")
    args = ap.parse_args()

    if args.create_masked_mirror:
        create_masked_repo_mirror(args.repo_root, args.create_masked_mirror)
        return

    if args.filter_markdown:
        idx = RepoTruthIndex(args.repo_root)
        raw = open(args.filter_markdown, "r", encoding="utf-8", errors="replace").read()
        filtered, dropped = filter_stage_markdown_with_repo(raw, idx)
        with open(args.filter_markdown, "w", encoding="utf-8") as f:
            f.write(filtered + ("\n" if not filtered.endswith("\n") else ""))
        for note in dropped:
            print(f"[SOURCE-GATEKEEPER] {note}", file=sys.stderr)


if __name__ == "__main__":
    main()
