# MultiFX Unified Audit Suite — Changelog

## [v22] — 2026-12-11
### Changed
- Automated pre-commit version bump covering `.DS_Store`, `.aider.tags.cache.v4/cache.db`, `.gitignore`, `.oracle_state/ast_slice_cache.json`, `.oracle_state/autotune_profile.env`, `.oracle_state/autotune_profile.json` (+14 more).

## [v21] — 2026-12-11
### Changed
- Automated pre-commit version bump covering `check_prereqs.sh`, `ensure_deps.sh`, `run_self_test.sh`.

## [v20] — 2026-12-11
### Changed
- Automated pre-commit version bump covering `aider_stages/run_aider_stage.sh`, `audit_common.py`, `audit_source_verifier.py`, `check_prereqs.sh`, `package_cloud_verify.sh`, `run_adversarial_audit.sh` (+6 more).

## [v19] — 2026-12-11
### Changed
- Automated pre-commit version bump covering `.cursorrules`, `.githooks/pre-commit`, `AGENTS.md`, `CLAUDE.md`, `aider_stages/run_aider_stage.sh`, `audit_common.py` (+8 more).

## [v18] — 2026-12-10
### Fixed
- **Contradiction-Free Deterministic `CAND-003` (`turnScreenOff` / `GPIO 15 LOW`) Proof (`adversarial_verify.py`):** `verify_and_finalize_skeptic_verdict()` now replaces Qwen 14B's self-contradictory `FP-01` battery commentary on `SystemActions.h:turnScreenOff()` with an exact source-verified proof citing USB VBUS diode `D1` / PMOS `Q1` backlight latch-on and battery `3.3V` ST7789/`BAT_ADC` rail cutoff.
- **LilyGO-Targeted English Web Verification & Tavily Synthesis (`verify_findings.py`):** Anchors board/schematic findings with `"LilyGO T-Display-S3 ESP32-S3"`, excludes conflicting Waveshare pinout domains (where `GPIO 15` is `LCD_BL`), strips repo-private variable/rule names (`hannLUT`, `FP-01`, etc.), demotes untranslated `zh_CN`/CJK and legacy ESP-IDF `v4.x` links in favor of English `stable`/`latest` docs, formats clean section headings, and renders Tavily's synthesized `Web Evidence Synthesis` answer in `--no-llm` mode.
- **Cross-File ESP-DSP SIMD Alignment Verifier (`MFX-DSP-001` in `audit_source_verifier.py` + `static_triage.py`):** `RepoTruthIndex.verify_simd_buffer_alignment()` verifies `>=16`-byte (`64`-byte) alignment across `DSPEngine.h`, `AudioPipeline.h`, and `AudioBufferManager.h`, escalating any caller-supplied `float*` buffer without proven cross-file alignment to `NEEDS_CROSS_FILE_CHECK`.
- **Mode A Section 4 False-Positive Rationale Grounding (`audit_source_verifier.py` + `static_triage.py`):** Eliminates verbatim rule-prompt echoes and inaccurate 1-line FP rationales (`SpinlockGuard.h` dual-core `portMUX_TYPE` RAII fact, `FX_Freeze.h` maximum upper-bound clamp `96000`, `turnScreenOn`/`DisplayManager::begin` runtime `GPIO 15 HIGH` restoration, and `DisplayManager.h` single-task Core 1 UI verification).
- **Exact Mode B Retry Token Accounting (`adversarial_verify.py`, `oracle_engine.py`, `replay_simulate.py`):** Records both `total_tokens` (cumulative `prompt + completion` across retry calls) and `peak_call_tokens` (single-call `< 14k` context cap check), automatically repairing legacy `v16`/`v17` retry logs during replay.
- **C++ `__attribute__((...))` & Long-Method Symbol Slicer + Free-RAM `Lvl 4` Autotune Guard (`audit_common.py`, `oracle_engine.py`):** Strips balanced `__attribute__((...))` / `IRAM_ATTR` qualifiers and scans up to 450/650 lines so `AudioTask.h` resolves `AudioDSPTask` (never `__attribute__`) and long switch/UI methods resolve their true C++ enclosing method instead of `global_or_block` (while bridging existing AST-cache entries seamlessly), and ignores isolated 5-second `vm_pressure_level: 4` blips when free RAM is `>= 20%`.

## [v17] — 2026-12-10
### Added
- **Permanent Root `Log_dir_structure.txt`:** Packaged at the bundle root and automatically installed into `/Users/jose/Documents/Scripts and settings/MultiFX_audit_logs/Log_dir_structure.txt` via `install_v17.sh` (enforced by `run_self_test.sh`).
- **Zero-Variable Post-Audit Subcommands (`~/Documents/audit_preflight.sh`):** Added `verify-web`, `package-cloud`, `save-cloud`, `doctor`, and `self-test` directly on `audit_preflight.sh`, plus a post-revert copy-pasteable next-steps banner with fully expanded literal paths.
- **Cloud Verification Packager (`package_cloud_verify.sh`):** One-command zero-VRAM bundler creating `~/Desktop/MultiFX_cloud_verify_<ts>.zip`.
- **Prerequisites Doctor & Offline Self-Test Gate (`check_prereqs.sh`, `run_self_test.sh`):** Added zero-VRAM environment diagnostics and offline verification runner.
- **Configuration & Git Hygiene (`CHANGELOG.md`, `.env.example`, `.gitignore`):** Added `.env.local` auto-loading and root `.gitignore`.

## [v16] — 2026-12-10
### Added
- **Zero-VRAM Cached `run-chain` Fast-Path (`audit_preflight.sh` + `oracle_engine.py --mode chain`):** Verifies 100% Mode A + Mode B AST-slice cache hits before calling `apply_preflight`, skipping VRAM changes and 9 GB LM Studio startup when no C++ slices changed.
- **Explicit `AST-CACHED` & `CACHED` Report Badges + Autotune Guard:** Labels cached runs clearly and prevents 0-VRAM cached runs from loosening live 14B RAM/reload limits.

## [v15] — 2026-12-10
### Fixed
- **Strict Seed-Keyed JSON Schema & Syntactic C++ Fix Gate:** Eliminated multi-seed omissions (`84/84`) and false `GUARD-OVERRIDE` promotions, cutting Mode B runtime by `2.3x`.

## [v12–v14] — 2026-12-08 to 2026-12-10
### Added
- Unattended passwordless VRAM + `caffeinate -di` preflight manager (`audit_preflight.sh`, `set_vram.sh`), Mode A (`static_triage.py`), Mode B Hunter/Skeptic (`adversarial_verify.py`), deterministic C++ `RepoTruthIndex` source verifier (`audit_source_verifier.py`), offline replay harness (`replay_simulate.py`), and non-AI Oracle self-tuner (`oracle_engine.py`).
