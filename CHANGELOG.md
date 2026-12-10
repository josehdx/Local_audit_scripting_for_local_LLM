# MultiFX Unified Audit Suite — Changelog

## [v17] — 2026-12-10
### Added
- **Permanent Root `Log_dir_structure.txt`:** Packaged at the bundle root and automatically installed into `/Users/jose/Documents/Scripts and settings/MultiFX_audit_logs/Log_dir_structure.txt` via `install_v17.sh` (enforced by `run_self_test.sh`).
- **Zero-Variable Post-Audit Subcommands (`~/Documents/audit_preflight.sh`):** Added `verify-web`, `package-cloud`, `save-cloud`, `doctor`, and `self-test` directly on `audit_preflight.sh`, plus a post-revert copy-pasteable next-steps banner with fully expanded literal paths so unset `$AUDIT_DIR` shell variables can never trigger `can't open file '/verify_findings.py'`.
- **Cloud Verification Packager (`package_cloud_verify.sh`):** One-command zero-VRAM bundler creating `~/Desktop/MultiFX_cloud_verify_<ts>.zip` with latest reports, JSONs, telemetry logs, `AUDIT_RULES.md`, `HARDWARE_REF.md`, `platformio.ini`, and dynamically detected flagged `src/**` C++ files for Gemini or Claude Web verification.
- **Prerequisites Doctor & Offline Self-Test Gate (`check_prereqs.sh`, `run_self_test.sh`):** Added zero-VRAM environment diagnostics and a 2-second offline verification runner checking version/structure sync, Python/Bash syntax, Canary Regression Oracle recall, isolated `--fixture` Mode A/B passes, and `verify_findings.py` parsing.
- **Configuration & Git Hygiene (`CHANGELOG.md`, `.env.example`, `.gitignore`):** Added `.env.local` auto-loading (`TAVILY_API_KEY`, `SEARXNG_URL`, `LMS_*`, `MULTIFX_*`), a root `.gitignore` protecting runtime logs/caches, and this `CHANGELOG.md`.

### Fixed
- Unified all remaining fallback version stamps across `run_static_triage.sh`, `run_adversarial_audit.sh`, `run_full_audit.sh`, `run_aider_stage.sh`, `audit_common.py`, and `verify_findings.py` to `v17`.

## [v16] — 2026-12-10
### Added
- **Zero-VRAM Cached `run-chain` Fast-Path (`audit_preflight.sh` + `oracle_engine.py --mode chain`):** Verifies 100% Mode A + Mode B AST-slice cache hits before calling `apply_preflight`, skipping `set_vram.sh`, `caffeinate`, and 9 GB LM Studio startup when no C++ slices changed.
- **Explicit `AST-CACHED` & `CACHED` Report Badges:** Added `Source` column (`**CACHED**` vs. ``LIVE``), `Cache & Execution Summary` headers, and timestamped `*_cached.log` markers without overwriting live-LLM memory logs.
- **Autotune Guard (`evaluate_and_autotune`):** Prevents 0-VRAM cached runs from loosening live 14B RAM/reload limits.

### Fixed
- Restored `resolve_tavily_key()` and preserved C++ `||` operators when parsing Markdown findings in `verify_findings.py`.

## [v15] — 2026-12-10
### Fixed
- **Strict Seed-Keyed JSON Schema (Quirk 2):** Eliminated multi-seed omissions (`84/84` emitted on Attempt 1) and stripped inline `//` comments during Phase-1 scanning.
- **Syntactic C++ Fix Gate (Quirk 1):** Eliminated false `GUARD-OVERRIDE` promotions on `FALSE_POSITIVE` verdicts, cutting Mode B Skeptic runtime by `2.3x` (`4m 31s`).
- **Unified Canonical `SUITE_VERSION.txt`:** Added single-source version stamping and pre-warmed `.oracle_state/ast_slice_cache.json`.

## [v12–v14] — 2026-12-08 to 2026-12-10
### Added
- Unattended passwordless VRAM + `caffeinate -di` preflight manager (`audit_preflight.sh`, `set_vram.sh`), Mode A (`static_triage.py`), Mode B Hunter/Skeptic (`adversarial_verify.py`), deterministic C++ `RepoTruthIndex` source verifier (`audit_source_verifier.py`), offline replay harness (`replay_simulate.py`), and non-AI Oracle self-tuner (`oracle_engine.py`).
