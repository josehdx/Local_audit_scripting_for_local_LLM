# CLAUDE.md — MultiFX Unified Local LLM Audit Suite (`v20`)

Technical reference and editing contract for `Local_audit_scripting_for_local_LLM` (`MultiFX_audit_logs`).

## Incremental Edit & Minimal-Context Contract
- **Incremental Edits Only**: Apply surgical edits to existing Python, Bash, JSON, and Markdown files. Never output or rewrite full files, and never repeat untouched functions or imports.
- **`SEARCH / REPLACE` Output Format**: When proposing code edits in chat or CLI responses, use exact `SEARCH / REPLACE` blocks with 2-3 unchanged anchor lines above and below:
  ```text
  File: path/to/file.py
  <<<<<<< SEARCH
  [exact existing lines with 2-3 unchanged anchor lines]
  =======
  [exact replacement lines — complete, zero placeholders]
  >>>>>>> REPLACE
  ```
- **Zero Placeholders**: Never emit `# ... existing code ...`, `// ... unchanged ...`, or truncated function bodies inside `SEARCH` or `REPLACE`.
- **Minimal Input Context (Keep Prompts Small)**:
  - Traceback or syntax error at line `N`: `nl -ba path/to/file.py | sed -n '45,85p'` + error output
  - Bug in a specific function: `grep -n -C 12 "def function_name" path/to/file.py`
  - Reviewing recent edits: `git diff` (or `git diff -U5`)
  - Multi-turn session on 1-2 files: share the target file once on Turn 1, then exchange `SEARCH / REPLACE` blocks only
- **Verification Command**: End every code change by running (or instructing to run) `./run_self_test.sh`.

## Architecture & Invariants
- **Stateless Token Gate (`audit_common.py`)**: Keep every local MLX LLM call strictly stateless and within the `< 14k` target (`< 24576` hard context cap), preserving `__attribute__((...))`-aware C++ function slicing and SARIF v2.1.0 output.
- **Deterministic C++ Source Verifier (`audit_source_verifier.py`)**: All Mode A (`static_triage.py`) and Mode B (`adversarial_verify.py`) verdicts pass through `RepoTruthIndex` (null-check verification, cross-file `>=16`-byte ESP-DSP SIMD alignment, single-task Core 1 UI checks, and grounded `FP-01..FP-06` rationales).
- **Non-AI Oracle & AST Cache (`oracle_engine.py`)**: Preserve `.oracle_state/ast_slice_cache.json` incremental hashing, zero-VRAM `--mode chain` fast-paths, Canary Regression gates, and Free-RAM Lvl 4 Autotune Guards.
- **Web Verification & Hygiene (`verify_findings.py`, `Log_dir_structure.txt`)**: Keep LilyGO T-Display-S3 board query anchoring and C++ `||` pipe-safe parsing intact. Keep `VERSION.txt`, `CHANGELOG.md`, and `Log_dir_structure.txt` synchronized, and never commit `.env.local` or secret keys.

## Key Commands
```bash
./check_prereqs.sh          # Zero-VRAM prerequisites & environment doctor
./run_self_test.sh          # Zero-VRAM offline self-test, Canary Oracle, fixture Mode A/B, & replay
python3 bump_version.py     # Manual VERSION.txt bump/sync (auto-runs on git commit via .githooks/pre-commit)
python3 replay_simulate.py  # Sub-second offline replay of recorded audit batches
```
