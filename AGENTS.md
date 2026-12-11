# AGENTS.md — MultiFX Unified Local LLM Audit Suite (`v22`)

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

## Project Guardrails & Verification Gates
- Read `CLAUDE.md` and `Log_dir_structure.txt` before modifying Mode A (`static_triage.py`), Mode B (`adversarial_verify.py`), `audit_source_verifier.py`, `oracle_engine.py`, or `verify_findings.py`.
- Preserve stateless `< 14k` token budgets, deterministic `RepoTruthIndex` C++ checks, and `.oracle_state/` AST-slice cache compatibility.
- Keep `Log_dir_structure.txt` synced whenever root scripts or files are added or removed (`./run_self_test.sh` enforces file-map and version sync).
- `VERSION.txt`, `Log_dir_structure.txt`, and `CHANGELOG.md` auto-bump on `git commit` via `.githooks/pre-commit` (`python3 bump_version.py --install-hook` enables it on a fresh clone).
- Never commit `.env.local` or unredacted API keys; validate all edits with `./run_self_test.sh`.
