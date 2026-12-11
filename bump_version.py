#!/usr/bin/env python3
# Automatic VERSION.txt bumper & companion-file synchronizer for Local_audit_scripting_for_local_LLM.
# Keeps VERSION.txt, Log_dir_structure.txt, CHANGELOG.md, CLAUDE.md, AGENTS.md, and .cursorrules synced.

import argparse
import datetime
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

VERSION_RE = re.compile(r'^(v?)(\d+)(?:\.(\d+))?(?:\.(\d+))?$')


def compute_next_version(current: str, mode: str) -> str:
    m = VERSION_RE.match(current.strip())
    if not m:
        raise ValueError(f'Unsupported version format in VERSION.txt: {current!r}')
    prefix, p1, p2, p3 = m.group(1), int(m.group(2)), m.group(3), m.group(4)
    if mode == 'major':
        if p3 is not None:
            return f'{prefix}{p1 + 1}.0.0'
        if p2 is not None:
            return f'{prefix}{p1 + 1}.0'
        return f'{prefix}{p1 + 1}'
    if mode == 'minor':
        if p3 is not None:
            return f'{prefix}{p1}.{int(p2) + 1}.0'
        if p2 is not None:
            return f'{prefix}{p1}.{int(p2) + 1}'
        return f'{prefix}{p1}.1'
    if p3 is not None:
        return f'{prefix}{p1}.{p2}.{int(p3) + 1}'
    if p2 is not None:
        return f'{prefix}{p1}.{int(p2) + 1}'
    return f'{prefix}{p1 + 1}'


def sync_repo_version(
    root: Path,
    target_ver: str,
    note: str = '',
    dry_run: bool = False,
    today: str = '',
) -> list[str]:
    target_ver = target_ver.strip()
    if not VERSION_RE.match(target_ver):
        raise ValueError(f'Invalid target version: {target_ver!r}')
    date_str = today or datetime.date.today().isoformat()
    bullet = note.strip() or 'Automated version sync across suite metadata and documentation.'
    updates: list[tuple[Path, str]] = []

    ver_p = root / 'VERSION.txt'
    cur_ver_raw = ver_p.read_text(encoding='utf-8') if ver_p.exists() else ''
    if cur_ver_raw != f'{target_ver}\n':
        updates.append((ver_p, f'{target_ver}\n'))

    struct_p = root / 'Log_dir_structure.txt'
    if struct_p.exists():
        st_old = struct_p.read_text(encoding='utf-8')
        st_new = re.sub(
            r'(# MultiFX Unified Audit Suite — Directory & Logs Structure \()v?\d+(?:\.\d+)*(\))',
            lambda m: f'{m.group(1)}{target_ver}{m.group(2)}',
            st_old,
            count=1,
        )
        st_new = re.sub(
            r'(Canonical suite version stamp \(")v?\d+(?:\.\d+)*("\))',
            lambda m: f'{m.group(1)}{target_ver}{m.group(2)}',
            st_new,
            count=1,
        )
        st_new = re.sub(
            r'(architectural changelog \(v12 through )v?\d+(?:\.\d+)*(\))',
            lambda m: f'{m.group(1)}{target_ver}{m.group(2)}',
            st_new,
            count=1,
        )
        if st_new != st_old:
            updates.append((struct_p, st_new))

    chg_p = root / 'CHANGELOG.md'
    if chg_p.exists():
        chg_old = chg_p.read_text(encoding='utf-8')
        has_sec = (
            f'## [{target_ver}]' in chg_old
            or re.search(rf'^##\s+{re.escape(target_ver)}\b', chg_old, flags=re.M) is not None
        )
        if not has_sec:
            entry = (
                f'## [{target_ver}] — {date_str}\n'
                f'### Changed\n'
                f'- {bullet}\n'
            )
            lines = chg_old.splitlines(keepends=True)
            if lines and lines[0].startswith('# '):
                rest = ''.join(lines[1:]).lstrip('\n')
                chg_new = f'{lines[0]}\n{entry}\n{rest}'
            else:
                chg_new = f'{entry}\n{chg_old}'
            updates.append((chg_p, chg_new))

    for doc_name in ('CLAUDE.md', 'AGENTS.md', '.cursorrules'):
        doc_p = root / doc_name
        if doc_p.exists():
            d_old = doc_p.read_text(encoding='utf-8')
            d_new = re.sub(
                r'^(# .+\(`)v?\d+(?:\.\d+)*(`\))',
                lambda m: f'{m.group(1)}{target_ver}{m.group(2)}',
                d_old,
                count=1,
            )
            if d_new != d_old:
                updates.append((doc_p, d_new))

    touched = [p.name for p, _ in updates]
    if not dry_run:
        for p, content in updates:
            p.write_text(content, encoding='utf-8')
    return touched


def verify_sync(root: Path) -> None:
    ver_p = root / 'VERSION.txt'
    if not ver_p.exists():
        raise AssertionError('Missing VERSION.txt')
    ver = ver_p.read_text(encoding='utf-8').strip()
    if not VERSION_RE.match(ver):
        raise AssertionError(f'Invalid VERSION.txt value: {ver!r}')
    st = (root / 'Log_dir_structure.txt').read_text(encoding='utf-8')
    chg = (root / 'CHANGELOG.md').read_text(encoding='utf-8')
    if f'({ver})' not in st:
        raise AssertionError(f'Log_dir_structure.txt header out of sync with {ver}')
    if f'## [{ver}]' not in chg and f'## {ver}' not in chg:
        raise AssertionError(f'CHANGELOG.md missing section for {ver}')


def git_head_version(root: Path) -> str:
    for candidate in ('VERSION.txt', 'SUITE_VERSION.txt'):
        res = subprocess.run(
            ['git', '-C', str(root), 'show', f'HEAD:{candidate}'],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
    return ''


def run_pre_commit(root: Path) -> int:
    if os.environ.get('SKIP_VERSION_BUMP', '0') == '1':
        print('[INFO] SKIP_VERSION_BUMP=1 — skipping automatic version bump.')
        return 0
    if not shutil.which('git') or not (root / '.git').exists():
        return 0
    staged_res = subprocess.run(
        ['git', '-C', str(root), 'diff', '--cached', '--name-only'],
        capture_output=True,
        text=True,
        check=True,
    )
    staged = [ln.strip() for ln in staged_res.stdout.splitlines() if ln.strip()]
    if not staged:
        return 0

    cur_ver = (root / 'VERSION.txt').read_text(encoding='utf-8').strip()
    head_ver = git_head_version(root)
    non_meta = [
        f for f in staged
        if f not in {'VERSION.txt', 'SUITE_VERSION.txt', 'CHANGELOG.md', 'Log_dir_structure.txt'}
    ]
    shown = ', '.join(f'`{f}`' for f in (non_meta or staged)[:6])
    extra = f' (+{len(non_meta) - 6} more)' if len(non_meta) > 6 else ''
    auto_note = f'Automated pre-commit version bump covering {shown}{extra}.'

    if head_ver and cur_ver == head_ver:
        target_ver = compute_next_version(cur_ver, 'patch')
        touched = sync_repo_version(root, target_ver, note=auto_note)
        action_label = f'{cur_ver} -> {target_ver}'
    else:
        target_ver = cur_ver
        touched = sync_repo_version(root, target_ver, note=auto_note)
        action_label = f'{target_ver} (manual version preserved, synced companion files)'

    if touched:
        subprocess.run(['git', '-C', str(root), 'add', '--', *touched], check=True)
        print(f'[AUTO-VERSION] {action_label} | staged: {", ".join(touched)}')
    return 0


def install_hook(root: Path) -> None:
    hook_p = root / '.githooks' / 'pre-commit'
    if not hook_p.exists():
        raise FileNotFoundError(f'Missing hook file: {hook_p}')
    hook_p.chmod(0o755)
    if shutil.which('git') and (root / '.git').exists():
        subprocess.run(['git', '-C', str(root), 'config', 'core.hooksPath', '.githooks'], check=True)
        print('[OK] Activated Git pre-commit hook (core.hooksPath = .githooks)')
    else:
        print('[INFO] Marked .githooks/pre-commit executable (git repo not detected yet)')


def run_self_test() -> int:
    assert compute_next_version('v18', 'patch') == 'v19'
    assert compute_next_version('v18', 'minor') == 'v18.1'
    assert compute_next_version('v18.1', 'patch') == 'v18.2'
    assert compute_next_version('1.9.6', 'patch') == '1.9.7'
    assert compute_next_version('1.9.6', 'minor') == '1.10.0'
    assert compute_next_version('1.9.6', 'major') == '2.0.0'
    with tempfile.TemporaryDirectory(prefix='bump_ver_selftest_') as tmp:
        troot = Path(tmp)
        (troot / 'VERSION.txt').write_text('v18\n', encoding='utf-8')
        (troot / 'Log_dir_structure.txt').write_text(
            '# MultiFX Unified Audit Suite — Directory & Logs Structure (v18)\n'
            '├── VERSION.txt # Canonical suite version stamp ("v18")\n'
            '├── CHANGELOG.md # Release history and architectural changelog (v12 through v18)\n',
            encoding='utf-8',
        )
        (troot / 'CHANGELOG.md').write_text(
            '# MultiFX Unified Audit Suite — Changelog\n\n## [v18] — 2026-12-10\n### Fixed\n- Init.\n',
            encoding='utf-8',
        )
        (troot / 'CLAUDE.md').write_text('# CLAUDE.md — MultiFX Suite (`v18`)\n', encoding='utf-8')
        touched = sync_repo_version(troot, 'v19', note='Self-test bump.', today='2026-12-11')
        assert set(touched) == {'VERSION.txt', 'Log_dir_structure.txt', 'CHANGELOG.md', 'CLAUDE.md'}
        verify_sync(troot)
        assert '(`v19`)' in (troot / 'CLAUDE.md').read_text(encoding='utf-8')
        assert sync_repo_version(troot, 'v19', note='Idempotent re-run.') == []
    print('[PASS] bump_version.py self-test passed')
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description='Bump or sync VERSION.txt and companion files.')
    ap.add_argument('--root', default=str(Path(__file__).resolve().parent))
    grp = ap.add_mutually_exclusive_group()
    grp.add_argument('--patch', action='store_true', help='Increment trailing version segment (default)')
    grp.add_argument('--minor', action='store_true', help='Increment minor version segment')
    grp.add_argument('--major', action='store_true', help='Increment major version segment')
    grp.add_argument('--set', dest='set_ver', metavar='VER', help='Set explicit version (e.g. v19 or v18.1)')
    grp.add_argument('--sync-only', action='store_true', help='Sync companion files to current VERSION.txt')
    grp.add_argument('--pre-commit', action='store_true', help='Run automatic Git pre-commit hook logic')
    grp.add_argument('--verify-sync', action='store_true', help='Verify VERSION.txt matches companion files')
    grp.add_argument('--install-hook', action='store_true', help='Configure git core.hooksPath to .githooks')
    grp.add_argument('--self-test', action='store_true', help='Run isolated sandbox unit tests')
    ap.add_argument('--note', default='', help='Custom CHANGELOG.md bullet note')
    ap.add_argument('--dry-run', action='store_true', help='Preview changes without writing files')
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()
    root = Path(args.root).resolve()
    if args.install_hook:
        install_hook(root)
        return 0
    if args.verify_sync:
        verify_sync(root)
        print(f'[OK] VERSION.txt ({(root / "VERSION.txt").read_text(encoding="utf-8").strip()}) is synced.')
        return 0
    if args.pre_commit:
        return run_pre_commit(root)

    cur_ver = (root / 'VERSION.txt').read_text(encoding='utf-8').strip()
    if args.sync_only:
        target = cur_ver
    elif args.set_ver:
        target = args.set_ver.strip()
    elif args.major:
        target = compute_next_version(cur_ver, 'major')
    elif args.minor:
        target = compute_next_version(cur_ver, 'minor')
    else:
        target = compute_next_version(cur_ver, 'patch')

    touched = sync_repo_version(root, target, note=args.note, dry_run=args.dry_run)
    prefix = '[DRY-RUN]' if args.dry_run else '[BUMPED]'
    print(f'{prefix} {cur_ver} -> {target} | files: {", ".join(touched) if touched else "already synced"}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
