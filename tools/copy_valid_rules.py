#!/usr/bin/env python3
"""
copy_valid_rules.py  —  validate + copy passing rules
Usage:
    python3 copy_valid_rules.py <rules_dir> [options]
Options:
    --termscan PATH   path to termscan.py (default: ./termscan.py)
    --out DIR         destination directory (default: cwd)
    --jobs N          parallel workers (default: 4)
    --auto-fix        repair YAML issues before validating (originals untouched)
    --dry-run         preview without copying
"""

import argparse, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

try:
    import yaml as _yaml
    YAML_OK = True
except ImportError:
    YAML_OK = False

GREEN="\033[92m"; RED="\033[91m"; YELLOW="\033[93m"
CYAN="\033[96m"; RESET="\033[0m"; BOLD="\033[1m"
def cprint(c, m): print(f"{c}{m}{RESET}", flush=True)

# ─────────────────────────────────────────────────────────────
# STAGE 1 — safe: tabs + trailing whitespace only
# ─────────────────────────────────────────────────────────────
def _stage1(content):
    repairs = []; lines = content.splitlines(keepends=True); out = []
    for i, line in enumerate(lines, 1):
        nl = ''
        for s in ('\r\n', '\n', '\r'):
            if line.endswith(s): nl = s; line = line[:-len(s)]; break
        s2 = line.lstrip('\t'); tc = len(line) - len(s2)
        if tc:
            line = ('  ' * tc) + s2
            repairs.append(f"L{i}: leading tabs→spaces")
        if '\t' in line:
            line = line.replace('\t', ' ')
            repairs.append(f"L{i}: inline tabs→spaces")
        line = line.rstrip(' \t'); out.append(line + nl)
    return ''.join(out), repairs


# ─────────────────────────────────────────────────────────────
# STAGE 2 — semantic: only runs when stage-1 still fails parse
# ─────────────────────────────────────────────────────────────
def _stage2(content):
    repairs = []; lines = content.splitlines(keepends=True); out = []
    in_bs        = False   # inside block scalar (| or >)
    bs_ind       = 0
    seq_levels   = set()   # ALL indent levels where '- ' items appear
    meta_indent  = -1      # indent of 'metadata:' key, -1 if not seen
    meta_child   = -1      # expected indent for metadata children

    for i, line in enumerate(lines, 1):
        nl = ''
        for s in ('\r\n', '\n', '\r'):
            if line.endswith(s): nl = s; line = line[:-len(s)]; break

        stripped   = line.lstrip()
        cur_indent = len(line) - len(stripped)

        # Exit block scalar
        if in_bs and stripped and cur_indent <= bs_ind:
            in_bs = False

        # Track seq_levels (ALL seen '- ' positions)
        if re.match(r'^\s+-\s', line):
            seq_levels.add(cur_indent)

        # Detect metadata: key → record child indent
        if re.match(r'^\s+metadata\s*:\s*$', line):
            meta_indent = cur_indent
            meta_child  = cur_indent + 2

        # Exit metadata tracking when we reach a key at or above metadata level
        if meta_indent >= 0 and stripped and not stripped.startswith('-') \
                and cur_indent <= meta_indent \
                and not re.match(r'metadata\s*:', stripped):
            meta_indent = -1; meta_child = -1

        if not in_bs:

            # P2: backtick plain scalar → double-quoted
            m = re.match(r'^(\s*-?\s*[\w][\w-]*\s*:\s*)(`[^`\n]*`)(.*)$', line)
            if m:
                val = m.group(2).replace('\\','\\\\').replace('"','\\"')
                line = m.group(1) + '"' + val + '"' + m.group(3)
                repairs.append(f"L{i}: double-quoted backtick value")

            # P3: "str".method() or 'str'.method() → single-quoted
            m = re.match(
                r'^(\s*-?\s*[\w][\w-]*\s*:\s*)'
                r'((?:"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'))(\.\w+\([^\n]*\))$',
                line)
            if m:
                val = m.group(2) + m.group(3)
                line = m.group(1) + "'" + val.replace("'","''") + "'"
                repairs.append(f"L{i}: single-quoted method call")

            # P4: "str" OPERATOR expression → single-quoted
            # Catches: "..." + x + "...", "..." % x, etc.
            # Only fires when value starts with " but has more non-.method content
            m = re.match(
                r'^(\s*-?\s*(?:pattern[\w-]*)\s*:\s*)'
                r'("(?:[^"\\]|\\.)*"\s*[\+\%\|&][^\n]+)$',
                line)
            if m and not re.match(
                    r'^(\s*-?\s*(?:pattern[\w-]*)\s*:\s*)'
                    r'("(?:[^"\\]|\\.)*")(\.\w+\([^\n]*\))$', line):
                val = m.group(2)
                line = m.group(1) + "'" + val.replace("'","''") + "'"
                repairs.append(f"L{i}: single-quoted string-operator expression")

            # P5: unquoted colon in pattern-* value
            # Skip if starts with " ' { [ | > \
            m = re.match(
                r'^(\s*-?\s*(?:pattern[\w-]*|message|id|languages|severity)\s*:\s*)'
                r'([^\'"{\[|>\\\n].*)$', line)
            if m:
                prefix, value = m.group(1), m.group(2)
                if ':' in value and not re.search(r'https?://', value):
                    escaped = value.replace('\\','\\\\').replace('"','\\"')
                    line = f'{prefix}"{escaped}"'
                    repairs.append(f"L{i}: quoted colon-containing value")

            # P6: missing space after colon
            fixed = re.sub(
                r'^(\s*[-\s]?\s*[A-Za-z_\-][A-Za-z0-9_\-]*)(:)([^\s/\[{|>\'"#\n])',
                lambda m6: m6.group(1) + ': ' + m6.group(3), line)
            if fixed != line:
                repairs.append(f"L{i}: added space after colon")
                line = fixed

            # P7: we: typo → cwe:
            fixed = re.sub(r'^(\s+)we(\s*:)', r'\1cwe\2', line)
            if fixed != line:
                repairs.append(f"L{i}: we→cwe typo")
                line = fixed

            # P8: metadata child re-indentation
            # If a key appears at indent < meta_child but >= meta_indent+1,
            # bump it out to meta_child so it's properly inside metadata.
            if meta_child > 0 and stripped and not re.match(r'^\s*-', line):
                if meta_indent < cur_indent < meta_child:
                    diff  = meta_child - cur_indent
                    line  = (' ' * diff) + line
                    repairs.append(f"L{i}: re-indented metadata child (+{diff} spaces)")
                    # Recalculate after re-indent
                    cur_indent = meta_child

            # P9: orphan bare key inside a sequence — add '- '
            # Uses seq_levels SET so sibling detection survives nested items
            m = re.match(r'^(\s+)([a-z_]\w*)(\s*:(?:\s.*|$))', line)
            if (m and not re.match(r'^\s*-', line)
                    and cur_indent in seq_levels):
                line = m.group(1) + '- ' + m.group(2) + m.group(3)
                repairs.append(f"L{i}: orphan key→list item")

        # Detect block scalar start
        if not in_bs and re.search(r':\s*[|>][-+]?\s*$', line):
            in_bs = True; bs_ind = cur_indent

        out.append(line + nl)
    return ''.join(out), repairs


def repair(content):
    """Staged repair: stage-1 always; stage-2 only when stage-1 still fails."""
    s1, r1 = _stage1(content)
    if YAML_OK:
        try: _yaml.safe_load(s1); return s1, r1
        except: pass
    s2, r2 = _stage2(s1)
    return s2, r1 + r2


# ─────────────────────────────────────────────────────────────
# VALIDATE + COPY
# ─────────────────────────────────────────────────────────────
def validate_file(yaml_path, termscan, auto_fix):
    repairs=[]; validate_path=yaml_path; tmp_path=None
    if auto_fix:
        try:
            content = yaml_path.read_text(encoding='utf-8', errors='replace')
            fixed, repairs = repair(content)
            tmp = tempfile.NamedTemporaryFile(
                mode='w', suffix=yaml_path.suffix, delete=False, encoding='utf-8')
            tmp.write(fixed); tmp.close()
            validate_path = Path(tmp.name); tmp_path = validate_path
        except Exception as e:
            repairs = [f"repair error: {e}"]
    try:
        result = subprocess.run(
            [sys.executable, str(termscan), "validate", str(validate_path)],
            capture_output=True, text=True)
        passed = result.returncode == 0
        output = (result.stderr or result.stdout or "").strip()
    except Exception as e:
        passed = False; output = f"subprocess error: {e}"
    finally:
        if tmp_path and tmp_path.exists():
            try: tmp_path.unlink()
            except: pass
    return yaml_path, passed, output, repairs


def safe_dest(dest_dir, src, seen):
    key = src.name.lower()
    if key not in seen: seen[key] = 1; return dest_dir / src.name
    seen[key] += 1; return dest_dir / f"{src.stem}_{seen[key]}{src.suffix}"


def main():
    p = argparse.ArgumentParser()
    p.add_argument("rules_dir")
    p.add_argument("--termscan", default="./termscan.py")
    p.add_argument("--out",      default=".")
    p.add_argument("--jobs",     type=int, default=4)
    p.add_argument("--auto-fix", action="store_true")
    p.add_argument("--dry-run",  action="store_true")
    args = p.parse_args()

    rules_dir = Path(args.rules_dir).expanduser().resolve()
    termscan  = Path(args.termscan).expanduser().resolve()
    dest_dir  = Path(args.out).expanduser().resolve()

    if not rules_dir.is_dir():  cprint(RED, f"[ERROR] Not found: {rules_dir}");           sys.exit(1)
    if not termscan.is_file():  cprint(RED, f"[ERROR] termscan.py not found: {termscan}"); sys.exit(1)
    if not args.dry_run:        dest_dir.mkdir(parents=True, exist_ok=True)
    if not YAML_OK:             cprint(YELLOW, "[WARN] PyYAML missing — staged repair disabled. pip install pyyaml")

    yaml_files = sorted(p for p in rules_dir.rglob("*")
                        if p.suffix.lower() in (".yaml", ".yml") and p.is_file())
    if not yaml_files: cprint(YELLOW, "No YAML files found."); sys.exit(0)

    cprint(CYAN, f"\n{BOLD}TermScan Rule Validator + Copier")
    cprint(CYAN, f"  Source        : {rules_dir}")
    cprint(CYAN, f"  Dest          : {dest_dir}")
    cprint(CYAN, f"  Files         : {len(yaml_files)}")
    cprint(CYAN, f"  Workers       : {args.jobs}")
    cprint(CYAN, f"  Auto-fix      : {args.auto_fix}")
    cprint(CYAN, f"  Staged repair : {YAML_OK}")
    cprint(CYAN, f"  Dry-run       : {args.dry_run}\n")

    passed_files=[]; failed_files=[]; error_details=[]; total_repairs=0

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = {pool.submit(validate_file, f, termscan, args.auto_fix): f
                   for f in yaml_files}
        done = 0; total = len(futures)
        for future in as_completed(futures):
            path, ok, output, repairs = future.result()
            done += 1; rel = path.relative_to(rules_dir)
            tag = f" [{len(repairs)} fix(es)]" if repairs else ""
            if ok:
                passed_files.append(path); total_repairs += len(repairs)
                cprint(GREEN, f"  [PASS {done:>4}/{total}]  {rel}{tag}")
            else:
                failed_files.append(path)
                reason = next((l.strip() for l in output.splitlines()
                               if "SKIP" in l or "ERROR" in l),
                              output.splitlines()[0] if output else "unknown")
                cprint(RED, f"  [FAIL {done:>4}/{total}]  {rel}")
                error_details.append((rel, reason, repairs))

    seen_names={}; copied=0; copy_errs=0
    print()
    if passed_files:
        action = "[DRY-RUN] Would copy" if args.dry_run else "Copying"
        cprint(BOLD, f"{action} {len(passed_files)} passing file(s) → {dest_dir}\n")
        for src in passed_files:
            dst = safe_dest(dest_dir, src, seen_names)
            rel_src = src.relative_to(rules_dir)
            if args.dry_run:
                cprint(CYAN, f"  WOULD COPY  {rel_src}  →  {dst.name}"); copied += 1
            else:
                try:
                    if args.auto_fix:
                        content = src.read_text(encoding='utf-8', errors='replace')
                        fixed, _ = repair(content)
                        dst.write_text(fixed, encoding='utf-8')
                    else:
                        shutil.copy2(src, dst)
                    cprint(GREEN, f"  COPIED  {rel_src}  →  {dst.name}"); copied += 1
                except OSError as e:
                    cprint(RED, f"  COPY FAILED  {rel_src}: {e}"); copy_errs += 1
    else:
        cprint(YELLOW, "  No files passed — nothing to copy.")

    if error_details:
        print()
        cprint(RED, f"{'─'*60}")
        cprint(RED, f"  {len(error_details)} file(s) FAILED:")
        cprint(RED, f"{'─'*60}")
        for rel, reason, repairs in error_details:
            cprint(YELLOW, f"  {rel}")
            cprint(RED,    f"    ↳ {reason}")
            if repairs and args.auto_fix:
                cprint(YELLOW, f"    ↳ repairs: {'; '.join(repairs[:2])}"
                       + (' ...' if len(repairs) > 2 else ''))

    print()
    cprint(BOLD,   f"{'─'*60}")
    cprint(GREEN,  f"  Passed     : {len(passed_files)}")
    cprint(RED,    f"  Failed     : {len(failed_files)}")
    cprint(GREEN,  f"  Copied     : {copied}")
    if args.auto_fix and total_repairs:
        cprint(CYAN, f"  Auto-fixed : {total_repairs} line(s) repaired")
    if copy_errs:
        cprint(YELLOW, f"  Copy errors: {copy_errs}")
    cprint(BOLD, f"{'─'*60}\n")
    sys.exit(0 if not failed_files else 1)

if __name__ == "__main__": main()
