#!/usr/bin/env python3
"""
diagnose_rules.py  —  deep-inspect failing YAML rule files
Usage:
    python3 diagnose_rules.py <rules_path> [--show N] [--fix-inplace]
    <rules_path> can be a directory or a single file.
"""

import argparse, re, sys
from pathlib import Path

try:
    import yaml as _yaml
    YAML_OK = True
except ImportError:
    YAML_OK = False
    print("[WARN] PyYAML missing — install with: pip install pyyaml")

GREEN="\033[92m"; RED="\033[91m"; YELLOW="\033[93m"
CYAN="\033[96m"; RESET="\033[0m"; BOLD="\033[1m"
def cprint(c, m): print(f"{c}{m}{RESET}", flush=True)


def _stage1(content):
    repairs=[]; lines=content.splitlines(keepends=True); out=[]
    for i, line in enumerate(lines, 1):
        nl=''
        for s in ('\r\n','\n','\r'):
            if line.endswith(s): nl=s; line=line[:-len(s)]; break
        s2=line.lstrip('\t'); tc=len(line)-len(s2)
        if tc: line=('  '*tc)+s2; repairs.append(f"L{i}: tabs→spaces")
        if '\t' in line: line=line.replace('\t',' '); repairs.append(f"L{i}: inline tabs")
        line=line.rstrip(' \t'); out.append(line+nl)
    return ''.join(out), repairs


def _stage2(content):
    repairs=[]; lines=content.splitlines(keepends=True); out=[]
    in_bs=False; bs_ind=0
    seq_levels=set()
    meta_indent=-1; meta_child=-1

    for i, line in enumerate(lines, 1):
        nl=''
        for s in ('\r\n','\n','\r'):
            if line.endswith(s): nl=s; line=line[:-len(s)]; break
        stripped=line.lstrip(); cur_indent=len(line)-len(stripped)
        if in_bs and stripped and cur_indent<=bs_ind: in_bs=False
        if re.match(r'^\s+-\s',line): seq_levels.add(cur_indent)
        if re.match(r'^\s+metadata\s*:\s*$',line):
            meta_indent=cur_indent; meta_child=cur_indent+2
        if meta_indent>=0 and stripped and not stripped.startswith('-') \
                and cur_indent<=meta_indent \
                and not re.match(r'metadata\s*:',stripped):
            meta_indent=-1; meta_child=-1

        if not in_bs:
            m=re.match(r'^(\s*-?\s*[\w][\w-]*\s*:\s*)(`[^`\n]*`)(.*)$',line)
            if m:
                val=m.group(2).replace('\\','\\\\').replace('"','\\"')
                line=m.group(1)+'"'+val+'"'+m.group(3); repairs.append(f"L{i}: backtick→quoted")

            m=re.match(r'^(\s*-?\s*[\w][\w-]*\s*:\s*)((?:"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'))(\.\w+\([^\n]*\))$',line)
            if m:
                val=m.group(2)+m.group(3)
                line=m.group(1)+"'"+val.replace("'","''")+"'"; repairs.append(f"L{i}: method call quoted")

            m=re.match(r'^(\s*-?\s*(?:pattern[\w-]*)\s*:\s*)("(?:[^"\\]|\\.)*"\s*[\+\%\|&][^\n]+)$',line)
            if m and not re.match(r'^(\s*-?\s*(?:pattern[\w-]*)\s*:\s*)("(?:[^"\\]|\\.)*")(\.\w+\([^\n]*\))$',line):
                val=m.group(2)
                line=m.group(1)+"'"+val.replace("'","''")+"'"; repairs.append(f"L{i}: string-op quoted")

            m=re.match(r'^(\s*-?\s*(?:pattern[\w-]*|message|id|languages|severity)\s*:\s*)([^\'"{\[|>\\\n].*)$',line)
            if m:
                p,v=m.group(1),m.group(2)
                if ':' in v and not re.search(r'https?://',v):
                    line=p+'"'+v.replace('\\','\\\\').replace('"','\\"')+'"'; repairs.append(f"L{i}: colon quoted")

            fixed=re.sub(r'^(\s*[-\s]?\s*[A-Za-z_\-][A-Za-z0-9_\-]*)(:)([^\s/\[{|>\'"#\n])',
                          lambda m6:m6.group(1)+': '+m6.group(3),line)
            if fixed!=line: repairs.append(f"L{i}: space after colon"); line=fixed

            fixed=re.sub(r'^(\s+)we(\s*:)',r'\1cwe\2',line)
            if fixed!=line: repairs.append(f"L{i}: we→cwe"); line=fixed

            if meta_child>0 and stripped and not re.match(r'^\s*-',line):
                if meta_indent<cur_indent<meta_child:
                    diff=meta_child-cur_indent; line=(' '*diff)+line
                    repairs.append(f"L{i}: meta re-indent +{diff}"); cur_indent=meta_child

            m=re.match(r'^(\s+)([a-z_]\w*)(\s*:(?:\s.*|$))',line)
            if m and not re.match(r'^\s*-',line) and cur_indent in seq_levels:
                line=m.group(1)+'- '+m.group(2)+m.group(3); repairs.append(f"L{i}: orphan→list item")

        if not in_bs and re.search(r':\s*[|>][-+]?\s*$',line):
            in_bs=True; bs_ind=cur_indent
        out.append(line+nl)
    return ''.join(out), repairs


def repair(content):
    s1,r1=_stage1(content)
    if YAML_OK:
        try: _yaml.safe_load(s1); return s1,r1
        except: pass
    s2,r2=_stage2(s1)
    return s2,r1+r2


def hex_dump(s):
    return ' '.join(f'{ord(c):02x}' for c in s[:80])


def diagnose_file(path, context, fix_inplace):
    raw=path.read_text(encoding='utf-8',errors='replace')
    s1,r1=_stage1(raw)
    s1_ok=False
    if YAML_OK:
        try: _yaml.safe_load(s1); s1_ok=True
        except: pass

    fixed,repairs=repair(raw)
    final_ok=False; err_msg=err_line=err_col=None
    if YAML_OK:
        try: _yaml.safe_load(fixed); final_ok=True
        except _yaml.YAMLError as e:
            if hasattr(e,'problem_mark') and e.problem_mark:
                err_line=e.problem_mark.line+1; err_col=e.problem_mark.column+1
            err_msg=str(e).split('\n')[0]

    if final_ok:
        label="(stage-1 sufficient)" if s1_ok else "(stage-2 needed)"
        cprint(GREEN,f"\n[PASS after repair] {path.name} {label}")
        for r in repairs[:8]: cprint(CYAN,f"  fix: {r}")
        if fix_inplace:
            bak=path.with_suffix(path.suffix+'.bak')
            bak.write_text(raw,encoding='utf-8')
            path.write_text(fixed,encoding='utf-8')
            cprint(GREEN,f"  → written (backup: {bak.name})")
        return True

    cprint(RED,f"\n[FAIL] {path.name}")
    if err_msg:
        cprint(RED,   f"  error    : {err_msg}")
        cprint(YELLOW,f"  location : line {err_line}, col {err_col}")
    else:
        cprint(YELLOW,"  (PyYAML unavailable — no error details)")

    if err_line:
        fl=fixed.splitlines()
        start=max(0,err_line-context-1); end=min(len(fl),err_line+context)
        print()
        for idx in range(start,end):
            lnum=idx+1; marker=" →→→ " if lnum==err_line else "     "
            cprint(RED if lnum==err_line else RESET, f"  {lnum:4d}{marker}{fl[idx]}")
            if lnum==err_line: cprint(YELLOW,f"       hex: {hex_dump(fl[idx])}")

    print(); cprint(YELLOW,"  suggestions:")
    if err_msg:
        if "mapping values"  in err_msg: cprint(YELLOW,"  • Unquoted colon in value")
        elif "block mapping"     in err_msg: cprint(YELLOW,"  • Indentation mismatch")
        elif "block collection"  in err_msg: cprint(YELLOW,"  • Mapping key inside sequence (needs '-')")
        elif "simple key"        in err_msg: cprint(YELLOW,"  • Multi-line value split by repair")
        elif "next token"        in err_msg: cprint(YELLOW,"  • Illegal char after quoted string")

    if repairs:
        cprint(CYAN,f"\n  repairs applied ({len(repairs)}):")
        for r in repairs[:10]: cprint(CYAN,f"    {r}")
        if len(repairs)>10: cprint(CYAN,f"    ... and {len(repairs)-10} more")
    return False


def main():
    p=argparse.ArgumentParser()
    p.add_argument("rules_path")
    p.add_argument("--show",type=int,default=4)
    p.add_argument("--fix-inplace",action="store_true")
    args=p.parse_args()

    target=Path(args.rules_path).expanduser().resolve()
    if target.is_file():   yaml_files=[target]
    elif target.is_dir():  yaml_files=sorted(p for p in target.rglob("*")
                               if p.suffix.lower() in (".yaml",".yml") and p.is_file())
    else: cprint(RED,f"Not found: {target}"); sys.exit(1)

    if not yaml_files: cprint(YELLOW,"No YAML files found."); sys.exit(0)

    cprint(CYAN,f"\n{BOLD}TermScan Rule Diagnostics")
    cprint(CYAN,f"  Target   : {target}")
    cprint(CYAN,f"  Files    : {len(yaml_files)}")
    cprint(CYAN,f"  Fix mode : {args.fix_inplace}\n")

    passed=failed=0
    for f in yaml_files:
        ok=diagnose_file(f,args.show,args.fix_inplace)
        if ok: passed+=1
        else:  failed+=1

    print()
    cprint(BOLD, f"{'─'*60}")
    cprint(GREEN,f"  Repairable / passing : {passed}")
    cprint(RED,  f"  Still failing        : {failed}")
    cprint(BOLD, f"{'─'*60}\n")
    if failed and not args.fix_inplace:
        cprint(YELLOW,"  Run with --fix-inplace to write repairs (.bak backups made)\n")

if __name__=="__main__": main()
