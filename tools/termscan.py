#!/usr/bin/env python3
"""
TermScan v1.0.0
A fully Termux-compatible static analysis engine with Semgrep/Opengrep rule compatibility.

Install:  pip install pyyaml
Run:      python3 termscan.py scan --rules rules.yaml ./myproject
"""

import ast
import argparse
import fnmatch
import json
import os
import re
import signal
import sys
import tempfile
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import yaml
    YAML_AVAILABLE = True
except ImportError:
    YAML_AVAILABLE = False

try:
    import tree_sitter
    TREE_SITTER_AVAILABLE = True
except ImportError:
    TREE_SITTER_AVAILABLE = False

VERSION = "1.0.0"
SEMGREP_COMPAT = "1.x subset"

# ─────────────────────────────────────────────────────────────
# LANGUAGE REGISTRY
# ─────────────────────────────────────────────────────────────

LANGUAGE_EXTENSIONS: Dict[str, List[str]] = {
    "python":     [".py", ".pyw"],
    "javascript": [".js", ".mjs", ".cjs"],
    "typescript": [".ts", ".tsx"],
    "bash":       [".sh", ".bash", ".zsh"],
    "json":       [".json"],
    "yaml":       [".yaml", ".yml"],
    "go":         [".go"],
    "java":       [".java"],
    "ruby":       [".rb"],
    "rust":       [".rs"],
    "php":        [".php"],
    "c":          [".c", ".h"],
    "cpp":        [".cpp", ".cc", ".cxx", ".hpp"],
    "generic":    [],
}

EXT_TO_LANG: Dict[str, str] = {}
for lang, exts in LANGUAGE_EXTENSIONS.items():
    for ext in exts:
        EXT_TO_LANG[ext] = lang

SUPPORTED_OPERATORS = {
    "pattern", "pattern-either", "patterns", "pattern-not",
    "pattern-not-either", "pattern-inside", "pattern-not-inside",
    "focus-metavariable", "pattern-regex", "pattern-not-regex",
    "metavariable-regex", "mode",
}

UNSUPPORTED_OPERATORS = {
    "metavariable-pattern", "metavariable-comparison", "join",
}

# ─────────────────────────────────────────────────────────────
# DATA MODELS
# ─────────────────────────────────────────────────────────────

@dataclass
class Location:
    line: int
    col: int
    offset: int = 0

    def to_dict(self) -> Dict:
        return {"line": self.line, "col": self.col, "offset": self.offset}

@dataclass
class MetavarBinding:
    abstract_content: str
    start: Location
    end: Location

    def to_dict(self) -> Dict:
        return {
            "abstract_content": self.abstract_content,
            "start": self.start.to_dict(),
            "end": self.end.to_dict(),
        }

@dataclass
class Match:
    rule_id: str
    path: str
    start: Location
    end: Location
    message: str
    severity: str
    metadata: Dict
    metavars: Dict[str, MetavarBinding]
    lines: str = ""

    def to_dict(self) -> Dict:
        return {
            "check_id": self.rule_id,
            "path": self.path,
            "start": self.start.to_dict(),
            "end": self.end.to_dict(),
            "extra": {
                "message": self.message,
                "severity": self.severity,
                "metadata": self.metadata,
                "metavars": {k: v.to_dict() for k, v in self.metavars.items()},
                "lines": self.lines,
                "engine_kind": "OSS",
                "is_ignored": False,
                "validation_state": "NO_VALIDATOR",
            },
        }

@dataclass
class Rule:
    id: str
    message: str
    languages: List[str]
    severity: str
    metadata: Dict
    # Pattern fields
    pattern: Optional[str] = None
    pattern_either: Optional[List[str]] = None
    patterns: Optional[List[Dict]] = None
    pattern_not: Optional[str] = None
    pattern_not_either: Optional[List[str]] = None
    pattern_inside: Optional[str] = None
    pattern_not_inside: Optional[str] = None
    focus_metavariable: Optional[str] = None
    pattern_regex: Optional[str] = None
    pattern_not_regex: Optional[str] = None
    metavariable_regex: Optional[Dict] = None
    mode: str = "search"
    # Taint-mode fields (populated only when mode == "taint")
    _taint_sources: Optional[List[str]] = field(default=None)
    _taint_sinks: Optional[List[str]] = field(default=None)
    _taint_sanitizers: Optional[List[str]] = field(default=None)

@dataclass
class ScanError:
    error_type: str
    severity: str
    message: str
    path: Optional[str] = None

    def to_dict(self) -> Dict:
        d = {
            "error_type": self.error_type,
            "severity": self.severity,
            "message": self.message,
        }
        if self.path:
            d["path"] = self.path
        return d

@dataclass
class SkippedRule:
    rule_id: str
    reason: str
    details: str

    def to_dict(self) -> Dict:
        return {
            "rule_id": self.rule_id,
            "reason": self.reason,
            "details": self.details,
        }

# ─────────────────────────────────────────────────────────────
# LOGGING (stderr only — stdout is exclusively JSON)
# ─────────────────────────────────────────────────────────────

_quiet = False
_verbose = False

def log_info(msg: str):
    if not _quiet:
        print(f"[INFO] {msg}", file=sys.stderr)

def log_warn(msg: str):
    if not _quiet:
        print(f"[WARN] {msg}", file=sys.stderr)

def log_error(msg: str):
    print(f"[ERROR] {msg}", file=sys.stderr)

def log_verbose(msg: str):
    if _verbose:
        print(f"[DEBUG] {msg}", file=sys.stderr)

# ─────────────────────────────────────────────────────────────
# YAML RULE LOADER
# ─────────────────────────────────────────────────────────────

class RuleLoader:
    def load_file(self, path: str) -> Tuple[List[Rule], List[SkippedRule]]:
        if not YAML_AVAILABLE:
            log_error("PyYAML is required. Install with: pip install pyyaml")
            sys.exit(2)

        try:
            with open(path, "r", encoding="utf-8") as f:
                raw = yaml.safe_load(f)
        except yaml.YAMLError as e:
            log_error(f"YAML parse error in {path}: {e}")
            return [], []
        except OSError as e:
            log_error(f"Cannot read {path}: {e}")
            return [], []

        if not isinstance(raw, dict) or "rules" not in raw:
            log_error(f"{path}: missing top-level 'rules' key")
            return [], []

        rules = []
        skipped = []
        for raw_rule in raw.get("rules", []):
            rule, skip = self._parse_rule(raw_rule)
            if rule:
                rules.append(rule)
            if skip:
                skipped.append(skip)
        return rules, skipped

    def load_path(self, path: str) -> Tuple[List[Rule], List[SkippedRule]]:
        all_rules, all_skipped = [], []
        p = Path(path)
        if p.is_file():
            r, s = self.load_file(path)
            all_rules.extend(r)
            all_skipped.extend(s)
        elif p.is_dir():
            for f in sorted(p.rglob("*.yaml")) + sorted(p.rglob("*.yml")):
                r, s = self.load_file(str(f))
                all_rules.extend(r)
                all_skipped.extend(s)
        else:
            log_error(f"Rules path not found: {path}")
            sys.exit(2)
        return all_rules, all_skipped

    def _extract_patterns(self, raw_list) -> Optional[List[str]]:
        """Extract pattern strings from a list that may contain dicts or strings."""
        if not raw_list:
            return None
        result = []
        for p in raw_list:
            if isinstance(p, dict) and "pattern" in p:
                result.append(p["pattern"])
            elif isinstance(p, str):
                result.append(p)
        return result if result else None

    def _parse_rule(self, raw: Dict) -> Tuple[Optional[Rule], Optional[SkippedRule]]:
        rule_id = raw.get("id", "<unknown>")

        # Check for unsupported operators
        for op in UNSUPPORTED_OPERATORS:
            if op in raw:
                skip = SkippedRule(
                    rule_id=rule_id,
                    reason="unsupported_operator",
                    details=f"Rule uses '{op}' which is not supported in v{VERSION}",
                )
                log_warn(f"Rule '{rule_id}' uses unsupported operator '{op}' — skipping rule")
                return None, skip

        # Normalize severity to uppercase (accept 'error', 'warning', 'info')
        if raw.get("severity") and isinstance(raw["severity"], str):
            raw["severity"] = raw["severity"].upper()

        # Validate required fields
        errors = []
        if not rule_id or not isinstance(rule_id, str):
            errors.append("missing or invalid 'id'")
        if not raw.get("message"):
            errors.append("missing 'message'")
        if not raw.get("languages"):
            errors.append("missing 'languages'")
        if raw.get("severity") not in ("ERROR", "WARNING", "INFO", None):
            errors.append(f"invalid severity '{raw.get('severity')}'")

        if errors:
            log_warn(f"Rule '{rule_id}' has validation errors: {', '.join(errors)} — skipping")
            return None, SkippedRule(
                rule_id=rule_id,
                reason="validation_error",
                details="; ".join(errors),
            )

        # Extract patterns sub-list items
        pattern_neither_list = None
        pattern_not_val = None
        pattern_inside_val = None
        pattern_not_inside_val = None
        pattern_either_val = None
        patterns_val = None

        if "patterns" in raw:
            patterns_val = raw["patterns"]
            # Extract nested operators from patterns list
            extracted_either = []
            extracted_not = []
            extracted_inside = []
            extracted_not_inside = []
            extracted_not_either = []
            clean_patterns = []
            for item in patterns_val:
                if "pattern" in item:
                    clean_patterns.append(item["pattern"])
                elif "pattern-either" in item:
                    extracted_either = [
                        p["pattern"] if isinstance(p, dict) and "pattern" in p else p
                        for p in item["pattern-either"]
                    ]
                elif "pattern-not" in item:
                    extracted_not.append(item["pattern-not"])
                elif "pattern-inside" in item:
                    extracted_inside.append(item["pattern-inside"])
                elif "pattern-not-inside" in item:
                    extracted_not_inside.append(item["pattern-not-inside"])
                elif "pattern-not-either" in item:
                    extracted_not_either = [
                        p["pattern"] if isinstance(p, dict) and "pattern" in p else p
                        for p in item["pattern-not-either"]
                    ]
            patterns_val = clean_patterns if clean_patterns else None
            if extracted_either:
                pattern_either_val = extracted_either
            if extracted_not:
                pattern_not_val = extracted_not[0]
            if extracted_inside:
                pattern_inside_val = extracted_inside[0]
            if extracted_not_inside:
                pattern_not_inside_val = extracted_not_inside[0]
            if extracted_not_either:
                pattern_neither_list = extracted_not_either
        elif "pattern-either" in raw:
            raw_either = raw["pattern-either"]
            pattern_either_val = [
                p["pattern"] if isinstance(p, dict) and "pattern" in p else str(p)
                for p in raw_either
            ]

        languages = raw.get("languages", [])
        if isinstance(languages, str):
            languages = [languages]

        # Parse taint-mode sources / sinks / sanitizers
        def _extract_taint_patterns(raw_list) -> Optional[List[str]]:
            if not raw_list:
                return None
            out = []
            for item in raw_list:
                if isinstance(item, dict):
                    if "pattern" in item:
                        out.append(item["pattern"])
                    elif "patterns" in item:
                        for sub in item["patterns"]:
                            if isinstance(sub, dict) and "pattern" in sub:
                                out.append(sub["pattern"])
                elif isinstance(item, str):
                    out.append(item)
            return out or None

        taint_sources = _extract_taint_patterns(raw.get("pattern-sources"))
        taint_sinks = _extract_taint_patterns(raw.get("pattern-sinks"))
        taint_sanitizers = _extract_taint_patterns(raw.get("pattern-sanitizers"))

        rule = Rule(
            id=rule_id,
            message=raw.get("message", ""),
            languages=[l.lower() for l in languages],
            severity=raw.get("severity", "WARNING"),
            metadata=raw.get("metadata", {}),
            pattern=raw.get("pattern"),
            pattern_either=pattern_either_val,
            patterns=patterns_val,
            pattern_not=raw.get("pattern-not") or pattern_not_val,
            pattern_not_either=self._extract_patterns(raw.get("pattern-not-either")) or pattern_neither_list,
            pattern_inside=raw.get("pattern-inside") or pattern_inside_val,
            pattern_not_inside=raw.get("pattern-not-inside") or pattern_not_inside_val,
            focus_metavariable=raw.get("focus-metavariable"),
            pattern_regex=raw.get("pattern-regex"),
            pattern_not_regex=raw.get("pattern-not-regex"),
            metavariable_regex=raw.get("metavariable-regex"),
            mode=raw.get("mode", "search"),
            _taint_sources=taint_sources,
            _taint_sinks=taint_sinks,
            _taint_sanitizers=taint_sanitizers,
        )
        return rule, None


# ─────────────────────────────────────────────────────────────
# PYTHON AST PATTERN MATCHER
# ─────────────────────────────────────────────────────────────

ELLIPSIS_SENTINEL = "__TERMSCAN_ELLIPSIS__"
# After normalization, metavars become __MV_VARNAME__ in the AST
METAVAR_PREFIX = "__MV_"
METAVAR_SUFFIX = "__"
VARIADIC_PREFIX = "__VV_"
METAVAR_RE = re.compile(r"^\$([A-Z_][A-Z0-9_]*)$")
VARIADIC_METAVAR_RE = re.compile(r"^\$\.\.\.([A-Z_][A-Z0-9_]*)$")
NORMALIZED_METAVAR_RE = re.compile(r"^__MV_([A-Z_][A-Z0-9_]*)__$")
NORMALIZED_VARIADIC_RE = re.compile(r"^__VV_([A-Z_][A-Z0-9_]*)__$")


def normalize_pattern(pattern_str: str) -> Tuple[str, Dict[str, str]]:
    """
    Replace $VAR → __MV_VAR__ and $...VAR → __VV_VAR__ so ast.parse accepts it.
    Also strips standalone ... from argument lists (handled at match time).
    Returns (normalized_str, mapping of normalized_name -> original_name).
    """
    mapping = {}
    result = pattern_str

    # Replace $...VAR first (longer match)
    def replace_variadic(m):
        orig = m.group(0)
        name = m.group(1)
        normalized = f"__VV_{name}__"
        mapping[normalized] = orig
        return normalized

    result = re.sub(r'\$\.\.\.([A-Z_][A-Z0-9_]*)', replace_variadic, result)

    # Replace $VAR
    def replace_metavar(m):
        orig = m.group(0)
        name = m.group(1)
        normalized = f"__MV_{name}__"
        mapping[normalized] = orig
        return normalized

    result = re.sub(r'\$([A-Z_][A-Z0-9_]*)', replace_metavar, result)

    # Strip standalone ... from arg lists so ast.parse accepts keyword-only patterns
    # Semgrep semantics: ... in args = "any args here", handled at match time
    result = re.sub(r',\s*\.\.\.(?=\s*,)', ',', result)   # middle: , ..., -> ,
    result = re.sub(r',\s*\.\.\.\s*\)', ')', result)       # end: , ...) -> )
    result = re.sub(r'\(\s*\.\.\.\s*,', '(', result)       # start: (..., -> (
    # Clean up any double commas
    result = re.sub(r',\s*,', ',', result)

    return result, mapping


def is_metavar(node) -> bool:
    return (isinstance(node, ast.Name) and
            NORMALIZED_METAVAR_RE.match(node.id) is not None)


def is_variadic_metavar(node) -> bool:
    return (isinstance(node, ast.Name) and
            NORMALIZED_VARIADIC_RE.match(node.id) is not None)


def original_metavar_name(node_id: str) -> str:
    """Convert __MV_CMD__ back to $CMD."""
    m = NORMALIZED_METAVAR_RE.match(node_id)
    if m:
        return f"${m.group(1)}"
    m = NORMALIZED_VARIADIC_RE.match(node_id)
    if m:
        return f"$...{m.group(1)}"
    return node_id


def is_ellipsis_node(node) -> bool:
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
        return node.value.value is ...
    if isinstance(node, ast.Constant) and node.value is ...:
        return True
    return False


def ast_to_source(node, source_lines: List[str]) -> str:
    """Extract source text for an AST node."""
    try:
        if hasattr(node, 'lineno') and hasattr(node, 'col_offset'):
            if hasattr(node, 'end_lineno') and node.end_lineno:
                if node.lineno == node.end_lineno:
                    line = source_lines[node.lineno - 1]
                    return line[node.col_offset:node.end_col_offset].strip()
                else:
                    parts = []
                    for i in range(node.lineno, node.end_lineno + 1):
                        line = source_lines[i - 1]
                        if i == node.lineno:
                            parts.append(line[node.col_offset:])
                        elif i == node.end_lineno:
                            parts.append(line[:node.end_col_offset])
                        else:
                            parts.append(line)
                    return "".join(parts).strip()
    except (IndexError, AttributeError):
        pass
    try:
        return ast.unparse(node)
    except Exception:
        return repr(node)


def unify_args(pattern_args: List, target_args: List, bindings: Dict) -> bool:
    """Unify argument lists, handling ellipsis and variadic metavars."""
    pi, ti = 0, 0
    while pi < len(pattern_args):
        parg = pattern_args[pi]
        # Ellipsis or variadic — consume any number of target args
        if is_ellipsis_node(parg) or is_variadic_metavar(parg):
            pi += 1
            # Greedy: consume remaining args if this is the last pattern arg
            if pi >= len(pattern_args):
                if is_variadic_metavar(parg):
                    var_name = parg.id if hasattr(parg, 'id') else str(parg)
                    bindings[var_name] = target_args[ti:]
                return True
            # Non-greedy: try matching rest of pattern against remaining targets
            while ti <= len(target_args):
                trial_bindings = dict(bindings)
                if unify_args(pattern_args[pi:], target_args[ti:], trial_bindings):
                    bindings.update(trial_bindings)
                    return True
                ti += 1
            return False
        # Normal arg
        if ti >= len(target_args):
            return False
        if not unify_nodes(parg, target_args[ti], bindings):
            return False
        pi += 1
        ti += 1
    # All pattern args consumed; target must also be exhausted
    return ti >= len(target_args)


def unify_nodes(pattern, target, bindings: Dict) -> bool:
    """Recursively unify a pattern AST node against a target AST node."""
    if pattern is None and target is None:
        return True
    if pattern is None or target is None:
        return False

    # Metavariable: bind to any expression
    if is_metavar(pattern):
        orig_name = original_metavar_name(pattern.id)
        if orig_name in bindings:
            prev = bindings[orig_name]
            try:
                return ast.dump(prev) == ast.dump(target)
            except Exception:
                return str(prev) == str(target)
        bindings[orig_name] = target
        return True

    # Variadic metavar in expression position
    if is_variadic_metavar(pattern):
        orig_name = original_metavar_name(pattern.id)
        bindings[orig_name] = target
        return True

    # Ellipsis in expression position matches anything
    if is_ellipsis_node(pattern):
        return True

    # Types must match
    if type(pattern) != type(target):
        return False

    # ── Fast-reject unhandled structural/context node types ──
    # These are never the root of a pattern — returning False immediately
    # avoids the expensive ast.dump fallback path.
    if isinstance(pattern, (
        ast.Load, ast.Store, ast.Del, ast.AugStore, ast.AugLoad,
        ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef,
        ast.Return, ast.Delete, ast.AugAssign, ast.AnnAssign,
        ast.For, ast.AsyncFor, ast.While, ast.If, ast.With,
        ast.AsyncWith, ast.Raise, ast.Try, ast.TryStar,
        ast.Assert, ast.Global, ast.Nonlocal, ast.Pass, ast.Break,
        ast.Continue, ast.arguments, ast.arg, ast.alias,
        ast.comprehension, ast.ExceptHandler,
        ast.FormattedValue, ast.JoinedStr,
        ast.GeneratorExp, ast.ListComp, ast.SetComp, ast.DictComp,
        ast.Set, ast.Starred, ast.IfExp, ast.Lambda,
        ast.Await, ast.Yield, ast.YieldFrom,
    )):
        return False

    # ── Specific node types ──

    if isinstance(pattern, ast.Call):
        if not unify_nodes(pattern.func, target.func, bindings):
            return False
        # Build combined arg list: positional + keyword
        # Check for ellipsis in args (matches any args)
        pattern_args = list(pattern.args)
        target_args = list(target.args)
        has_ellipsis_in_args = any(is_ellipsis_node(a) or is_variadic_metavar(a) for a in pattern_args)
        if has_ellipsis_in_args:
            if not unify_args(pattern_args, target_args, bindings):
                return False
        else:
            if len(pattern_args) != len(target_args):
                return False
            for pa, ta in zip(pattern_args, target_args):
                if not unify_nodes(pa, ta, bindings):
                    return False
        # Match keywords
        if pattern.keywords:
            # Only match specified keywords; others are ignored (... in args covers them)
            for pkw in pattern.keywords:
                if pkw.arg is None:  # **kwargs unpack
                    continue
                matched_kw = False
                for tkw in target.keywords:
                    if tkw.arg == pkw.arg:
                        if unify_nodes(pkw.value, tkw.value, bindings):
                            matched_kw = True
                            break
                if not matched_kw:
                    return False
        return True

    if isinstance(pattern, ast.Name):
        # Metavars already handled above; this is a literal name match
        return isinstance(target, ast.Name) and pattern.id == target.id

    if isinstance(pattern, ast.Constant):
        return isinstance(target, ast.Constant) and pattern.value == target.value

    if isinstance(pattern, ast.Attribute):
        return (isinstance(target, ast.Attribute)
                and pattern.attr == target.attr
                and unify_nodes(pattern.value, target.value, bindings))

    if isinstance(pattern, ast.Assign):
        if not isinstance(target, ast.Assign):
            return False
        if len(pattern.targets) != len(target.targets):
            return False
        for pt, tt in zip(pattern.targets, target.targets):
            if not unify_nodes(pt, tt, bindings):
                return False
        return unify_nodes(pattern.value, target.value, bindings)

    if isinstance(pattern, ast.Expr):
        return isinstance(target, ast.Expr) and unify_nodes(pattern.value, target.value, bindings)

    if isinstance(pattern, ast.Compare):
        if not isinstance(target, ast.Compare):
            return False
        if not unify_nodes(pattern.left, target.left, bindings):
            return False
        if len(pattern.ops) != len(target.ops):
            return False
        for po, to_ in zip(pattern.ops, target.ops):
            if type(po) != type(to_):
                return False
        if len(pattern.comparators) != len(target.comparators):
            return False
        for pc, tc in zip(pattern.comparators, target.comparators):
            if not unify_nodes(pc, tc, bindings):
                return False
        return True

    if isinstance(pattern, ast.BinOp):
        return (isinstance(target, ast.BinOp)
                and type(pattern.op) == type(target.op)
                and unify_nodes(pattern.left, target.left, bindings)
                and unify_nodes(pattern.right, target.right, bindings))

    if isinstance(pattern, ast.UnaryOp):
        return (isinstance(target, ast.UnaryOp)
                and type(pattern.op) == type(target.op)
                and unify_nodes(pattern.operand, target.operand, bindings))

    if isinstance(pattern, ast.Subscript):
        return (isinstance(target, ast.Subscript)
                and unify_nodes(pattern.value, target.value, bindings)
                and unify_nodes(pattern.slice, target.slice, bindings))

    if isinstance(pattern, ast.List):
        if not isinstance(target, ast.List):
            return False
        return unify_args(pattern.elts, target.elts, bindings)

    if isinstance(pattern, ast.Tuple):
        if not isinstance(target, ast.Tuple):
            return False
        return unify_args(pattern.elts, target.elts, bindings)

    if isinstance(pattern, ast.Dict):
        if not isinstance(target, ast.Dict):
            return False
        # Simplified: exact key/value match
        if len(pattern.keys) != len(target.keys):
            return False
        for pk, pv, tk, tv in zip(pattern.keys, pattern.values, target.keys, target.values):
            if not unify_nodes(pk, tk, bindings) or not unify_nodes(pv, tv, bindings):
                return False
        return True

    if isinstance(pattern, ast.keyword):
        return (isinstance(target, ast.keyword)
                and pattern.arg == target.arg
                and unify_nodes(pattern.value, target.value, bindings))

    if isinstance(pattern, ast.NamedExpr):
        return (isinstance(target, ast.NamedExpr)
                and unify_nodes(pattern.target, target.target, bindings)
                and unify_nodes(pattern.value, target.value, bindings))

    if isinstance(pattern, (ast.Import, ast.ImportFrom)):
        return ast.dump(pattern) == ast.dump(target)

    # Fallback: unhandled node type — return False rather than expensive ast.dump
    return False


class PythonASTMatcher:
    """Matches Semgrep-style patterns against Python source using the stdlib ast module."""

    def __init__(self):
        self._pattern_cache = {}

    def _parse_pattern(self, pattern_str: str) -> Optional[ast.AST]:
        """Parse a pattern string into an AST node, normalizing metavariables.
        Results are cached — each unique pattern string is only compiled once."""
        if pattern_str in self._pattern_cache:
            return self._pattern_cache[pattern_str]
        normalized, _ = normalize_pattern(pattern_str)
        result = None
        try:
            tree = ast.parse(normalized, mode='eval')
            result = tree.body
        except SyntaxError:
            try:
                tree = ast.parse(normalized, mode='exec')
                if tree.body:
                    result = tree.body[0]
            except SyntaxError:
                log_verbose(f"Could not parse pattern: {pattern_str!r} -> {normalized!r}")
        self._pattern_cache[pattern_str] = result
        return result

    def _get_all_nodes(self, tree: ast.AST) -> List[ast.AST]:
        """Get all nodes in the AST."""
        nodes = []
        for node in ast.walk(tree):
            nodes.append(node)
        return nodes

    def match_pattern(self, pattern_str: str, tree: ast.AST,
                      source_lines: List[str],
                      node_cache: Optional[List[ast.AST]] = None,
                      node_index: Optional[Dict] = None) -> List[Tuple[ast.AST, Dict]]:
        """Return list of (matched_node, bindings) for all matches.
        Uses type-indexed node_index for O(1) candidate selection when available."""
        pattern_node = self._parse_pattern(pattern_str)
        if pattern_node is None:
            log_verbose(f"Could not parse pattern: {pattern_str!r}")
            return []

        # Unwrap Expr wrapper once
        pat = pattern_node
        pat_is_expr = isinstance(pattern_node, ast.Expr)
        if pat_is_expr:
            pat = pattern_node.value

        # Use type-indexed lookup to skip irrelevant nodes entirely
        if node_index is not None:
            root_type = type(pat)
            # For Expr-wrapped patterns, look up the inner type
            candidates = node_index.get(root_type, [])
            # Metavar ($X) is an ast.Name — could match any expr node
            if isinstance(pat, ast.Name) and NORMALIZED_METAVAR_RE.match(pat.id):
                candidates = node_cache or list(ast.walk(tree))
        else:
            candidates = node_cache if node_cache is not None else list(ast.walk(tree))

        # Fast pre-checks before full unify_nodes
        base_pat = pattern_node.value if pat_is_expr else pattern_node

        # Call pattern: filter by function name
        call_name_filter = None
        if isinstance(base_pat, ast.Call):
            func = base_pat.func
            if isinstance(func, ast.Attribute) and not is_metavar(func):
                call_name_filter = func.attr
            elif isinstance(func, ast.Name) and not is_metavar(func):
                call_name_filter = func.id

        # Assign pattern: filter by target name or value call name
        assign_target_filter = None
        assign_value_call_filter = None
        if isinstance(base_pat, ast.Assign):
            # e.g. password = "..." → filter by target "password"
            if base_pat.targets:
                t0 = base_pat.targets[0]
                if isinstance(t0, ast.Name) and not is_metavar(t0):
                    assign_target_filter = t0.id
            # e.g. $F = open(...) → filter by value call name "open"
            if isinstance(base_pat.value, ast.Call):
                vf = base_pat.value.func
                if isinstance(vf, ast.Name) and not is_metavar(vf):
                    assign_value_call_filter = vf.id
                elif isinstance(vf, ast.Attribute) and not is_metavar(vf):
                    assign_value_call_filter = vf.attr

        matches = []
        for node in candidates:
            # Call pre-check
            if call_name_filter is not None and isinstance(node, ast.Call):
                nf = node.func
                nn = (nf.attr if isinstance(nf, ast.Attribute)
                      else nf.id if isinstance(nf, ast.Name) else None)
                if nn != call_name_filter:
                    continue
            # Assign pre-check
            if isinstance(node, ast.Assign):
                if assign_target_filter is not None:
                    nt = node.targets[0] if node.targets else None
                    if not (isinstance(nt, ast.Name) and nt.id == assign_target_filter):
                        continue
                if assign_value_call_filter is not None:
                    if isinstance(node.value, ast.Call):
                        nvf = node.value.func
                        nvn = (nvf.attr if isinstance(nvf, ast.Attribute)
                               else nvf.id if isinstance(nvf, ast.Name) else None)
                        if nvn != assign_value_call_filter:
                            continue
                    else:
                        continue
            bindings: Dict = {}
            effective_pat = pattern_node.value if pat_is_expr and not isinstance(node, ast.Expr) else pattern_node
            if unify_nodes(effective_pat, node, bindings):
                matches.append((node, bindings))
        return matches

    def match_pattern_inside(self, pattern_str: str, inside_str: str,
                              tree: ast.AST, source_lines: List[str]) -> List[Tuple[ast.AST, Dict]]:
        """Match pattern only within nodes that match inside_str."""
        inner_matches = self.match_pattern(pattern_str, tree, source_lines)
        if not inside_str:
            return inner_matches
        inside_pattern = self._parse_pattern(inside_str)
        if inside_pattern is None:
            return inner_matches
        # Find all 'inside' nodes
        inside_nodes = set()
        for node in ast.walk(tree):
            b = {}
            pat = inside_pattern
            if isinstance(pat, ast.Expr) and not isinstance(node, ast.Expr):
                pat = pat.value
            if unify_nodes(pat, node, b):
                # Add all descendant nodes of this match
                for child in ast.walk(node):
                    inside_nodes.add(id(child))
        return [(n, b) for n, b in inner_matches if id(n) in inside_nodes]

    def node_to_location(self, node: ast.AST) -> Tuple[Location, Location]:
        line = getattr(node, 'lineno', 1)
        col = getattr(node, 'col_offset', 0) + 1
        end_line = getattr(node, 'end_lineno', line)
        end_col = getattr(node, 'end_col_offset', col) + 1
        return Location(line, col), Location(end_line, end_col)


# ─────────────────────────────────────────────────────────────
# REGEX / GENERIC MATCHER (non-Python languages)
# ─────────────────────────────────────────────────────────────

class RegexMatcher:
    """
    Heuristic pattern matcher for non-Python languages.
    Converts Semgrep-style patterns to regexes.
    Tier 2 fallback — less accurate than AST matching.
    """

    def _semgrep_pattern_to_regex(self, pattern: str) -> Optional[re.Pattern]:
        """Convert a Semgrep pattern string to an approximate regex.

        Strategy: replace special tokens ($...VAR, $VAR, ...) with unique
        placeholders *before* re.escape so we never try to un-escape the
        result of re.escape (which was the original bug).
        """
        try:
            p = pattern.strip()
            # Replace tokens with placeholders (order matters: longest first)
            p = re.sub(r'\$\.\.\.([A-Z_][A-Z0-9_]*)', '__VARIADIC__', p)
            p = re.sub(r'\$([A-Z_][A-Z0-9_]*)', '__METAVAR__', p)
            p = p.replace('...', '__ELLIPSIS__')
            # Escape all regex metacharacters in the remaining literal text
            p = re.escape(p)
            # Restore placeholders as real regex fragments
            p = p.replace('__VARIADIC__', r'(?:[\s\S]*?)')
            p = p.replace('__METAVAR__', r'([^\s,\)\]\}]+)')
            p = p.replace('__ELLIPSIS__', r'(?:[\s\S]*?)')
            # Allow flexible whitespace between tokens
            p = re.sub(r'\\ ', r'\\s*', p)
            return re.compile(p, re.DOTALL | re.MULTILINE)
        except re.error as e:
            log_verbose(f"Could not compile regex from pattern {pattern!r}: {e}")
            return None

    def match_pattern(self, pattern: str, source: str) -> List[Tuple[int, int, int, int, Dict]]:
        """Returns list of (start_line, start_col, end_line, end_col, bindings)."""
        rx = self._semgrep_pattern_to_regex(pattern)
        if rx is None:
            return []
        results = []
        for m in rx.finditer(source):
            start_pos = m.start()
            end_pos = m.end()
            start_line = source[:start_pos].count('\n') + 1
            start_col = start_pos - source[:start_pos].rfind('\n')
            end_line = source[:end_pos].count('\n') + 1
            end_col = end_pos - source[:end_pos].rfind('\n')
            # Build bindings from capture groups
            bindings = {}
            results.append((start_line, start_col, end_line, end_col, bindings))
        return results


# ─────────────────────────────────────────────────────────────
# TAINT ANALYZER (intrafile)
# ─────────────────────────────────────────────────────────────

class IntrafileTaintAnalyzer:
    """
    Simplified intrafile taint analysis for Python.
    Tracks variables assigned from taint sources and flags when
    they reach taint sinks without passing through sanitizers.
    """

    def __init__(self, py_matcher: PythonASTMatcher):
        self.matcher = py_matcher

    def analyze(self, rule: Rule, tree: ast.AST,
                source_lines: List[str]) -> List[Tuple[ast.AST, Dict]]:
        if not rule._taint_sources:
            return []

        tainted_vars: set = set()
        matches = []

        # Find tainted sources: variables assigned from source patterns
        source_patterns = rule._taint_sources or []
        for src_pattern in source_patterns:
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    src_bindings = {}
                    pat_node = self.matcher._parse_pattern(src_pattern)
                    if pat_node and unify_nodes(pat_node, node.value, src_bindings):
                        for target in node.targets:
                            for t in ast.walk(target):
                                if isinstance(t, ast.Name):
                                    tainted_vars.add(t.id)

        if not tainted_vars:
            return []

        # Check sinks
        sanitizer_patterns = rule._taint_sanitizers or []
        sink_patterns = rule._taint_sinks or []

        for sink_pattern in sink_patterns:
            sink_node = self.matcher._parse_pattern(sink_pattern)
            if sink_node is None:
                continue
            for node in ast.walk(tree):
                bindings: Dict = {}
                pat = sink_node
                if isinstance(pat, ast.Expr) and not isinstance(node, ast.Expr):
                    pat = pat.value
                if unify_nodes(pat, node, bindings):
                    # Check if any tainted var appears in matched node
                    node_source = ast_to_source(node, source_lines)
                    for var in tainted_vars:
                        if re.search(r'\b' + re.escape(var) + r'\b', node_source):
                            # Check it's not sanitized
                            is_sanitized = False
                            for san in sanitizer_patterns:
                                san_matches = self.matcher.match_pattern(san, tree, source_lines)
                                for san_node, _ in san_matches:
                                    san_src = ast_to_source(san_node, source_lines)
                                    if var in san_src:
                                        is_sanitized = True
                                        break
                            if not is_sanitized:
                                matches.append((node, bindings))
        return matches


# ─────────────────────────────────────────────────────────────
# FILE SCANNER
# ─────────────────────────────────────────────────────────────

class FileScanner:
    def __init__(self, rules: List[Rule], timeout: int = 30):
        self.rules = rules
        self.timeout = timeout
        self.py_matcher = PythonASTMatcher()
        self.rx_matcher = RegexMatcher()
        self.taint_analyzer = IntrafileTaintAnalyzer(self.py_matcher)

    def scan_file(self, filepath: str) -> Tuple[List[Match], List[ScanError]]:
        matches: List[Match] = []
        errors: List[ScanError] = []

        # Detect language
        ext = Path(filepath).suffix.lower()
        lang = EXT_TO_LANG.get(ext, "generic")

        # Read file
        try:
            with open(filepath, "r", encoding="utf-8", errors="replace") as f:
                source = f.read()
        except OSError as e:
            errors.append(ScanError("io_error", "error", str(e), filepath))
            return matches, errors

        # Skip binary files
        if '\x00' in source[:8192]:
            log_verbose(f"Skipping binary file: {filepath}")
            return matches, errors

        source_lines = source.splitlines()

        # Parse Python AST if needed
        py_tree = None
        node_cache = None
        node_index = {}
        parent_map = {}
        if lang == "python":
            try:
                py_tree = ast.parse(source, filename=filepath)
                node_cache = list(ast.walk(py_tree))
                for _n in node_cache:
                    _t = type(_n)
                    if _t not in node_index:
                        node_index[_t] = []
                    node_index[_t].append(_n)
                # Build parent map for scope-aware AND matching
                for _n in node_cache:
                    for _child in ast.iter_child_nodes(_n):
                        parent_map[id(_child)] = _n
            except SyntaxError as e:
                errors.append(ScanError(
                    "parse_error", "warning",
                    f"Python SyntaxError: {e}", filepath
                ))

        # Apply each rule
        for rule in self.rules:
            if lang not in rule.languages and "generic" not in rule.languages:
                continue

            try:
                rule_matches = self._apply_rule(
                    rule, filepath, source, source_lines, lang, py_tree, node_cache, node_index, parent_map
                )
                matches.extend(rule_matches)
            except Exception as e:
                log_verbose(f"Rule {rule.id} error on {filepath}: {e}")
                errors.append(ScanError(
                    "rule_error", "warning",
                    f"Rule '{rule.id}' failed on {filepath}: {e}", filepath
                ))

        return matches, errors

    def _apply_rule(self, rule: Rule, filepath: str, source: str,
                    source_lines: List[str], lang: str,
                    py_tree: Optional[ast.AST],
                    node_cache: Optional[List[ast.AST]] = None,
                    node_index: Optional[Dict] = None,
                    parent_map: Optional[Dict] = None) -> List[Match]:
        matches: List[Match] = []

        # ── Rule-level source prefilter ──
        # Collect all patterns for this rule and check if ANY key identifier
        # appears in the source. If none do, skip AST matching entirely.
        if py_tree and source:
            all_patterns = []
            if rule.pattern:
                all_patterns.append(rule.pattern)
            if rule.pattern_either:
                all_patterns.extend(rule.pattern_either)
            if rule.patterns:
                all_patterns.extend([p for p in rule.patterns if isinstance(p, str)])
            if all_patterns:
                def _key(p):
                    p2 = re.sub(r'\$\.?\.\.[A-Z_][A-Z0-9_]*', '', p)
                    p2 = re.sub(r'\$[A-Z_][A-Z0-9_]*', '', p2)
                    p2 = re.sub(r'\.\.\.', '', p2)
                    m = re.search(r'[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*)+', p2)
                    if m: return m.group(0)
                    m = re.search(r'[a-zA-Z_][a-zA-Z0-9_]{2,}', p2)
                    return m.group(0) if m else None
                keys = [k for k in (_key(p) for p in all_patterns) if k]
                if keys and not any(k in source for k in keys):
                    return matches

        # ── Taint mode ──
        if rule.mode == "taint":
            if py_tree and lang == "python":
                taint_matches = self.taint_analyzer.analyze(rule, py_tree, source_lines)
                for node, bindings in taint_matches:
                    m = self._node_to_match(rule, filepath, node, bindings, source_lines)
                    if m:
                        matches.append(m)
            return matches

        # ── pattern-regex ──
        if rule.pattern_regex:
            try:
                rx = re.compile(rule.pattern_regex, re.MULTILINE)
                for m in rx.finditer(source):
                    start_line = source[:m.start()].count('\n') + 1
                    start_col = m.start() - source[:m.start()].rfind('\n')
                    end_line = source[:m.end()].count('\n') + 1
                    end_col = m.end() - source[:m.end()].rfind('\n')
                    # pattern-not-regex exclusion
                    if rule.pattern_not_regex:
                        if re.search(rule.pattern_not_regex, m.group(0)):
                            continue
                    match_line = source_lines[start_line - 1] if start_line <= len(source_lines) else ""
                    matches.append(Match(
                        rule_id=rule.id,
                        path=os.path.abspath(filepath),
                        start=Location(start_line, start_col),
                        end=Location(end_line, end_col),
                        message=rule.message,
                        severity=rule.severity,
                        metadata=rule.metadata,
                        metavars={},
                        lines=match_line,
                    ))
            except re.error as e:
                log_warn(f"Invalid pattern-regex in rule {rule.id}: {e}")
            return matches

        # ── AST matching (Python) ──
        if py_tree and lang == "python":
            candidate_nodes_and_bindings = self._collect_ast_matches(
                rule, py_tree, source_lines, node_cache, node_index, parent_map
            )
            for node, bindings in candidate_nodes_and_bindings:
                m = self._node_to_match(rule, filepath, node, bindings, source_lines)
                if m:
                    # metavariable-regex filter
                    if rule.metavariable_regex and not self._check_metavar_regex(
                        rule.metavariable_regex, bindings, source_lines
                    ):
                        continue
                    matches.append(m)
            return matches

        # ── Regex fallback (non-Python) ──
        patterns_to_try = []
        if rule.pattern:
            patterns_to_try.append(rule.pattern)
        elif rule.pattern_either:
            patterns_to_try.extend(rule.pattern_either)
        elif rule.patterns:
            patterns_to_try.extend(rule.patterns)

        not_patterns = []
        if rule.pattern_not:
            not_patterns.append(rule.pattern_not)
        if rule.pattern_not_either:
            not_patterns.extend(rule.pattern_not_either)

        for pattern_str in patterns_to_try:
            raw_matches = self.rx_matcher.match_pattern(pattern_str, source)
            for sl, sc, el, ec, bindings in raw_matches:
                # Apply pattern-not exclusions
                excluded = False
                if not_patterns:
                    match_text = "\n".join(source_lines[sl-1:el]) if sl <= len(source_lines) else ""
                    for np in not_patterns:
                        np_rx = self.rx_matcher._semgrep_pattern_to_regex(np)
                        if np_rx and np_rx.search(match_text):
                            excluded = True
                            break
                if excluded:
                    continue
                match_line = source_lines[sl - 1] if sl <= len(source_lines) else ""
                matches.append(Match(
                    rule_id=rule.id,
                    path=os.path.abspath(filepath),
                    start=Location(sl, sc),
                    end=Location(el, ec),
                    message=rule.message,
                    severity=rule.severity,
                    metadata=rule.metadata,
                    metavars={},
                    lines=match_line,
                ))

        return matches

    def _apply_focus_metavariable(self, rule: Rule,
                                   candidates: List[Tuple[ast.AST, Dict]]) -> List[Tuple[ast.AST, Dict]]:
        """If focus-metavariable is set, remap each match to the bound node for that metavar.
        This narrows the reported finding location to the metavariable of interest."""
        if not rule.focus_metavariable:
            return candidates
        fmv = rule.focus_metavariable  # e.g. "$SINK"
        result = []
        for node, bindings in candidates:
            bound = bindings.get(fmv)
            if bound is not None and isinstance(bound, ast.AST):
                result.append((bound, bindings))
            else:
                # Metavar not bound — keep original node (pattern may not use it)
                result.append((node, bindings))
        return result

    def _collect_ast_matches(self, rule: Rule, tree: ast.AST,
                              source_lines: List[str],
                              node_cache: Optional[List[ast.AST]] = None,
                              node_index: Optional[Dict] = None,
                              parent_map: Optional[Dict] = None) -> List[Tuple[ast.AST, Dict]]:
        """Collect AST matches applying all pattern operators."""
        nc = node_cache
        ni = node_index

        # ── Single pattern ──
        if rule.pattern:
            candidates = self.py_matcher.match_pattern(rule.pattern, tree, source_lines, nc, ni)
            if candidates:
                candidates = self._apply_not_exclusions(rule, candidates, tree, source_lines, nc, ni)
            candidates = self._apply_inside_constraints(rule, candidates, tree, source_lines)
            return self._apply_focus_metavariable(rule, candidates)

        # ── pattern-either (OR) ──
        if rule.pattern_either:
            all_candidates = []
            seen = set()
            for p in rule.pattern_either:
                for node, bindings in self.py_matcher.match_pattern(p, tree, source_lines, nc, ni):
                    key = id(node)
                    if key not in seen:
                        seen.add(key)
                        all_candidates.append((node, bindings))
            if all_candidates:
                all_candidates = self._apply_not_exclusions(rule, all_candidates, tree, source_lines, nc, ni)
            all_candidates = self._apply_inside_constraints(rule, all_candidates, tree, source_lines)
            return self._apply_focus_metavariable(rule, all_candidates)

        # ── patterns (AND) — scope-aware ──
        if rule.patterns:
            if not rule.patterns:
                return []

            # Collect matches per sub-pattern
            per_pattern: List[List[Tuple[ast.AST, Dict]]] = []
            for p in rule.patterns:
                per_pattern.append(
                    self.py_matcher.match_pattern(p, tree, source_lines, nc, ni)
                )

            if not per_pattern or not per_pattern[0]:
                return []

            n_patterns = len(per_pattern)

            if n_patterns == 1:
                result = per_pattern[0]
            else:
                # Build scope map: scope_node_id → set of pattern indices matched
                scope_has: Dict[int, set] = {}
                # scope_node_id → list of (node, bindings) from pattern[0]
                scope_p0: Dict[int, List[Tuple[ast.AST, Dict]]] = {}

                for idx, pmatches in enumerate(per_pattern):
                    for node, bindings in pmatches:
                        scope_id = self._enclosing_scope_id(node, parent_map, tree)
                        if scope_id not in scope_has:
                            scope_has[scope_id] = set()
                        scope_has[scope_id].add(idx)
                        if idx == 0:
                            if scope_id not in scope_p0:
                                scope_p0[scope_id] = []
                            scope_p0[scope_id].append((node, bindings))

                result = []
                for scope_id, matched_indices in scope_has.items():
                    if len(matched_indices) == n_patterns:
                        result.extend(scope_p0.get(scope_id, []))

            if result:
                result = self._apply_not_exclusions(rule, result, tree, source_lines, nc, ni)
            result = self._apply_inside_constraints(rule, result, tree, source_lines)
            return self._apply_focus_metavariable(rule, result)

        return []

    def _enclosing_scope_id(self, node: ast.AST,
                             parent_map: Optional[Dict],
                             tree: ast.AST) -> int:
        """Return the id() of the nearest enclosing function, class, or module node.
        Falls back to tree root if parent_map is unavailable."""
        if parent_map is None:
            return id(tree)
        n = node
        while True:
            p = parent_map.get(id(n))
            if p is None:
                return id(n)  # reached module root
            if isinstance(p, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)):
                return id(p)
            n = p

    def _apply_not_exclusions(self, rule: Rule, candidates: List[Tuple[ast.AST, Dict]],
                               tree: ast.AST, source_lines: List[str],
                               node_cache=None, node_index=None) -> List[Tuple[ast.AST, Dict]]:
        not_patterns = []
        if rule.pattern_not:
            not_patterns.append(rule.pattern_not)
        if rule.pattern_not_either:
            not_patterns.extend(rule.pattern_not_either)
        if not not_patterns:
            return candidates

        # Collect all 'not' match ids
        not_ids = set()
        for np in not_patterns:
            for node, _ in self.py_matcher.match_pattern(np, tree, source_lines, node_cache, node_index):
                not_ids.add(id(node))

        return [(n, b) for n, b in candidates if id(n) not in not_ids]

    def _apply_inside_constraints(self, rule: Rule, candidates: List[Tuple[ast.AST, Dict]],
                                   tree: ast.AST, source_lines: List[str]) -> List[Tuple[ast.AST, Dict]]:
        if not rule.pattern_inside and not rule.pattern_not_inside:
            return candidates

        # Build set of nodes that are "inside" the pattern_inside match
        inside_ids = None
        if rule.pattern_inside:
            inside_ids = set()
            inside_pattern = self.py_matcher._parse_pattern(rule.pattern_inside)
            if inside_pattern:
                for node in ast.walk(tree):
                    b = {}
                    pat = inside_pattern
                    if isinstance(pat, ast.Expr) and not isinstance(node, ast.Expr):
                        pat = pat.value
                    if unify_nodes(pat, node, b):
                        for child in ast.walk(node):
                            inside_ids.add(id(child))

        not_inside_ids = None
        if rule.pattern_not_inside:
            not_inside_ids = set()
            ni_pattern = self.py_matcher._parse_pattern(rule.pattern_not_inside)
            if ni_pattern:
                for node in ast.walk(tree):
                    b = {}
                    pat = ni_pattern
                    if isinstance(pat, ast.Expr) and not isinstance(node, ast.Expr):
                        pat = pat.value
                    if unify_nodes(pat, node, b):
                        for child in ast.walk(node):
                            not_inside_ids.add(id(child))

        result = []
        for node, bindings in candidates:
            nid = id(node)
            if inside_ids is not None and nid not in inside_ids:
                continue
            if not_inside_ids is not None and nid in not_inside_ids:
                continue
            result.append((node, bindings))
        return result

    def _node_to_match(self, rule: Rule, filepath: str, node: ast.AST,
                        bindings: Dict, source_lines: List[str]) -> Optional[Match]:
        start_loc, end_loc = self.py_matcher.node_to_location(node)
        match_line = source_lines[start_loc.line - 1] if start_loc.line <= len(source_lines) else ""

        # Build metavar bindings for output
        metavars = {}
        for var_name, bound_node in bindings.items():
            if isinstance(bound_node, ast.AST):
                b_start, b_end = self.py_matcher.node_to_location(bound_node)
                content = ast_to_source(bound_node, source_lines)
                metavars[var_name] = MetavarBinding(content, b_start, b_end)

        return Match(
            rule_id=rule.id,
            path=os.path.abspath(filepath),
            start=start_loc,
            end=end_loc,
            message=rule.message,
            severity=rule.severity,
            metadata=rule.metadata,
            metavars=metavars,
            lines=match_line,
        )

    def _check_metavar_regex(self, mv_regex_rule: Dict, bindings: Dict,
                              source_lines: List[str]) -> bool:
        metavar = mv_regex_rule.get("metavariable", "")
        regex = mv_regex_rule.get("regex", "")
        if metavar not in bindings:
            return False
        bound = bindings[metavar]
        if isinstance(bound, ast.AST):
            content = ast_to_source(bound, source_lines)
        else:
            content = str(bound)
        try:
            return bool(re.search(regex, content))
        except re.error:
            return False


# ─────────────────────────────────────────────────────────────
# FILE WALKER
# ─────────────────────────────────────────────────────────────

class FileWalker:
    def __init__(self, rules: List[Rule], max_file_size: int = 5 * 1024 * 1024,
                 include_globs: Optional[List[str]] = None,
                 exclude_globs: Optional[List[str]] = None,
                 follow_symlinks: bool = False,
                 no_git_ignore: bool = False):
        self.rules = rules
        self.max_file_size = max_file_size
        self.include_globs = include_globs or []
        self.exclude_globs = exclude_globs or ["*.min.js", "node_modules/*",
                                                ".git/*", "__pycache__/*",
                                                "*.pyc", ".tox/*", "venv/*",
                                                ".venv/*", "dist/*", "build/*"]
        self.follow_symlinks = follow_symlinks
        self.no_git_ignore = no_git_ignore

        # Collect all extensions we care about
        self.target_extensions: set = set()
        for rule in rules:
            for lang in rule.languages:
                for ext in LANGUAGE_EXTENSIONS.get(lang, []):
                    self.target_extensions.add(ext)
            if "generic" in rule.languages:
                # Generic rules scan all text files
                self.target_extensions.add("*")

    def walk(self, targets: List[str]) -> List[str]:
        files = []
        for target in targets:
            p = Path(target)
            if p.is_file():
                if self._should_include(str(p)):
                    files.append(str(p))
            elif p.is_dir():
                for root, dirs, filenames in os.walk(str(p), followlinks=self.follow_symlinks):
                    # Prune excluded directories
                    dirs[:] = [d for d in dirs if not self._is_excluded_dir(d)]
                    for fname in filenames:
                        fpath = os.path.join(root, fname)
                        if self._should_include(fpath):
                            files.append(fpath)
            else:
                log_warn(f"Target not found: {target}")
        return sorted(set(files))

    def _should_include(self, filepath: str) -> bool:
        ext = Path(filepath).suffix.lower()
        fname = os.path.basename(filepath)

        # Extension check
        has_matching_ext = (
            "*" in self.target_extensions or
            ext in self.target_extensions
        )
        if not has_matching_ext:
            return False

        # Size check
        try:
            if os.path.getsize(filepath) > self.max_file_size:
                log_verbose(f"Skipping large file: {filepath}")
                return False
        except OSError:
            return False

        # Exclude globs
        for glob in self.exclude_globs:
            if fnmatch.fnmatch(fname, glob) or fnmatch.fnmatch(filepath, glob):
                return False

        # Include globs (if specified, file must match at least one)
        if self.include_globs:
            if not any(fnmatch.fnmatch(fname, g) for g in self.include_globs):
                return False

        return True

    def _is_excluded_dir(self, dirname: str) -> bool:
        excluded_dirs = {".git", "__pycache__", "node_modules", ".tox",
                         "venv", ".venv", "dist", "build", ".mypy_cache",
                         ".pytest_cache", ".ruff_cache"}
        return dirname in excluded_dirs


# ─────────────────────────────────────────────────────────────
# ORCHESTRATOR
# ─────────────────────────────────────────────────────────────

class Orchestrator:
    def __init__(self, rules: List[Rule], skipped_rules: List[SkippedRule],
                 jobs: int = 2, timeout: int = 30,
                 max_file_size: int = 5 * 1024 * 1024,
                 include_globs: Optional[List[str]] = None,
                 exclude_globs: Optional[List[str]] = None,
                 follow_symlinks: bool = False,
                 severity_filter: str = "INFO"):
        self.rules = rules
        self.skipped_rules = skipped_rules
        self.jobs = jobs
        self.timeout = timeout
        self.severity_filter = severity_filter
        self.walker = FileWalker(
            rules, max_file_size, include_globs, exclude_globs, follow_symlinks
        )
        self.scanner = FileScanner(rules, timeout)
        self._severity_rank = {"ERROR": 3, "WARNING": 2, "INFO": 1}

    def run(self, targets: List[str]) -> Dict:
        start_time = time.time()

        # Discover files
        files = self.walker.walk(targets)
        log_info(f"scan: processing {len(files)} files, with {len(self.rules)} rules")

        all_matches: List[Match] = []
        all_errors: List[ScanError] = []
        scanned_paths: List[str] = []
        skipped_paths: List[str] = []

        if not files:
            log_warn("No files found to scan")
        elif self.jobs <= 1 or len(files) == 1:
            # Single-threaded
            for fpath in files:
                log_verbose(f"Scanning: {fpath}")
                matches, errors = self._scan_with_timeout(fpath)
                all_matches.extend(matches)
                all_errors.extend(errors)
                skipped = any(e.error_type == "timeout" for e in errors)
                if skipped:
                    skipped_paths.append(fpath)
                else:
                    scanned_paths.append(fpath)
        else:
            # Multi-threaded
            with ThreadPoolExecutor(max_workers=self.jobs) as executor:
                future_to_path = {
                    executor.submit(self._scan_with_timeout, fpath): fpath
                    for fpath in files
                }
                for future in as_completed(future_to_path):
                    fpath = future_to_path[future]
                    try:
                        matches, errors = future.result()
                        all_matches.extend(matches)
                        all_errors.extend(errors)
                        skipped = any(e.error_type == "timeout" for e in errors)
                        if skipped:
                            skipped_paths.append(fpath)
                        else:
                            scanned_paths.append(fpath)
                    except Exception as e:
                        log_verbose(f"Executor error for {fpath}: {e}")
                        all_errors.append(ScanError("executor_error", "error", str(e), fpath))
                        skipped_paths.append(fpath)

        # Apply severity filter
        min_rank = self._severity_rank.get(self.severity_filter, 1)
        filtered_matches = [
            m for m in all_matches
            if self._severity_rank.get(m.severity, 1) >= min_rank
        ]

        # Deduplicate matches
        filtered_matches = self._dedup_matches(filtered_matches)

        elapsed_ms = int((time.time() - start_time) * 1000)
        log_info(f"scan complete: {len(filtered_matches)} matches in {elapsed_ms}ms")

        return self._build_output(
            filtered_matches, all_errors,
            scanned_paths, skipped_paths, elapsed_ms
        )

    def _scan_with_timeout(self, fpath: str) -> Tuple[List[Match], List[ScanError]]:
        if self.timeout <= 0:
            return self.scanner.scan_file(fpath)

        # Use threading-based timeout (works on Android/Termux unlike signal.alarm)
        result: List = [None, None]
        exception: List = [None]

        def _scan():
            try:
                result[0], result[1] = self.scanner.scan_file(fpath)
            except Exception as e:
                exception[0] = e

        import threading
        t = threading.Thread(target=_scan, daemon=True)
        t.start()
        t.join(timeout=self.timeout)

        if t.is_alive():
            log_verbose(f"Timeout scanning: {fpath}")
            return [], [ScanError("timeout", "warning",
                                   f"File scan timed out after {self.timeout}s", fpath)]
        if exception[0]:
            return [], [ScanError("scan_error", "warning", str(exception[0]), fpath)]
        return result[0] or [], result[1] or []

    def _dedup_matches(self, matches: List[Match]) -> List[Match]:
        seen = set()
        result = []
        for m in matches:
            key = (m.rule_id, m.path, m.start.line, m.start.col)
            if key not in seen:
                seen.add(key)
                result.append(m)
        return result

    def _build_output(self, matches: List[Match], errors: List[ScanError],
                       scanned: List[str], skipped: List[str],
                       elapsed_ms: int) -> Dict:
        rules_by_engine = [[r.id, "OSS"] for r in self.rules]
        return {
            "version": VERSION,
            "results": [m.to_dict() for m in matches],
            "errors": [e.to_dict() for e in errors],
            "paths": {
                "scanned": [os.path.abspath(p) for p in sorted(scanned)],
                "skipped": [os.path.abspath(p) for p in sorted(skipped)],
            },
            "skipped_rules": [s.to_dict() for s in self.skipped_rules],
            "rules_by_engine": rules_by_engine,
            "engine_requested": "OSS",
            "interfile_languages_used": [],
            "stats": {
                "files_scanned": len(scanned),
                "files_skipped": len(skipped),
                "rules_loaded": len(self.rules),
                "rules_skipped": len(self.skipped_rules),
                "matches_found": len(matches),
                "scan_time_ms": elapsed_ms,
            },
        }


# ─────────────────────────────────────────────────────────────
# OUTPUT FORMATTER (human-readable text to stderr)
# ─────────────────────────────────────────────────────────────

class TextFormatter:
    SEVERITY_COLOUR = {"ERROR": "\033[91m", "WARNING": "\033[93m", "INFO": "\033[94m"}
    RESET = "\033[0m"

    def format_results(self, output: Dict):
        results = output.get("results", [])
        if not results:
            print(f"\n  No matches found.\n", file=sys.stderr)
            return

        for r in results:
            sev = r["extra"]["severity"]
            col = self.SEVERITY_COLOUR.get(sev, "")
            print(f"\n{col}[{sev}]{self.RESET} {r['check_id']}", file=sys.stderr)
            print(f"  {r['path']}:{r['start']['line']}", file=sys.stderr)
            print(f"  {r['extra']['message']}", file=sys.stderr)
            lines = r["extra"].get("lines", "").rstrip()
            if lines:
                lnum = r["start"]["line"]
                print(f"\n  {lnum:4d}│ {lines}", file=sys.stderr)
                col_offset = r["start"]["col"] - 1
                end_col = r["end"]["col"] - 1 if r["start"]["line"] == r["end"]["line"] else len(lines)
                indicator = " " * (col_offset + 7) + "^" * max(1, end_col - col_offset)
                print(f"  {indicator}", file=sys.stderr)

        stats = output.get("stats", {})
        print(f"\n──────────────────────────────────", file=sys.stderr)
        print(f"  Files scanned : {stats.get('files_scanned', 0)}", file=sys.stderr)
        print(f"  Rules loaded  : {stats.get('rules_loaded', 0)}", file=sys.stderr)
        print(f"  Matches found : {stats.get('matches_found', 0)}", file=sys.stderr)
        print(f"  Scan time     : {stats.get('scan_time_ms', 0)}ms", file=sys.stderr)
        if output.get("skipped_rules"):
            print(f"  Rules skipped : {len(output['skipped_rules'])}", file=sys.stderr)
        print(f"──────────────────────────────────\n", file=sys.stderr)


# ─────────────────────────────────────────────────────────────
# AST DUMP COMMAND
# ─────────────────────────────────────────────────────────────

def dump_ast(filepath: str, lang: Optional[str] = None):
    ext = Path(filepath).suffix.lower()
    detected_lang = lang or EXT_TO_LANG.get(ext, "generic")

    if detected_lang != "python":
        log_error(f"AST dump currently supports Python only. Detected language: {detected_lang}")
        sys.exit(2)

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            source = f.read()
        tree = ast.parse(source, filename=filepath)
        print(ast.dump(tree, indent=2))
    except (OSError, SyntaxError) as e:
        log_error(str(e))
        sys.exit(2)


# ─────────────────────────────────────────────────────────────
# RULE VALIDATE COMMAND
# ─────────────────────────────────────────────────────────────

def validate_rules(rules_path: str) -> int:
    loader = RuleLoader()
    rules, skipped = loader.load_path(rules_path)

    total = len(rules) + len(skipped)
    if total == 0:
        log_error(f"No rules found in {rules_path}")
        return 3

    if skipped:
        for s in skipped:
            print(f"  SKIP  {s.rule_id}: {s.details}", file=sys.stderr)
        log_error(f"{len(skipped)} rule(s) failed validation")
        return 3

    log_info(f"All {len(rules)} rules valid")
    for r in rules:
        print(f"  OK    {r.id}", file=sys.stderr)
    return 0


# ─────────────────────────────────────────────────────────────
# INLINE RULES (from stdin with -)
# ─────────────────────────────────────────────────────────────

def load_rules_from_arg(rules_arg: str) -> Tuple[List[Rule], List[SkippedRule]]:
    if rules_arg == "-":
        raw_yaml = sys.stdin.read()
        loader = RuleLoader()
        if not YAML_AVAILABLE:
            log_error("PyYAML required. Install: pip install pyyaml")
            sys.exit(2)
        try:
            raw = yaml.safe_load(raw_yaml)
        except yaml.YAMLError as e:
            log_error(f"YAML parse error: {e}")
            sys.exit(2)
        rules, skipped = [], []
        for raw_rule in raw.get("rules", []):
            r, s = loader._parse_rule(raw_rule)
            if r:
                rules.append(r)
            if s:
                skipped.append(s)
        return rules, skipped
    else:
        return RuleLoader().load_path(rules_arg)


# ─────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────

def cmd_scan(args):
    global _quiet, _verbose
    _quiet = args.quiet
    _verbose = args.verbose

    rules, skipped = load_rules_from_arg(args.rules)

    if not rules:
        log_error("No valid rules loaded. Aborting.")
        sys.exit(2)

    log_info(f"Loaded {len(rules)} rules ({len(skipped)} skipped)")

    jobs = args.jobs if args.jobs > 0 else min(4, (os.cpu_count() or 1))

    orchestrator = Orchestrator(
        rules=rules,
        skipped_rules=skipped,
        jobs=jobs,
        timeout=args.timeout,
        max_file_size=args.max_file_size,
        include_globs=args.include or [],
        exclude_globs=args.exclude or [],
        follow_symlinks=args.follow_symlinks,
        severity_filter=args.severity,
    )

    output = orchestrator.run(args.targets)

    # Text output to stderr if requested
    if args.text:
        TextFormatter().format_results(output)

    # Write output file or stdout
    json_str = json.dumps(output, indent=2, default=str)
    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(json_str)
            log_info(f"Results written to {args.output}")
        except OSError as e:
            log_error(f"Could not write output file: {e}")
            sys.exit(2)
    else:
        # STDOUT: pure JSON only, nothing else
        print(json_str)

    # Exit codes per spec
    if output["stats"]["matches_found"] > 0:
        sys.exit(1)
    sys.exit(0)


def cmd_validate(args):
    global _quiet, _verbose
    _quiet = args.quiet
    code = validate_rules(args.rules_file)
    sys.exit(code)


def cmd_dump_ast(args):
    dump_ast(args.file, args.lang)


def cmd_test(args):
    log_info("Rule testing not yet implemented in v1.0")
    sys.exit(0)


def cmd_version(args):
    import platform
    print(f"TermScan {VERSION}")
    print(f"Semgrep rule compatibility: {SEMGREP_COMPAT}")
    print(f"Python: {sys.version.split()[0]}")
    print(f"Platform: {platform.machine()}")
    if YAML_AVAILABLE:
        import yaml as _yaml
        print(f"PyYAML: {_yaml.__version__}")
    else:
        print("PyYAML: not installed (required)")
    if TREE_SITTER_AVAILABLE:
        print(f"tree-sitter: available")
    else:
        print("tree-sitter: not installed (optional, enables better non-Python parsing)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="termscan",
        description="TermScan — Termux-compatible static analysis engine (Semgrep/Opengrep compatible)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  termscan scan --rules rules.yaml ./myproject
  termscan scan --rules rules.yaml --text ./myproject
  termscan scan --rules - ./myproject  < rules.yaml
  termscan validate rules.yaml
  termscan dump-ast --lang python myfile.py
  termscan version
"""
    )
    sub = parser.add_subparsers(dest="command")

    # ── scan ──
    scan_p = sub.add_parser("scan", help="Scan files for security issues")
    scan_p.add_argument("--rules", "-r", default=os.path.expanduser("~/cookies/Claude/cookie-rules-final.yml"),
                        help="Path to rules YAML file or directory, or '-' for stdin (default: cookie-rules-final.yml)")
    scan_p.add_argument("targets", nargs="+", help="Files or directories to scan")
    scan_p.add_argument("--lang", "-l", help="Override language detection")
    scan_p.add_argument("--jobs", "-j", type=int, default=0,
                        help="Number of parallel workers (0 = auto)")
    scan_p.add_argument("--output", "-o", help="Write JSON output to file")
    scan_p.add_argument("--text", action="store_true",
                        help="Emit human-readable output to stderr in addition to JSON")
    scan_p.add_argument("--max-file-size", type=int, default=5 * 1024 * 1024,
                        metavar="BYTES", help="Skip files larger than this (default: 5MB)")
    scan_p.add_argument("--severity", default="INFO",
                        choices=["ERROR", "WARNING", "INFO"],
                        help="Minimum severity to report")
    scan_p.add_argument("--include", action="append", metavar="GLOB",
                        help="Only scan files matching glob (repeatable)")
    scan_p.add_argument("--exclude", action="append", metavar="GLOB",
                        help="Skip files matching glob (repeatable)")
    scan_p.add_argument("--follow-symlinks", action="store_true",
                        help="Follow symbolic links")
    scan_p.add_argument("--timeout", type=int, default=30,
                        help="Per-file timeout in seconds (0 = disabled)")
    scan_p.add_argument("--verbose", "-v", action="store_true",
                        help="Verbose stderr logging")
    scan_p.add_argument("--quiet", "-q", action="store_true",
                        help="Suppress all stderr except errors")
    scan_p.set_defaults(func=cmd_scan)

    # ── validate ──
    val_p = sub.add_parser("validate", help="Validate a rules file")
    val_p.add_argument("rules_file", help="Path to rules YAML file")
    val_p.add_argument("--quiet", "-q", action="store_true")
    val_p.set_defaults(func=cmd_validate)

    # ── dump-ast ──
    ast_p = sub.add_parser("dump-ast", help="Dump parsed AST of a file (Python only in v1.0)")
    ast_p.add_argument("file", help="Source file to parse")
    ast_p.add_argument("--lang", "-l", help="Override language detection")
    ast_p.set_defaults(func=cmd_dump_ast)

    # ── test ──
    test_p = sub.add_parser("test", help="Run rule unit tests (v1.1)")
    test_p.add_argument("rules_file", help="Rules file with embedded tests")
    test_p.add_argument("--test-dir", help="Directory containing test fixtures")
    test_p.set_defaults(func=cmd_test)

    # ── version ──
    ver_p = sub.add_parser("version", help="Show version information")
    ver_p.set_defaults(func=cmd_version)

    return parser


def main():
    # Termux: ensure TMPDIR is set
    if "TMPDIR" not in os.environ:
        termux_tmp = "/data/data/com.termux/files/usr/tmp"
        if os.path.isdir(termux_tmp):
            os.environ["TMPDIR"] = termux_tmp
        else:
            os.environ["TMPDIR"] = tempfile.gettempdir()
    tempfile.tempdir = os.environ.get("TMPDIR")

    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help(sys.stderr)
        sys.exit(2)

    args.func(args)


if __name__ == "__main__":
    main()
