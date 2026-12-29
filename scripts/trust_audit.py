#!/usr/bin/env python3
"""Anti-Goodhart Dual-TCB & Go/Lean/Python Literal-Aware Trust-Boundary Auditor for OpaCodeCert."""

from __future__ import annotations

import argparse
import ast
import json
import pathlib
import re
import sys
import tempfile

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from scripts.run_go_witness import classify_go_test_output

VENDOR_CANON_REL = "lean/Vendor/ConstellationCoreSingle.lean"
TIER1_REL = "lean/OpaCodeCert/Spec/SecuritySpec.lean"

LEAN_FORBIDDEN_RE = re.compile(
    r"\b(?:sorry|sorryAx|admit|native_decide|grind|unsafe|partial)\b"
    r"|@\[[^\]]*\b(?:implemented_by|extern)\b"
    r"|set_option\s+debug\.skipKernelTC\s+true"
)
LEAN_AXIOM_DECL_RE = re.compile(r"\baxiom\b")
LEAN_PRIV_THEOREM_RE = re.compile(
    r"(?:^|\n)\s*(?:@\[[^\]]*\]\s*)*(?:(private|protected|local)\s+)*(?:theorem|lemma)\s+([A-Za-z0-9_'.]+)"
)

GO_LINKNAME_RE = re.compile(r"//go:linkname\b")
FORBIDDEN_GO_IMPORTS = {"unsafe", "C"}
FORBIDDEN_PY_CALLS = {"eval", "exec", "__import__"}
FORBIDDEN_PY_MODULES = {"ctypes"}
FORBIDDEN_PY_ATTRS = {
    ("os", "system"),
    ("os", "popen"),
    ("pickle", "loads"),
    ("importlib", "import_module"),
}


def unquote_go_string_body(raw: str) -> str:
    """Decode Go interpreted string escapes (\\xHH, \\uHHHH, \\UHHHHHHHH, octal \\ooo)."""
    out: list[str] = []
    i = 0
    n = len(raw)
    simple = {"a": "\a", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "\\": "\\", '"': '"'}
    while i < n:
        ch = raw[i]
        if ch != "\\" or i + 1 >= n:
            out.append(ch)
            i += 1
            continue
        nxt = raw[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
        elif nxt == "x" and i + 3 < n:
            try:
                out.append(chr(int(raw[i + 2 : i + 4], 16)))
                i += 4
            except ValueError:
                out.append(nxt)
                i += 2
        elif nxt == "u" and i + 5 < n:
            try:
                out.append(chr(int(raw[i + 2 : i + 6], 16)))
                i += 6
            except ValueError:
                out.append(nxt)
                i += 2
        elif nxt == "U" and i + 9 < n:
            try:
                out.append(chr(int(raw[i + 2 : i + 10], 16)))
                i += 10
            except ValueError:
                out.append(nxt)
                i += 2
        elif "0" <= nxt <= "7" and i + 3 < n and all("0" <= c <= "7" for c in raw[i + 1 : i + 4]):
            out.append(chr(int(raw[i + 1 : i + 4], 8)))
            i += 4
        else:
            out.append(nxt)
            i += 2
    return "".join(out)


def strip_go_comments(src: str) -> tuple[str, list[str]]:
    """Strip Go // and /* */ comments while tracking double-quoted, backtick, and rune literals."""
    out: list[str] = []
    directives: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        if ch == "`":
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                i += 1
                if c == "`":
                    break
            continue
        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                c = src[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == "'":
                    break
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            start = i
            while i < n and src[i] != "\n":
                i += 1
            comment = src[start:i]
            if comment.startswith("//go:"):
                directives.append(comment)
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    out.append("\n")
                i += 1
            i = min(n, i + 2)
            continue
        out.append(ch)
        i += 1
    return "".join(out), directives


def tokenize_go_and_directives(src: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Lex Go source tracking interpreted/raw/rune literals and comments, unquoting string escapes."""
    tokens: list[tuple[str, str]] = []
    directives: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            start = i
            while i < n and src[i] != "\n":
                i += 1
            comment = src[start:i]
            if comment.startswith("//go:"):
                directives.append(comment)
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                i += 1
            i = min(n, i + 2)
            continue
        if ch == '"':
            i += 1
            raw_buf: list[str] = []
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    raw_buf.append(c)
                    raw_buf.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
                raw_buf.append(c)
            tokens.append(("STRING", unquote_go_string_body("".join(raw_buf))))
            continue
        if ch == "`":
            i += 1
            start = i
            while i < n and src[i] != "`":
                i += 1
            tokens.append(("STRING", src[start:i]))
            i = min(n, i + 1)
            continue
        if ch == "'":
            i += 1
            buf_r: list[str] = []
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    buf_r.append(src[i + 1])
                    i += 2
                    continue
                i += 1
                if c == "'":
                    break
                buf_r.append(c)
            tokens.append(("RUNE", "".join(buf_r)))
            continue
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (src[i].isalnum() or src[i] == "_"):
                i += 1
            tokens.append(("IDENT", src[start:i]))
            continue
        tokens.append(("PUNCT", ch))
        i += 1
    return tokens, directives


def scan_go_forbidden(src: str) -> list[str]:
    """Scan Go source for forbidden unsafe/C imports (quoted, escaped, or backtick) & //go:linkname."""
    tokens, directives = tokenize_go_and_directives(src)
    violations: list[str] = []
    for d in directives:
        if GO_LINKNAME_RE.search(d):
            violations.append(f"forbidden_go_directive:{d.strip()}")
    idx = 0
    total = len(tokens)
    while idx < total:
        kind, val = tokens[idx]
        if kind == "IDENT" and val == "import":
            j = idx + 1
            if j < total and tokens[j] == ("PUNCT", "("):
                j += 1
                while j < total and tokens[j] != ("PUNCT", ")"):
                    if tokens[j][0] == "STRING" and tokens[j][1] in FORBIDDEN_GO_IMPORTS:
                        violations.append(f"forbidden_go_import:{tokens[j][1]}")
                    j += 1
                idx = j + 1
                continue
            if j < total and (tokens[j][0] == "IDENT" or tokens[j] == ("PUNCT", ".")):
                j += 1
            if j < total and tokens[j][0] == "STRING" and tokens[j][1] in FORBIDDEN_GO_IMPORTS:
                violations.append(f"forbidden_go_import:{tokens[j][1]}")
            idx = j + 1
            continue
        idx += 1
    return violations


def strip_lean_comments_and_strings(src: str, preserve_strings: bool = False) -> str:
    """Strip Lean comments & literal bodies while keeping nested interpolation `{...}` expressions live."""
    out: list[str] = []
    i = 0
    n = len(src)
    in_interp_str = False
    interp_brace_depth = 0
    interp_stack: list[int] = []

    while i < n:
        ch = src[i]
        if in_interp_str:
            if ch == "\\" and i + 1 < n:
                if preserve_strings:
                    out.append(ch)
                    out.append(src[i + 1])
                i += 2
                continue
            if ch == "{":
                in_interp_str = False
                interp_stack.append(interp_brace_depth)
                interp_brace_depth = 1
                out.append("{" if preserve_strings else " ")
                i += 1
                continue
            if ch == '"':
                in_interp_str = False
                out.append('"' if preserve_strings else " ")
            elif ch == "\n":
                out.append("\n")
            elif preserve_strings:
                out.append(ch)
            i += 1
            continue

        if interp_brace_depth > 0:
            if ch == "{":
                interp_brace_depth += 1
                out.append(ch)
                i += 1
                continue
            if ch == "}":
                interp_brace_depth -= 1
                if interp_brace_depth == 0:
                    interp_brace_depth = interp_stack.pop() if interp_stack else 0
                    in_interp_str = True
                    out.append("}" if preserve_strings else " ")
                else:
                    out.append(ch)
                i += 1
                continue

        if ch == "-" and i + 1 < n and src[i + 1] == "-":
            while i < n and src[i] != "\n":
                i += 1
            continue

        if ch == "/" and i + 1 < n and src[i + 1] == "-":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if i + 1 < n and src[i] == "/" and src[i + 1] == "-":
                    depth += 1
                    i += 2
                elif i + 1 < n and src[i] == "-" and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if src[i] == "\n":
                        out.append("\n")
                    i += 1
            continue

        if ch == "\u00ab":
            start = i
            i += 1
            while i < n and src[i] != "\u00bb":
                i += 1
            i = min(n, i + 1)
            out.append(src[start:i] if preserve_strings else " ident ")
            continue

        if ch == "r" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_'")):
            j = i + 1
            while j < n and src[j] == "#":
                j += 1
            if j > i + 1 and j < n and src[j] == '"':
                hashes = "#" * (j - i - 1)
                close_seq = '"' + hashes
                end_pos = src.find(close_seq, j + 1)
                if end_pos == -1:
                    end_pos = n
                    body = src[i:]
                else:
                    end_pos += len(close_seq)
                    body = src[i:end_pos]
                if preserve_strings:
                    out.append(body)
                else:
                    out.append("\n" * body.count("\n") + '""')
                i = end_pos
                continue

        if ch == "`":
            j = i + 1
            if j < n and src[j] == "`":
                j += 1
            start_name = j
            while j < n and (src[j].isalnum() or src[j] in "_.'"):
                j += 1
            if j > start_name:
                out.append(src[i:j] if preserve_strings else " ")
                i = j
                continue

        if (ch.isalpha() or ch == "_") and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_'")):
            j = i
            while j < n and (src[j].isalnum() or src[j] in "_'"):
                j += 1
            if j < n and src[j] == "!":
                k = j + 1
                while k < n and src[k] in " \t":
                    k += 1
                if k < n and src[k] == '"':
                    in_interp_str = True
                    out.append(src[i : k + 1] if preserve_strings else " ")
                    i = k + 1
                    continue

        if ch == "'" and (i == 0 or not (src[i - 1].isalnum() or src[i - 1] in "_'")):
            end_idx = -1
            if i + 2 < n and src[i + 1] not in ("\\", "\n", "'") and src[i + 2] == "'":
                end_idx = i + 3
            elif i + 3 < n and src[i + 1] == "\\" and src[i + 2] != "\n" and src[i + 3] == "'":
                end_idx = i + 4
            if end_idx != -1:
                out.append(src[i:end_idx] if preserve_strings else "''")
                i = end_idx
                continue

        if ch == '"':
            out.append(ch if preserve_strings else '""')
            i += 1
            while i < n:
                c = src[i]
                if c == "\\" and i + 1 < n:
                    if preserve_strings:
                        out.append(c)
                        out.append(src[i + 1])
                    i += 2
                    continue
                if preserve_strings:
                    out.append(c)
                elif c == "\n":
                    out.append("\n")
                i += 1
                if c == '"':
                    break
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def scan_lean_forbidden(src: str) -> list[str]:
    stripped = strip_lean_comments_and_strings(src, preserve_strings=False)
    violations: list[str] = []
    for m in LEAN_FORBIDDEN_RE.finditer(stripped):
        violations.append(f"forbidden_lean_token:{m.group(0)}")
    for _ in LEAN_AXIOM_DECL_RE.finditer(stripped):
        violations.append("forbidden_lean_axiom_decl")
    return violations


def _resolve_target_pairs(target: ast.AST, value: ast.AST) -> list[tuple[str, ast.AST]]:
    if isinstance(target, ast.Name):
        return [(target.id, value)]
    if isinstance(target, (ast.Tuple, ast.List)) and isinstance(value, (ast.Tuple, ast.List)):
        pairs: list[tuple[str, ast.AST]] = []
        for t_el, v_el in zip(target.elts, value.elts, strict=False):
            pairs.extend(_resolve_target_pairs(t_el, v_el))
        return pairs
    return []


def scan_python_forbidden(src: str) -> list[str]:
    """Zero-exemption stdlib ast.parse/ast.walk scanner with fixed-point alias propagation."""
    violations: list[str] = []
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return ["python_syntax_error"]

    mod_aliases: dict[str, str] = {"builtins": "builtins"}
    sym_aliases: dict[str, tuple[str, str]] = {
        fn: ("builtins", fn) for fn in FORBIDDEN_PY_CALLS
    }
    builtins_dict_aliases: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root_mod = alias.name.split(".", 1)[0]
                if root_mod in FORBIDDEN_PY_MODULES:
                    violations.append(f"forbidden_python_import:{root_mod}")
                mod_aliases[alias.asname or alias.name] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            root_mod = node.module.split(".", 1)[0]
            if root_mod in FORBIDDEN_PY_MODULES:
                violations.append(f"forbidden_python_import:{root_mod}")
            for alias in node.names:
                if alias.name == "*":
                    if node.module in ("os", "builtins", "pickle", "importlib", "ctypes"):
                        violations.append(f"forbidden_python_star_import:{node.module}")
                else:
                    sym_aliases[alias.asname or alias.name] = (node.module, alias.name)

    def resolve_expr(expr: ast.AST) -> tuple[str, str] | None:
        if isinstance(expr, ast.Name):
            return sym_aliases.get(expr.id)
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            mod = mod_aliases.get(expr.value.id, expr.value.id)
            return (mod, expr.attr)
        if isinstance(expr, ast.Subscript):
            key = (
                expr.slice.value
                if isinstance(expr.slice, ast.Constant) and isinstance(expr.slice.value, str)
                else None
            )
            if key is not None:
                is_bdict = (
                    isinstance(expr.value, ast.Name) and expr.value.id in builtins_dict_aliases
                ) or (
                    isinstance(expr.value, ast.Attribute)
                    and expr.value.attr == "__dict__"
                    and isinstance(expr.value.value, ast.Name)
                    and mod_aliases.get(expr.value.value.id, expr.value.value.id) == "builtins"
                )
                if is_bdict:
                    return ("builtins", key)
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Name)
            and expr.func.id == "getattr"
            and len(expr.args) >= 2
            and isinstance(expr.args[1], ast.Constant)
            and isinstance(expr.args[1].value, str)
            and isinstance(expr.args[0], ast.Name)
        ):
            mod = mod_aliases.get(expr.args[0].id, expr.args[0].id)
            return (mod, expr.args[1].value)
        return None

    for _ in range(8):
        changed = False
        for node in ast.walk(tree):
            pairs: list[tuple[str, ast.AST]] = []
            if isinstance(node, ast.Assign):
                for tgt in node.targets:
                    pairs.extend(_resolve_target_pairs(tgt, node.value))
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                pairs.extend(_resolve_target_pairs(node.target, node.value))
            for name, val in pairs:
                if isinstance(val, ast.Name) and val.id in mod_aliases and name not in mod_aliases:
                    mod_aliases[name] = mod_aliases[val.id]
                    changed = True
                if (
                    isinstance(val, ast.Attribute)
                    and val.attr == "__dict__"
                    and isinstance(val.value, ast.Name)
                    and mod_aliases.get(val.value.id, val.value.id) == "builtins"
                    and name not in builtins_dict_aliases
                ):
                    builtins_dict_aliases.add(name)
                    changed = True
                res = resolve_expr(val)
                if res is not None and sym_aliases.get(name) != res:
                    sym_aliases[name] = res
                    changed = True
        if not changed:
            break

    def is_forbidden_pair(pair: tuple[str, str] | None) -> bool:
        if pair is None:
            return False
        mod, attr = pair
        return (mod, attr) in FORBIDDEN_PY_ATTRS or (mod == "builtins" and attr in FORBIDDEN_PY_CALLS)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        res = resolve_expr(node.func)
        if is_forbidden_pair(res) and res is not None:
            violations.append(f"forbidden_python_call:{res[0]}.{res[1]}")
        if (
            isinstance(node.func, ast.Name)
            and node.func.id == "getattr"
            and is_forbidden_pair(resolve_expr(node))
        ):
            violations.append("forbidden_python_getattr_escape")
        for kw in node.keywords:
            if kw.arg == "shell":
                if not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                    violations.append("forbidden_python_shell_non_false")
            elif kw.arg is None and isinstance(kw.value, ast.Dict):
                for k, v in zip(kw.value.keys, kw.value.values, strict=False):
                    if (
                        isinstance(k, ast.Constant)
                        and k.value == "shell"
                        and not (isinstance(v, ast.Constant) and v.value is False)
                    ):
                        violations.append("forbidden_python_kwargs_shell_non_false")
    return violations


def count_nonempty_lines(text: str) -> int:
    return sum(1 for line in text.splitlines() if line.strip())


def count_python_loc_and_docstrings(src: str) -> tuple[int, int]:
    """Count non-comment/non-blank Python lines and non-blank AST docstring lines."""
    total_nonblank_noncomment = 0
    for line in src.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            total_nonblank_noncomment += 1

    docstring_lines = 0
    try:
        tree = ast.parse(src)
        lines = src.splitlines()
        seen_ranges: set[tuple[int, int]] = set()
        for node in ast.walk(tree):
            if (
                isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                and node.body
                and isinstance(node.body[0], ast.Expr)
                and isinstance(node.body[0].value, ast.Constant)
                and isinstance(node.body[0].value.value, str)
            ):
                expr = node.body[0]
                if expr.lineno is not None and expr.end_lineno is not None:
                    rng = (expr.lineno, expr.end_lineno)
                    if rng not in seen_ranges:
                        seen_ranges.add(rng)
                        for ln in lines[expr.lineno - 1 : expr.end_lineno]:
                            if ln.strip():
                                docstring_lines += 1
    except SyntaxError:
        pass
    return total_nonblank_noncomment, docstring_lines


def count_lean_theorems(src: str) -> tuple[int, int]:
    """Return (public_theorems, private_theorems) over comment-and-string-stripped Lean source."""
    stripped = strip_lean_comments_and_strings(src, preserve_strings=False)
    pub = 0
    priv = 0
    for m in LEAN_PRIV_THEOREM_RE.finditer(stripped):
        vis = m.group(1) or ""
        if vis == "private":
            priv += 1
        else:
            pub += 1
    return pub, priv


def audit_boundary(repo_root: pathlib.Path, tier1_max_pct: float = 5.0) -> dict:
    """Compute Anti-Goodhart Dual-TCB (4-strata owned + 5-strata full repo) and zero-unsafe scans."""
    per_file: dict[str, dict] = {}
    violations: list[str] = []

    tier1_loc = 0
    tier2_loc = 0
    disjoint_proof_loc = 0
    safe_host_go_loc = 0
    safe_host_py_loc = 0
    py_docstring_loc = 0
    vendored_canon_loc = 0
    vendored_canon_raw_lines = 0

    project_pub_theorems = 0
    project_priv_theorems = 0
    vendored_pub_theorems = 0
    vendored_priv_theorems = 0

    lean_root = repo_root / "lean"
    if lean_root.is_dir():
        for p in sorted(lean_root.rglob("*.lean")):
            rel = p.relative_to(repo_root).as_posix()
            if "/.lake/" in f"/{rel}" or rel.startswith("lean/neg/"):
                continue
            raw = p.read_text(encoding="utf-8")
            stripped = strip_lean_comments_and_strings(raw, preserve_strings=True)
            loc = count_nonempty_lines(stripped)
            pub_t, priv_t = count_lean_theorems(raw)

            f_viols = scan_lean_forbidden(raw)
            if f_viols:
                violations.extend(f"{rel}:{v}" for v in f_viols)

            if rel == VENDOR_CANON_REL or rel.startswith("lean/Vendor/"):
                stratum = "stratum_5_vendored_canon"
                vendored_canon_loc += loc
                vendored_canon_raw_lines += len(raw.splitlines())
                vendored_pub_theorems += pub_t
                vendored_priv_theorems += priv_t
            elif rel == TIER1_REL:
                stratum = "stratum_1_tier1_spec"
                tier1_loc += loc
                project_pub_theorems += pub_t
                project_priv_theorems += priv_t
            elif rel.startswith("lean/OpaCodeCert/Spec/"):
                stratum = "stratum_2_tier2_models"
                tier2_loc += loc
                project_pub_theorems += pub_t
                project_priv_theorems += priv_t
            else:
                stratum = "stratum_3_disjoint_proofs"
                disjoint_proof_loc += loc
                project_pub_theorems += pub_t
                project_priv_theorems += priv_t

            per_file[rel] = {
                "lang": "lean",
                "stratum": stratum,
                "loc": loc,
                "raw_lines": len(raw.splitlines()),
                "public_theorems": pub_t,
                "private_theorems": priv_t,
                "violations": f_viols,
            }

    harness_root = repo_root / "harness"
    if harness_root.is_dir():
        for p in sorted(harness_root.rglob("*.go")):
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_text(encoding="utf-8")
            stripped, _ = strip_go_comments(raw)
            loc = count_nonempty_lines(stripped)
            f_viols = scan_go_forbidden(raw)
            if f_viols:
                violations.extend(f"{rel}:{v}" for v in f_viols)
            safe_host_go_loc += loc
            per_file[rel] = {
                "lang": "go",
                "stratum": "stratum_4_safe_host",
                "loc": loc,
                "raw_lines": len(raw.splitlines()),
                "violations": f_viols,
            }

    for py_dir_name in ("scripts", "tests"):
        py_dir = repo_root / py_dir_name
        if not py_dir.is_dir():
            continue
        for p in sorted(py_dir.rglob("*.py")):
            if "__pycache__" in p.parts:
                continue
            rel = p.relative_to(repo_root).as_posix()
            raw = p.read_text(encoding="utf-8")
            loc, doc_loc = count_python_loc_and_docstrings(raw)
            py_viols = scan_python_forbidden(raw)
            if py_viols:
                violations.extend(f"{rel}:{v}" for v in py_viols)
            safe_host_py_loc += loc
            py_docstring_loc += doc_loc
            per_file[rel] = {
                "lang": "python",
                "stratum": "stratum_4_safe_host",
                "loc": loc,
                "docstring_lines": doc_loc,
                "raw_lines": len(raw.splitlines()),
                "violations": py_viols,
            }

    safe_host_total_loc = safe_host_go_loc + safe_host_py_loc
    verified_lean_loc = tier2_loc + disjoint_proof_loc
    project_owned_total_loc = tier1_loc + tier2_loc + disjoint_proof_loc + safe_host_total_loc
    full_repo_total_loc = project_owned_total_loc + vendored_canon_loc

    tier1_owned_pct = (
        round((100.0 * tier1_loc / project_owned_total_loc), 4) if project_owned_total_loc else 100.0
    )
    tier1_full_pct = (
        round((100.0 * tier1_loc / full_repo_total_loc), 4) if full_repo_total_loc else 100.0
    )
    tier1_gate_pass = (
        (project_owned_total_loc > 0)
        and (20 * tier1_loc <= project_owned_total_loc)
        and (tier1_owned_pct <= tier1_max_pct)
    )

    ok = bool(tier1_gate_pass and len(violations) == 0)

    return {
        "schema_version": "1.0.0",
        "repo_root": ".",
        "ok": ok,
        "anti_goodhart_vendor_excluded": True,
        "tier1_max_pct": tier1_max_pct,
        "tier1_gate_pass": tier1_gate_pass,
        "files_scanned": len(per_file),
        "tier1_spec_loc": tier1_loc,
        "project_owned_loc": project_owned_total_loc,
        "full_repo_loc": full_repo_total_loc,
        "strata_4_project_owned": {
            "tier1_spec_loc": tier1_loc,
            "tier2_model_loc": tier2_loc,
            "disjoint_proof_lean_loc": disjoint_proof_loc,
            "verified_lean_loc": verified_lean_loc,
            "safe_host_loc": safe_host_total_loc,
            "safe_host_go_loc": safe_host_go_loc,
            "safe_host_python_loc": safe_host_py_loc,
            "project_owned_total_loc": project_owned_total_loc,
            "tier1_owned_pct": tier1_owned_pct,
            "partition_sum_exact": (
                tier1_loc + tier2_loc + disjoint_proof_loc + safe_host_total_loc
            )
            == project_owned_total_loc,
        },
        "strata_5_full_repo": {
            "project_owned_total_loc": project_owned_total_loc,
            "stratum_5_vendored_canon_loc": vendored_canon_loc,
            "stratum_5_vendored_canon_raw_lines": vendored_canon_raw_lines,
            "full_repo_total_loc": full_repo_total_loc,
            "tier1_full_pct_informational": tier1_full_pct,
        },
        "rc_bridge_components": {
            "lean_owned_plus_vendor_loc": tier1_loc + tier2_loc + disjoint_proof_loc + vendored_canon_loc,
            "go_safe_host_loc": safe_host_go_loc,
            "python_total_loc": safe_host_py_loc,
            "python_docstring_lines": py_docstring_loc,
            "python_code_excluding_docstrings": safe_host_py_loc - py_docstring_loc,
        },
        "theorems": {
            "project_owned_public": project_pub_theorems,
            "project_owned_private": project_priv_theorems,
            "project_owned_total": project_pub_theorems + project_priv_theorems,
            "vendored_canon_public": vendored_pub_theorems,
            "vendored_canon_private": vendored_priv_theorems,
            "vendored_canon_total": vendored_pub_theorems + vendored_priv_theorems,
            "repo_pos_theorems_total": project_pub_theorems
            + project_priv_theorems
            + vendored_pub_theorems
            + vendored_priv_theorems,
        },
        "violations": violations,
        "per_file": per_file,
    }


def classify_reintro_verdict(rev_rc: int, rev_out: str, rev_bf: bool, expected_token: str, lean_ok: bool) -> str:
    """Canonical anti-mirage CVE-reintro verdict classifier."""
    if rev_bf or "COMPILE_ERROR_NOT_WITNESS" in rev_out or rev_rc == 2:
        return "COMPILE_ERROR_NOT_WITNESS"
    if rev_rc == 0:
        return "FAIL_SILENT_PASS_MIRAGE"
    if expected_token in rev_out and lean_ok:
        return "PASS_BUG_CAUGHT"
    if not lean_ok:
        return "FAIL_LEAN_SURROGATE_UNCOMPILED"
    return "FAIL_MISSING_WITNESS_TOKEN"


def run_self_test() -> dict:
    """Hard-negative falsification tests proving Go/Lean/Python lexers and Anti-Goodhart gates fail closed."""
    checks: dict[str, bool] = {}

    go_slash_star = 'package p\nconst s = "/* not a comment"\nimport "unsafe"\nvar _ = unsafe.Pointer(nil)\n'
    checks["reject_unsafe_after_slash_star_string_literal"] = any(
        "unsafe" in v for v in scan_go_forbidden(go_slash_star)
    )

    compact_samples = [
        'package p\nimport"unsafe"\n',
        'package p\nimport("C")\n',
        "package p\nimport `unsafe`\n",
        "package p\nimport (`C`)\n",
        "package p\n//go:linkname foo runtime.foo\nfunc foo()\n",
    ]
    checks["reject_compact_go_unsafe_and_cgo_import"] = all(
        len(scan_go_forbidden(s)) > 0 for s in compact_samples
    )

    escaped_samples = [
        'package p\nimport "\\x75nsafe"\n',
        'package p\nimport "\\u0075nsafe"\n',
        'package p\nimport "\\U00000075nsafe"\n',
        'package p\nimport "\\x43"\n',
        'package p\nimport "\\103"\n',
    ]
    checks["reject_go_escaped_unsafe_and_cgo_import"] = all(
        len(scan_go_forbidden(s)) > 0 for s in escaped_samples
    )

    go_clean = (
        'package p\n// unsafe comment\nconst msg = "import \\"unsafe\\" inside string"\n'
        'const raw = `/* backtick */ import "C"`\n'
    )
    checks["accept_clean_go_with_comment_and_string_mentions"] = len(scan_go_forbidden(go_clean)) == 0

    rc, out, is_bf = classify_go_test_output(
        1,
        "# github.com/open-policy-agent/opa/v1/ast\n./term.go:10: undefined: foo\n"
        "WITNESS_H1_INTERNED_EMPTY_SET_LEAK\nFAIL\t[build failed]\n",
    )
    checks["reject_compile_error_mirage"] = (
        rc == 2
        and is_bf
        and "COMPILE_ERROR_NOT_WITNESS" in out
        and "WITNESS_H1_INTERNED_EMPTY_SET_LEAK" not in out
    )

    checks["reject_silent_pass_mirage"] = (
        classify_reintro_verdict(0, "PASS\nok opa_codecert_harness\n", False, "WITNESS_H1_INTERNED_EMPTY_SET_LEAK", True)
        == "FAIL_SILENT_PASS_MIRAGE"
    )

    lean_dash_dash = 'def bad : String := "https://example.com -- not a comment" ++ sorry\n'
    checks["reject_lean_sorry_after_dash_dash_string_literal"] = len(scan_lean_forbidden(lean_dash_dash)) > 0

    lean_char_quote = "def c : Char := '\"'\ndef bad : Nat := sorry\n"
    checks["reject_lean_sorry_after_quote_char_literal"] = len(scan_lean_forbidden(lean_char_quote)) > 0

    lean_primed = "theorem foo (s s' : Nat) : s = s := rfl\ntheorem evil : False := sorry\n"
    checks["reject_lean_hole_after_primed_ident"] = len(scan_lean_forbidden(lean_primed)) > 0

    lean_french = 'def \u00ab"\u00bb : Nat := 1\ntheorem evil : False := sorry\n'
    checks["reject_lean_sorry_after_french_quote_ident"] = len(scan_lean_forbidden(lean_french)) > 0

    lean_interp_samples = [
        'def b1 : String := s!"val = {sorry}"\n',
        'def b2 : String := s! "val = {sorry}"\n',
        'def b3 : String := m!"val = {sorry}"\n',
        'def b4 : String := f!"hi {(sorry : Nat)}"\n',
        'def b5 : String := s!"a {s!"b {sorry}"}"\n',
        "namespace X axiom evil : False\n",
    ]
    checks["reject_lean_sorry_in_string_interpolation"] = all(
        len(scan_lean_forbidden(s)) > 0 for s in lean_interp_samples
    )

    lean_clean_interp = [
        'def ok1 : String := s!"a \\{sorry}"\n',
        'def ok2 : String := "val = {sorry}"\n',
        'def ok3 : String := r#"sorry inside raw string"#\n',
    ]
    checks["accept_clean_lean_escaped_and_raw_strings"] = all(
        len(scan_lean_forbidden(s)) == 0 for s in lean_clean_interp
    )

    py_evasion_samples = [
        'x = "eval(1) inside string"\ny = eval("1+1")\n',
        'from os import system as run_cmd\nrun_cmd("id")\n',
        "import os, ctypes\n",
        'from importlib import import_module\nimport_module("os")\n',
        'import builtins\na = builtins.eval\nb = a\nb("1")\n',
        'import builtins\nd = builtins.__dict__\nf = d["exec"]\nf("pass")\n',
        'import subprocess\nsubprocess.run(["echo", "hi"], **{"shell": True})\n',
        'a, b = 1, eval\nb("1")\n',
    ]
    checks["reject_python_ast_evasions"] = all(
        len(scan_python_forbidden(s)) > 0 for s in py_evasion_samples
    )

    with tempfile.TemporaryDirectory(prefix="trust_audit_ag_") as td:
        tmp = pathlib.Path(td)
        (tmp / "lean" / "OpaCodeCert" / "Spec").mkdir(parents=True)
        (tmp / "lean" / "OpaCodeCert" / "Proofs").mkdir(parents=True)
        (tmp / "lean" / "Vendor").mkdir(parents=True)
        (tmp / "lean" / "OpaCodeCert" / "Spec" / "SecuritySpec.lean").write_text(
            "\n".join(f"def spec_{i} : Prop := True" for i in range(30)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (tmp / "lean" / "OpaCodeCert" / "Proofs" / "P.lean").write_text(
            "\n".join(f"theorem th_{i} : True := trivial" for i in range(470)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        (tmp / "lean" / "Vendor" / "ConstellationCoreSingle.lean").write_text(
            "\n".join(f"def v_{i} : Nat := {i}" for i in range(3500)) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        ag_rep = audit_boundary(tmp, tier1_max_pct=5.0)
        checks["anti_goodhart_vendor_excluded"] = (
            not ag_rep["ok"]
            and not ag_rep["tier1_gate_pass"]
            and ag_rep["strata_4_project_owned"]["tier1_owned_pct"] == 6.0
            and ag_rep["strata_5_full_repo"]["tier1_full_pct_informational"] < 5.0
        )

    passed = all(checks.values())
    return {
        "ok": passed,
        "passed": passed,
        "checks_passed": sum(1 for v in checks.values() if v),
        "checks_total": len(checks),
        "checks": checks,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpaCodeCert Anti-Goodhart Dual-TCB Auditor")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_b = sub.add_parser("boundary", help="Compute Dual-TCB boundary report")
    p_b.add_argument("repo_root", nargs="?", default=".")
    p_b.add_argument("--tier1-max-pct", type=float, default=5.0)
    p_b.add_argument("--write", default="", help="Optional output path (default: stdout only)")
    p_b.add_argument("--pretty", action="store_true")

    p_st = sub.add_parser("self-test", help="Run hard-negative scanner and Anti-Goodhart self-tests")
    p_st.add_argument("--pretty", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "self-test":
        res = run_self_test()
        sys.stdout.write(json.dumps(res, indent=2 if args.pretty else None) + "\n")
        return 0 if res["ok"] else 1

    repo_root = pathlib.Path(args.repo_root).resolve()
    rep = audit_boundary(repo_root, tier1_max_pct=args.tier1_max_pct)
    text = json.dumps(rep, indent=2 if args.pretty else None) + "\n"
    if args.write:
        wp = pathlib.Path(args.write)
        if not wp.is_absolute():
            wp = repo_root / wp
        wp.parent.mkdir(parents=True, exist_ok=True)
        wp.write_text(text, encoding="utf-8", newline="\n")
    sys.stdout.write(text)
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
