"""Step 13 — memory issue detection (unbounded growth, leak-shaped patterns)."""
from __future__ import annotations

import ast
import re

from ..findings import Category, Finding
from .base import DetectorContext, make_finding, python_ast_nodes

_CACHE_NAME_HINT = re.compile(r"(?i)(cache|_registry|_seen|memo)")
_EVICTION_HINTS = ("pop(", "clear()", "maxsize", "lru_cache", "TTLCache", "del ", "expire")


_CPP_NEW_ALLOC = re.compile(r"\b(\w+)\s*=\s*new\s+[\w:<>]+(\s*\[[^\]]*\])?\s*(\(|;|$)")


def _detect_cpp_raw_pointer_leaks(ctx: DetectorContext) -> list[Finding]:
    """Regex fallback: a raw pointer allocated with `new`/`new[]` and never
    passed to a matching `delete`/`delete[]` anywhere in the file, and never
    handed off to a smart pointer constructor on the same line. Conservative
    on purpose — single-file, no cross-function ownership tracking — but this
    is exactly the shape of the classic "forgot delete[]" leak."""
    findings: list[Finding] = []
    if ctx.pf.language not in ("c", "cpp"):
        return findings

    # Strip `//` line comments so a comment like "// forgot delete[]" can't
    # be mistaken for a real delete call and suppress a true finding.
    code_lines = [ln[:ln.find("//")] if "//" in ln else ln for ln in ctx.pf.lines]
    source = "\n".join(code_lines)
    for i, line in enumerate(code_lines, start=1):
        m = _CPP_NEW_ALLOC.search(line)
        if not m:
            continue
        var = m.group(1)
        is_array = bool(m.group(2))
        # Already wrapped in a smart pointer on this line (e.g.
        # `auto p = std::make_unique<...>` doesn't match `new` at all, but
        # `unique_ptr<T> p(new T[...])` does — skip those).
        if "unique_ptr" in line or "shared_ptr" in line or "make_unique" in line or "make_shared" in line:
            continue
        delete_pattern = rf"\bdelete\s*\[\]\s*{re.escape(var)}\b" if is_array else rf"\bdelete\s+{re.escape(var)}\b"
        if re.search(delete_pattern, source):
            continue
        findings.append(make_finding(
            ctx, "MEM", "raw-pointer-never-deleted", Category.MEMORY,
            f"'{var}' is allocated with new{'[]' if is_array else ''} but never matched with delete{'[]' if is_array else ''}",
            i, cwe="CWE-401", detector_confidence=0.55,
            evidence={"variable": var, "array_form": is_array},
        ))
    return findings


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    findings += _detect_cpp_raw_pointer_leaks(ctx)
    if ctx.pf.language != "python" or not ctx.pf.ast_available:
        return findings

    module_level_names = set()
    for node in ctx.pf.python_ast.body:  # type: ignore[union-attr]
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and isinstance(node.value, (ast.List, ast.Dict, ast.Set)):
                    module_level_names.add(t.id)

    for name in module_level_names:
        if not _CACHE_NAME_HINT.search(name):
            continue
        # does ANY line in the file show this name being bounded/evicted?
        bounded = any(
            f"{name}." in line and any(h in line for h in _EVICTION_HINTS)
            for line in ctx.pf.lines
        )
        appended = any(re.search(rf"\b{re.escape(name)}\s*(\[[^\]]*\]\s*=|\.append\(|\.add\(|\.update\()", line) for line in ctx.pf.lines)
        if appended and not bounded:
            findings.append(make_finding(
                ctx, "MEM", "unbounded-module-level-cache", Category.MEMORY,
                f"Module-level collection '{name}' looks like a cache but is never bounded, evicted, or cleared",
                1, cwe="CWE-401", detector_confidence=0.5,
                evidence={"variable": name},
            ))

    # large object built inside a loop and appended to an outer list without limit is
    # covered by performance.py's N+1 / quadratic checks; here we flag growing globals
    # declared 'global' inside functions and mutated without any size guard.
    for node in python_ast_nodes(ctx):
        if isinstance(node, ast.Global):
            for gname in node.names:
                fn_lines = ctx.pf.lines[node.lineno - 1:node.lineno + 20]
                grows = any(re.search(rf"\b{re.escape(gname)}\.append\(|\b{re.escape(gname)}\s*\+=", l) for l in fn_lines)
                guarded = any("len(" in l and gname in l for l in fn_lines)
                if grows and not guarded:
                    findings.append(make_finding(
                        ctx, "MEM", "unbounded-global-growth", Category.MEMORY,
                        f"Global '{gname}' is grown inside a function with no observed size check",
                        node.lineno, cwe="CWE-401", detector_confidence=0.45,
                        evidence={"variable": gname},
                    ))

    return findings
