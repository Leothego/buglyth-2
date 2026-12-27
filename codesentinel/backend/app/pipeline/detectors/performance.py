"""Step 7 — performance issue detection."""
from __future__ import annotations

import ast

from ..findings import Category, Finding
from .base import DetectorContext, call_name, make_finding, python_ast_nodes

_DB_CALL_HINTS = ("query", "execute", "get(", "filter(", "find(", "select(")

_STRING_INIT_RE = None


def _looks_like_string_accumulator(pf, target_name: str, before_line: int) -> bool:
    """Heuristic: was `target_name` initialized as a string (e.g. '' or f"...")
    somewhere before this loop? Used to avoid flagging numeric += accumulators
    (e.g. `total += i * j`) as quadratic string building."""
    import re as _re
    pattern = _re.compile(rf"^\s*{_re.escape(target_name)}\s*=\s*(\"\"|''|f[\"']|str\()")
    for line in pf.lines[:before_line]:
        if pattern.match(line):
            return True
    return False


def _contains_call(node: ast.AST, hint_names) -> ast.Call | None:
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            name = call_name(n)
            if any(h.rstrip("(") in name for h in hint_names):
                return n
    return None


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.pf.language != "python" or not ctx.pf.ast_available:
        return findings

    for node in python_ast_nodes(ctx):
        # 1) N+1 query pattern: a DB-ish call inside a for-loop body
        if isinstance(node, ast.For):
            hit = _contains_call(node, _DB_CALL_HINTS)
            if hit is not None:
                findings.append(make_finding(
                    ctx, "PERF", "possible-n-plus-1-query", Category.PERFORMANCE,
                    "A database/query-like call runs inside a loop body — likely N+1 query pattern",
                    node.lineno, cwe="CWE-1049", detector_confidence=0.45,
                    evidence={"inner_call_line": hit.lineno},
                ))

            # 2) string concatenation accumulator inside a loop (quadratic string building)
            for stmt in ast.walk(node):
                if (
                    isinstance(stmt, ast.AugAssign)
                    and isinstance(stmt.op, ast.Add)
                    and isinstance(stmt.target, ast.Name)
                    and (
                        isinstance(stmt.value, (ast.JoinedStr,))
                        or (isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str))
                        or (isinstance(stmt.value, ast.Call) and call_name(stmt.value) == "str")
                        or _looks_like_string_accumulator(ctx.pf, stmt.target.id, stmt.lineno)
                    )
                ):
                    findings.append(make_finding(
                        ctx, "PERF", "string-concat-in-loop", Category.PERFORMANCE,
                        f"'{stmt.target.id} += ...' inside a loop is O(n^2); prefer ''.join(list) or a list accumulator",
                        stmt.lineno, cwe="CWE-1050", detector_confidence=0.4,
                        evidence={"variable": stmt.target.id},
                    ))

            # 3) 'in' membership test against a list literal inside a loop (should be a set)
            for stmt in ast.walk(node):
                if isinstance(stmt, ast.Compare) and any(isinstance(op, ast.In) for op in stmt.ops):
                    for comparator in stmt.comparators:
                        if isinstance(comparator, ast.List):
                            findings.append(make_finding(
                                ctx, "PERF", "membership-test-on-list", Category.PERFORMANCE,
                                "'in' membership test against a list literal inside a loop is O(n); use a set/frozenset",
                                stmt.lineno, detector_confidence=0.4,
                            ))

        # 4) nested loops (rough O(n^2)+ signal)
        if isinstance(node, (ast.For, ast.While)):
            nested = [n for n in ast.walk(node) if isinstance(n, (ast.For, ast.While)) and n is not node]
            if len(nested) >= 2:
                findings.append(make_finding(
                    ctx, "PERF", "deeply-nested-loops", Category.PERFORMANCE,
                    f"Loop nests {len(nested)} additional loop(s) inside it, risking O(n^{len(nested)+1}) behavior",
                    node.lineno, detector_confidence=0.35,
                    evidence={"nested_loop_count": len(nested)},
                ))

    return findings
