from __future__ import annotations

import ast
from dataclasses import dataclass

from ..feature_extractor import FileFeatures
from ..findings import Category, CodeLocation, Finding
from ..parser_engine import ParsedFile

_id_counters: dict[str, int] = {}


def next_id(prefix: str) -> str:
    _id_counters[prefix] = _id_counters.get(prefix, 0) + 1
    return f"{prefix}-{_id_counters[prefix]:04d}"


def reset_id_counters() -> None:
    _id_counters.clear()


@dataclass
class DetectorContext:
    pf: ParsedFile
    features: FileFeatures
    is_entrypoint_file: bool = False   # e.g. app.py, main.py, server routes


ENTRYPOINT_HINTS = ("main.py", "app.py", "server.py", "wsgi.py", "asgi.py", "routes", "views", "controller", "handler")


def looks_like_entrypoint(path: str) -> bool:
    lower = path.lower()
    return any(hint in lower for hint in ENTRYPOINT_HINTS)


def make_finding(
    ctx: DetectorContext,
    prefix: str,
    rule_id: str,
    category: Category,
    title: str,
    line_start: int,
    line_end: int | None = None,
    cwe: str | None = None,
    owasp: str | None = None,
    tainted_input: bool = False,
    detector_confidence: float = 0.8,
    evidence: dict | None = None,
) -> Finding:
    line_end = line_end or line_start
    location = CodeLocation(
        file_path=ctx.pf.path,
        line_start=line_start,
        line_end=line_end,
        snippet=ctx.pf.snippet(line_start, line_end),
    )
    return Finding(
        id=next_id(prefix),
        rule_id=rule_id,
        category=category,
        title=title,
        location=location,
        language=ctx.pf.language,
        cwe=cwe,
        owasp=owasp,
        tainted_input=tainted_input,
        reachable_from_entrypoint=ctx.is_entrypoint_file,
        detector_confidence=detector_confidence,
        evidence=evidence or {},
    )


def annotate_parents(tree: ast.AST) -> None:
    """Attach a `.parent` pointer to every node so detectors can walk upward
    (e.g. 'is this open() call inside a `with` statement?')."""
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            child.parent = parent  # type: ignore[attr-defined]


def has_ancestor(node: ast.AST, ancestor_type) -> bool:
    current = getattr(node, "parent", None)
    while current is not None:
        if isinstance(current, ancestor_type):
            return True
        current = getattr(current, "parent", None)
    return False


def enclosing_function(node: ast.AST) -> ast.AST | None:
    current = getattr(node, "parent", None)
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current
        current = getattr(current, "parent", None)
    return None


def python_ast_nodes(ctx: DetectorContext):
    """Yield every AST node in the file, or nothing if parsing failed / not Python."""
    if ctx.pf.ast_available and ctx.pf.python_ast is not None:
        yield from ast.walk(ctx.pf.python_ast)


def call_name(node: ast.Call) -> str:
    """Best-effort dotted name of a Call's func, e.g. 'subprocess.run' or 'eval'."""
    func = node.func
    parts = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return ".".join(reversed(parts))


TAINT_SOURCE_HINTS = (
    "request.", "req.", "input(", "argv", "os.environ", "flask.request",
    "params", "query", "body", "form", "cookies", "headers",
)


def is_tainted_expr(node: ast.AST, source_line: str) -> bool:
    """Very lightweight taint heuristic: does this expression textually reference
    a common untrusted-input source? Real taint tracking would need full dataflow;
    this is a conservative, explainable proxy used only to *flag* possible taint,
    not to prove it."""
    lower = source_line.lower()
    return any(hint in lower for hint in TAINT_SOURCE_HINTS)
