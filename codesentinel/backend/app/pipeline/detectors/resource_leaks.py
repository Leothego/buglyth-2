"""Step 8 — resource leak detection (files, sockets, DB connections)."""
from __future__ import annotations

import ast
import re

from ..findings import Category, Finding
from .base import DetectorContext, call_name, enclosing_function, has_ancestor, make_finding, python_ast_nodes

_LEAKABLE_OPENERS = {
    "open": ".close(",
    "socket.socket": ".close(",
    "urllib.request.urlopen": ".close(",
}


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    # Python-specific AST-based checks
    if ctx.pf.language == "python" and ctx.pf.ast_available:

        for node in python_ast_nodes(ctx):
            if not isinstance(node, ast.Assign):
                continue
            if not isinstance(node.value, ast.Call):
                continue
            name = call_name(node.value)
            if name not in _LEAKABLE_OPENERS:
                continue
            if has_ancestor(node, ast.With):
                continue  # already resource-managed

            var_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            if not var_names:
                continue
            var = var_names[0]

            fn = enclosing_function(node)
            scope_lines = ctx.pf.lines[fn.lineno - 1:fn.end_lineno] if fn is not None else ctx.pf.lines
            scope_src = "\n".join(scope_lines)
            close_call = f"{var}{_LEAKABLE_OPENERS[name]}"

            if close_call not in scope_src:
                findings.append(make_finding(
                    ctx, "LEAK", "unclosed-resource", Category.RESOURCE_LEAK,
                    f"'{var}' from {name}() is never closed and isn't opened in a 'with' block",
                    node.lineno, cwe="CWE-772", detector_confidence=0.65,
                    evidence={"resource": name, "variable": var},
                ))

    # Generic non-Python heuristics (best-effort regex checks)
    else:
        src = "\n".join(ctx.pf.lines)
        # Java: FileInputStream without matching .close()
        # Match both styles: `FileInputStream var = new FileInputStream(...)` and `var = new FileInputStream(...)`
        for m in re.finditer(r"\bFileInputStream\s+(\w+)\s*=", src):
            var = m.group(1)
            if f"{var}.close(" not in src and "try (" not in src:
                findings.append(make_finding(
                    ctx, "LEAK", "unclosed-resource", Category.RESOURCE_LEAK,
                    f"'{var}' from FileInputStream() is not closed in this snippet",
                    1, cwe="CWE-772", detector_confidence=0.6,
                    evidence={"variable": var},
                ))
        for m in re.finditer(r"(\w+)\s*=\s*new\s+FileInputStream\b", src):
            var = m.group(1)
            if f"{var}.close(" not in src and "try (" not in src:
                findings.append(make_finding(
                    ctx, "LEAK", "unclosed-resource", Category.RESOURCE_LEAK,
                    f"'{var}' from FileInputStream() is not closed in this snippet",
                    1, cwe="CWE-772", detector_confidence=0.6,
                    evidence={"variable": var},
                ))

        # C: fopen without fclose
        for m in re.finditer(r"\bFILE\s*\*\s*(\w+)\s*=\s*fopen\s*\(", src):
            var = m.group(1)
            if f"fclose({var}" not in src:
                findings.append(make_finding(
                    ctx, "LEAK", "unclosed-resource", Category.RESOURCE_LEAK,
                    f"File opened into '{var}' with fopen() is not closed with fclose()",
                    1, cwe="CWE-772", detector_confidence=0.7,
                    evidence={"variable": var},
                ))

    for node in python_ast_nodes(ctx):
        if not isinstance(node, ast.Assign):
            continue
        if not isinstance(node.value, ast.Call):
            continue
        name = call_name(node.value)
        if name not in _LEAKABLE_OPENERS:
            continue
        if has_ancestor(node, ast.With):
            continue  # already resource-managed

        var_names = [t.id for t in node.targets if isinstance(t, ast.Name)]
        if not var_names:
            continue
        var = var_names[0]

        fn = enclosing_function(node)
        scope_lines = ctx.pf.lines[fn.lineno - 1:fn.end_lineno] if fn is not None else ctx.pf.lines
        scope_src = "\n".join(scope_lines)
        close_call = f"{var}{_LEAKABLE_OPENERS[name]}"

        if close_call not in scope_src:
            findings.append(make_finding(
                ctx, "LEAK", "unclosed-resource", Category.RESOURCE_LEAK,
                f"'{var}' from {name}() is never closed and isn't opened in a 'with' block",
                node.lineno, cwe="CWE-772", detector_confidence=0.65,
                evidence={"resource": name, "variable": var},
            ))

    return findings
