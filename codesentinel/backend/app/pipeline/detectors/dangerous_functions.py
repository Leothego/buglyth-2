"""Step 15 — dangerous function usage detection.

Distinct from security.py: these are functions that are inherently risky
to call AT ALL (arbitrary code execution primitives), independent of
whether we can currently prove tainted input reaches them.
"""
from __future__ import annotations

import ast

from ..findings import Category, Finding
from .base import DetectorContext, call_name, is_tainted_expr, make_finding, python_ast_nodes

_DANGEROUS_CALLS = {
    "eval": "CWE-95",
    "exec": "CWE-95",
    "compile": "CWE-95",
    "__import__": "CWE-829",
    "marshal.loads": "CWE-502",
    "os.system": "CWE-78",
    "input": None,  # flagged only in py2-style trust contexts; kept low confidence
}


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.pf.language != "python":
        return findings

    for node in python_ast_nodes(ctx):
        if not isinstance(node, ast.Call):
            continue
        name = call_name(node)
        if name in ("eval", "exec"):
            line = ctx.pf.lines[node.lineno - 1] if node.lineno - 1 < len(ctx.pf.lines) else ""
            tainted = is_tainted_expr(node, line)
            findings.append(make_finding(
                ctx, "DANG", f"dangerous-call-{name}", Category.DANGEROUS_FUNCTION,
                f"Use of {name}() can execute arbitrary code at runtime",
                node.lineno, cwe="CWE-95",
                tainted_input=tainted, detector_confidence=0.9 if tainted else 0.7,
                evidence={"call": name},
            ))
        elif name == "__import__":
            findings.append(make_finding(
                ctx, "DANG", "dangerous-dynamic-import", Category.DANGEROUS_FUNCTION,
                "Dynamic __import__() call makes the set of loaded modules hard to audit",
                node.lineno, cwe="CWE-829", detector_confidence=0.5,
                evidence={"call": name},
            ))
        elif name == "marshal.loads":
            findings.append(make_finding(
                ctx, "DANG", "dangerous-marshal-loads", Category.DANGEROUS_FUNCTION,
                "marshal.loads() deserializes bytecode-like data with no integrity checking",
                node.lineno, cwe="CWE-502", detector_confidence=0.7,
                evidence={"call": name},
            ))

    return findings
