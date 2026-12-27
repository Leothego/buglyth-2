"""Step 11 — API misuse detection (using a correct library the wrong way)."""
from __future__ import annotations

import ast

from ..findings import Category, Finding
from .base import DetectorContext, make_finding, python_ast_nodes


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.pf.language != "python":
        return findings

    for node in python_ast_nodes(ctx):
        # mutable default argument — classic Python API-misuse footgun
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for default in list(node.args.defaults) + list(node.args.kw_defaults):
                if isinstance(default, (ast.List, ast.Dict, ast.Set)):
                    findings.append(make_finding(
                        ctx, "API", "mutable-default-argument", Category.API_MISUSE,
                        f"Function '{node.name}' uses a mutable default argument, shared across all calls",
                        node.lineno, cwe="CWE-665", detector_confidence=0.75,
                        evidence={"function": node.name},
                    ))

        # bare except / except: pass swallows all errors including KeyboardInterrupt
        if isinstance(node, ast.ExceptHandler):
            body_is_pass_or_empty = len(node.body) == 1 and isinstance(node.body[0], (ast.Pass,))
            if node.type is None:
                findings.append(make_finding(
                    ctx, "API", "bare-except", Category.API_MISUSE,
                    "Bare 'except:' catches everything including SystemExit/KeyboardInterrupt",
                    node.lineno, cwe="CWE-396", detector_confidence=0.7,
                ))
            elif body_is_pass_or_empty:
                findings.append(make_finding(
                    ctx, "API", "silent-exception-swallow", Category.API_MISUSE,
                    "Exception is caught and silently discarded, hiding real failures",
                    node.lineno, cwe="CWE-390", detector_confidence=0.6,
                ))

        # comparing to None/True/False with == instead of is
        if isinstance(node, ast.Compare):
            for op, comparator in zip(node.ops, node.comparators):
                if isinstance(op, ast.Eq) and isinstance(comparator, ast.Constant) and comparator.value in (None, True, False):
                    findings.append(make_finding(
                        ctx, "API", "equality-check-on-singleton", Category.API_MISUSE,
                        f"Use 'is {comparator.value!r}' instead of '== {comparator.value!r}' for singleton comparison",
                        node.lineno, detector_confidence=0.4,
                    ))

    return findings
