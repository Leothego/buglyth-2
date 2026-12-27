"""Step 9 — authentication issue detection."""
from __future__ import annotations

import ast
import re

from ..findings import Category, Finding
from .base import DetectorContext, call_name, make_finding, python_ast_nodes

_PASSWORD_VAR = re.compile(r"(?i)\b(password|passwd|pwd)\b")
_FLASK_ROUTE = re.compile(r"@\w*\.route\(")
_AUTH_DECORATOR_HINT = re.compile(r"(?i)(login_required|auth_required|jwt_required|authenticated|permission)")


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.pf.language != "python":
        return findings

    # 1) plaintext password comparison with ==
    for node in python_ast_nodes(ctx):
        if isinstance(node, ast.Compare) and any(isinstance(op, (ast.Eq,)) for op in node.ops):
            line = ctx.pf.lines[node.lineno - 1] if node.lineno - 1 < len(ctx.pf.lines) else ""
            if _PASSWORD_VAR.search(line) and "hash" not in line.lower() and "==" in line:
                findings.append(make_finding(
                    ctx, "AUTH", "plaintext-password-comparison", Category.AUTH,
                    "Password appears to be compared in plaintext with == instead of a constant-time hash check",
                    node.lineno, cwe="CWE-256", detector_confidence=0.55,
                    evidence={"line_text": line.strip()[:200]},
                ))

    # 2) jwt.decode without signature verification
    for node in python_ast_nodes(ctx):
        if isinstance(node, ast.Call) and call_name(node) == "jwt.decode":
            verify_false = any(
                isinstance(kw, ast.keyword) and kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            )
            no_options_check = not any(isinstance(kw, ast.keyword) and kw.arg == "options" for kw in node.keywords)
            if verify_false:
                findings.append(make_finding(
                    ctx, "AUTH", "jwt-verification-disabled", Category.AUTH,
                    "jwt.decode() called with verify=False, accepting unsigned/forged tokens",
                    node.lineno, cwe="CWE-347", detector_confidence=0.9,
                ))

    # 3) Flask-style route defined with no nearby auth decorator (heuristic, low confidence)
    for i, line in enumerate(ctx.pf.lines, start=1):
        if _FLASK_ROUTE.search(line):
            window = ctx.pf.lines[max(0, i - 4):i + 2]
            if not any(_AUTH_DECORATOR_HINT.search(w) for w in window) and "/admin" in line.lower():
                findings.append(make_finding(
                    ctx, "AUTH", "unprotected-admin-route", Category.AUTH,
                    "Route path suggests an admin/privileged endpoint with no visible auth decorator nearby",
                    i, cwe="CWE-306", detector_confidence=0.4,
                    evidence={"line_text": line.strip()[:200]},
                ))

    return findings
