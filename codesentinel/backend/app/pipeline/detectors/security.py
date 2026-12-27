"""Step 6 — security vulnerability detection."""
from __future__ import annotations

import ast
import re

from ..findings import Category, Finding
from .base import DetectorContext, call_name, enclosing_function, is_tainted_expr, make_finding, python_ast_nodes

_SQL_EXEC_METHODS = {"execute", "executemany", "raw", "raw_sql"}
_SECRET_KEY_RE = re.compile(
    r"""(?i)\b(api[_-]?key|secret|password|passwd|token|access[_-]?key)\b\s*[:=]\s*["'][^"'\s]{6,}["']"""
)
_GENERIC_INJECTION_SINKS = re.compile(r"\.execute\s*\(|\.query\s*\(|cursor\.execute")


def _detect_sql_injection_py(ctx: DetectorContext) -> list[Finding]:
    findings = []
    for node in python_ast_nodes(ctx):
        if not isinstance(node, ast.Call):
            continue
        name = call_name(node)
        if not (name.endswith(".execute") or name.endswith(".executemany") or name == "execute"):
            continue
        if not node.args:
            continue
        arg = node.args[0]
        is_dynamic = isinstance(arg, (ast.JoinedStr, ast.BinOp)) or (
            isinstance(arg, ast.Call) and call_name(arg) in ("format", "str.format")
        )
        if isinstance(arg, ast.Call) and call_name(arg).endswith("format"):
            is_dynamic = True

        # Also catch the common pattern where the dynamic string is built one
        # line earlier and passed in by variable name, e.g.:
        #   query = "..." + username
        #   cursor.execute(query)
        if not is_dynamic and isinstance(arg, ast.Name):
            fn = enclosing_function(node)
            for stmt in ast.walk(fn if fn is not None else node):
                if (
                    isinstance(stmt, ast.Assign)
                    and any(isinstance(t, ast.Name) and t.id == arg.id for t in stmt.targets)
                    and isinstance(stmt.value, (ast.BinOp, ast.JoinedStr))
                ):
                    is_dynamic = True
                    break

        if is_dynamic:
            line = ctx.pf.lines[node.lineno - 1] if node.lineno - 1 < len(ctx.pf.lines) else ""
            tainted = is_tainted_expr(arg, line)
            findings.append(make_finding(
                ctx, "SEC", "sql-injection-string-build", Category.SECURITY,
                "SQL query built via string concatenation / f-string instead of parameters",
                node.lineno, cwe="CWE-89", owasp="A03:2021",
                tainted_input=tainted, detector_confidence=0.9 if tainted else 0.7,
                evidence={"sink": name},
            ))
    return findings


def _detect_command_injection_py(ctx: DetectorContext) -> list[Finding]:
    findings = []
    for node in python_ast_nodes(ctx):
        if not isinstance(node, ast.Call):
            continue
        name = call_name(node)
        if name in ("os.system", "os.popen", "commands.getoutput"):
            line = ctx.pf.lines[node.lineno - 1] if node.lineno - 1 < len(ctx.pf.lines) else ""
            tainted = is_tainted_expr(node, line)
            findings.append(make_finding(
                ctx, "SEC", "os-command-injection", Category.SECURITY,
                f"Shell command executed via {name}() with potential unsanitized input",
                node.lineno, cwe="CWE-78", owasp="A03:2021",
                tainted_input=tainted, detector_confidence=0.85 if tainted else 0.6,
                evidence={"sink": name},
            ))
        elif name in ("subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output"):
            shell_true = any(
                isinstance(kw, ast.keyword) and kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in node.keywords
            )
            if shell_true:
                line = ctx.pf.lines[node.lineno - 1] if node.lineno - 1 < len(ctx.pf.lines) else ""
                tainted = is_tainted_expr(node, line)
                findings.append(make_finding(
                    ctx, "SEC", "subprocess-shell-true", Category.SECURITY,
                    f"{name}() called with shell=True, enabling shell metacharacter injection",
                    node.lineno, cwe="CWE-78", owasp="A03:2021",
                    tainted_input=tainted, detector_confidence=0.85 if tainted else 0.55,
                    evidence={"sink": name},
                ))
    return findings


def _detect_insecure_deserialization_py(ctx: DetectorContext) -> list[Finding]:
    findings = []
    for node in python_ast_nodes(ctx):
        if not isinstance(node, ast.Call):
            continue
        name = call_name(node)
        if name in ("pickle.loads", "pickle.load", "cPickle.loads"):
            findings.append(make_finding(
                ctx, "SEC", "insecure-deserialization-pickle", Category.SECURITY,
                f"{name}() deserializes data with pickle, which can execute arbitrary code",
                node.lineno, cwe="CWE-502", owasp="A08:2021",
                detector_confidence=0.75,
                evidence={"sink": name},
            ))
        elif name == "yaml.load":
            has_safe_loader = any(
                isinstance(kw, ast.keyword) and kw.arg == "Loader" and "SafeLoader" in ast.unparse(kw.value)
                for kw in node.keywords
            ) if hasattr(ast, "unparse") else False
            if not has_safe_loader:
                findings.append(make_finding(
                    ctx, "SEC", "yaml-load-unsafe", Category.SECURITY,
                    "yaml.load() called without SafeLoader, allowing arbitrary object construction",
                    node.lineno, cwe="CWE-502", owasp="A08:2021",
                    detector_confidence=0.8,
                    evidence={"sink": name},
                ))
    return findings


def _detect_hardcoded_secrets(ctx: DetectorContext) -> list[Finding]:
    findings = []
    for i, line in enumerate(ctx.pf.lines, start=1):
        if _SECRET_KEY_RE.search(line) and "os.environ" not in line and "getenv" not in line:
            findings.append(make_finding(
                ctx, "SEC", "hardcoded-secret", Category.SECURITY,
                "Hardcoded credential / secret literal found in source",
                i, cwe="CWE-798", owasp="A07:2021",
                detector_confidence=0.65,
                evidence={"line_text": re.sub(r"['\"][^\"']{3,}['\"]$", "'***REDACTED***'", line.strip())[:200]},
            ))
    return findings


def _detect_generic_sqli(ctx: DetectorContext) -> list[Finding]:
    """Regex fallback for non-Python languages without a real AST."""
    findings = []
    if ctx.pf.language == "python":
        return findings
    for i, line in enumerate(ctx.pf.lines, start=1):
        if _GENERIC_INJECTION_SINKS.search(line) and ("+" in line or "${" in line or "f'" in line or 'f"' in line or "%" in line):
            findings.append(make_finding(
                ctx, "SEC", "sql-injection-string-build", Category.SECURITY,
                "Query built via string concatenation/interpolation instead of parameters",
                i, cwe="CWE-89", owasp="A03:2021",
                detector_confidence=0.5,
                evidence={"line_text": line.strip()[:200]},
            ))
    return findings


def _detect_generic_vulns(ctx: DetectorContext) -> list[Finding]:
    """Simple regex-based checks for non-Python languages (best-effort)."""
    findings: list[Finding] = []
    if ctx.pf.language == "python":
        return findings

    for i, line in enumerate(ctx.pf.lines, start=1):
        # PHP: echoing unsanitized request parameters -> reflected XSS risk
        if re.search(r"\becho\b.*\$_(GET|POST|REQUEST)\b", line):
            findings.append(make_finding(
                ctx, "SEC", "xss-unescaped-output", Category.SECURITY,
                "Unsanitized output of request-controlled data (echo $_GET/$_POST) can lead to XSS",
                i, cwe="CWE-79", detector_confidence=0.85,
                evidence={"line_text": line.strip()[:200]},
            ))

        # C: use of gets() is unsafe (buffer overflow)
        if re.search(r"\bgets\s*\(", line):
            findings.append(make_finding(
                ctx, "SEC", "dangerous-call-gets", Category.SECURITY,
                "Use of gets() is unsafe and can cause buffer overflows; use fgets() with length limits instead",
                i, cwe="CWE-120", detector_confidence=0.9,
                evidence={"line_text": line.strip()[:200]},
            ))

        # Obvious literal division-by-zero in non-Python code
        if re.search(r"/\s*0\b", line):
            findings.append(make_finding(
                ctx, "BUG", "literal-division-by-zero", Category.SECURITY,
                "Detected literal division by zero; this will raise at runtime or produce undefined behavior",
                i, detector_confidence=0.9,
                evidence={"line_text": line.strip()[:200]},
            ))

    # Java: simple null-deref heuristic — String var initialized to null and then used with .length()
    if ctx.pf.language in ("java", "csharp"):
        src = "\n".join(ctx.pf.lines)
        null_init = re.findall(r"\bString\s+(\w+)\s*=\s*null\b", src)
        for var in null_init:
            # look for var.length() usages
            if re.search(rf"\b{var}\.length\s*\(", src):
                # crude check: no explicit null-check present
                if not re.search(rf"if\s*\(\s*{var}\s*!=\s*null\s*\)", src):
                    findings.append(make_finding(
                        ctx, "BUG", "possible-null-deref", Category.SECURITY,
                        f"Variable '{var}' is initialized to null and used with .length(), risking NullPointerException",
                        1, detector_confidence=0.7,
                        evidence={"variable": var},
                    ))

    return findings


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.pf.language == "python":
        findings += _detect_sql_injection_py(ctx)
        findings += _detect_command_injection_py(ctx)
        findings += _detect_insecure_deserialization_py(ctx)
    findings += _detect_hardcoded_secrets(ctx)
    findings += _detect_generic_sqli(ctx)
    findings += _detect_generic_vulns(ctx)
    return findings
