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


def _detect_python(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.pf.language != "python" or not ctx.pf.ast_available:
        return findings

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


# --- Regex-based fallback for languages without a real AST (Java, C/C++, C#,
# JS/TS). This is intentionally conservative: it only flags a variable
# assigned from a well-known resource constructor/opener when neither
# `.close(`, `try-with-resources` (Java), nor `using (` (C#) appears in the
# file. False negatives are acceptable here; false positives are not, since
# this feeds directly into severity scoring downstream. ---

_JAVA_OPENERS = re.compile(
    r"\b(\w+)\s*=\s*new\s+"
    r"(FileInputStream|FileOutputStream|FileReader|FileWriter|BufferedReader|"
    r"BufferedWriter|Socket|ServerSocket|Scanner|RandomAccessFile|"
    r"ZipFile|Connection|Statement|PreparedStatement)\s*\("
)
_JAVA_TRY_WITH_RESOURCES = re.compile(r"\btry\s*\(")

_CPP_FILE_OPENERS = re.compile(r"\b(\w+)\s*=\s*fopen\s*\(")
_CPP_NEW_HANDLE_OPENERS = re.compile(
    r"\b(\w+)\s*=\s*new\s+(ifstream|ofstream|fstream)\b"
)

_CSHARP_OPENERS = re.compile(
    r"\b(\w+)\s*=\s*new\s+(FileStream|StreamReader|StreamWriter|SqlConnection|SqlCommand)\s*\("
)


def _strip_line_comments(lines: list[str]) -> list[str]:
    """Strip `//` and naive `#` line comments so a comment mentioning a
    method name (e.g. '// forgot to call file.close()') can't be mistaken
    for the real call and suppress a true finding."""
    stripped = []
    for line in lines:
        # Don't try to be a full tokenizer (no string-literal awareness) —
        # this is a conservative heuristic, not a parser. Good enough since
        # we only use it to decide "does a close/dispose call exist", and a
        # false split inside a string literal only makes us *more* likely to
        # flag a leak, never less.
        idx = line.find("//")
        stripped.append(line[:idx] if idx != -1 else line)
    return stripped


def _detect_non_python(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.pf.language == "python":
        return findings

    code_lines = _strip_line_comments(ctx.pf.lines)
    source = "\n".join(code_lines)

    if ctx.pf.language == "java":
        if _JAVA_TRY_WITH_RESOURCES.search(source):
            return findings  # resource-managed at the file level; skip to avoid false positives
        for i, line in enumerate(code_lines, start=1):
            m = _JAVA_OPENERS.search(line)
            if not m:
                continue
            var, ctor = m.group(1), m.group(2)
            if f"{var}.close(" in source:
                continue
            findings.append(make_finding(
                ctx, "LEAK", "unclosed-resource", Category.RESOURCE_LEAK,
                f"'{var}' from new {ctor}(...) is never closed and isn't opened in a try-with-resources block",
                i, cwe="CWE-772", detector_confidence=0.55,
                evidence={"resource": ctor, "variable": var},
            ))

    elif ctx.pf.language in ("c", "cpp"):
        for i, line in enumerate(code_lines, start=1):
            m = _CPP_FILE_OPENERS.search(line)
            if m:
                var = m.group(1)
                if f"fclose({var}" not in source:
                    findings.append(make_finding(
                        ctx, "LEAK", "unclosed-resource", Category.RESOURCE_LEAK,
                        f"'{var}' from fopen() is never passed to fclose()",
                        i, cwe="CWE-772", detector_confidence=0.55,
                        evidence={"resource": "fopen", "variable": var},
                    ))
                continue
            m = _CPP_NEW_HANDLE_OPENERS.search(line)
            if m:
                var, ctor = m.group(1), m.group(2)
                if f"{var}.close(" not in source and f"{var}->close(" not in source:
                    findings.append(make_finding(
                        ctx, "LEAK", "unclosed-resource", Category.RESOURCE_LEAK,
                        f"'{var}' ({ctor}) is never closed",
                        i, cwe="CWE-772", detector_confidence=0.5,
                        evidence={"resource": ctor, "variable": var},
                    ))

    elif ctx.pf.language == "csharp":
        if re.search(r"\busing\s*\(", source):
            return findings
        for i, line in enumerate(code_lines, start=1):
            m = _CSHARP_OPENERS.search(line)
            if not m:
                continue
            var, ctor = m.group(1), m.group(2)
            if f"{var}.Dispose(" in source or f"{var}.Close(" in source:
                continue
            findings.append(make_finding(
                ctx, "LEAK", "unclosed-resource", Category.RESOURCE_LEAK,
                f"'{var}' from new {ctor}(...) is never disposed and isn't opened in a 'using' block",
                i, cwe="CWE-772", detector_confidence=0.5,
                evidence={"resource": ctor, "variable": var},
            ))

    return findings


def detect(ctx: DetectorContext) -> list[Finding]:
    return _detect_python(ctx) + _detect_non_python(ctx)
