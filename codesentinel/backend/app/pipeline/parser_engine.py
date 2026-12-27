"""
Stage 2 & 3 — Parse the code / build an AST if possible.

Python gets a REAL AST via the stdlib `ast` module, which every downstream
Python detector walks directly (no regex guessing for Python).

For non-Python languages we don't ship compiled grammars in this build, so
we fall back to a lightweight structural parse (functions, classes,
imports, string/comment stripped source, line index) that is enough to
drive the pattern/regex detectors safely. This is an explicit, documented
degradation — `ParsedFile.ast_available` tells every later stage whether
it's looking at a real AST or a structural approximation, and the plan is
to plug tree-sitter grammars in behind the same ParsedFile interface
without changing any detector code.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field


@dataclass
class ParsedFile:
    path: str
    language: str
    source: str
    lines: list[str]
    ast_available: bool
    python_ast: ast.AST | None = None
    functions: list[dict] = field(default_factory=list)   # name, line_start, line_end, args
    classes: list[dict] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    parse_error: str | None = None

    def snippet(self, line_start: int, line_end: int, context: int = 1) -> str:
        lo = max(1, line_start - context)
        hi = min(len(self.lines), line_end + context)
        return "\n".join(self.lines[lo - 1:hi])


def _parse_python(path: str, source: str, lines: list[str]) -> ParsedFile:
    pf = ParsedFile(path=path, language="python", source=source, lines=lines, ast_available=False)
    try:
        tree = ast.parse(source, filename=path)
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                child.parent = parent  # type: ignore[attr-defined]  (used by detectors.base.has_ancestor)
        pf.python_ast = tree
        pf.ast_available = True
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                pf.functions.append({
                    "name": node.name,
                    "line_start": node.lineno,
                    "line_end": getattr(node, "end_lineno", node.lineno),
                    "args": [a.arg for a in node.args.args],
                    "decorators": [ast.unparse(d) if hasattr(ast, "unparse") else "" for d in node.decorator_list],
                    "is_async": isinstance(node, ast.AsyncFunctionDef),
                })
            elif isinstance(node, ast.ClassDef):
                pf.classes.append({
                    "name": node.name,
                    "line_start": node.lineno,
                    "line_end": getattr(node, "end_lineno", node.lineno),
                    "bases": [ast.unparse(b) if hasattr(ast, "unparse") else "" for b in node.bases],
                })
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    pf.imports.append(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    pf.imports.append(node.module)
    except SyntaxError as e:
        pf.parse_error = f"SyntaxError: {e}"
    return pf


_FUNC_PATTERNS = {
    "javascript": re.compile(r"(?:function\s+(\w+)\s*\(|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(?.*?\)?\s*=>|(\w+)\s*\([^)]*\)\s*\{)"),
    "typescript": re.compile(r"(?:function\s+(\w+)\s*\(|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\(?.*?\)?\s*=>|(\w+)\s*\([^)]*\)\s*\{)"),
    "java": re.compile(r"(?:public|private|protected|static|\s)+[\w<>\[\]]+\s+(\w+)\s*\([^)]*\)\s*\{"),
    "go": re.compile(r"func\s+(?:\([^)]*\)\s*)?(\w+)\s*\("),
    "ruby": re.compile(r"def\s+(\w+)"),
    "php": re.compile(r"function\s+(\w+)\s*\("),
    "c": re.compile(r"^\s*[\w\*]+\s+(\w+)\s*\([^;{]*\)\s*\{", re.MULTILINE),
    "cpp": re.compile(r"^\s*[\w:\*<>]+\s+(\w+)\s*\([^;{]*\)\s*\{", re.MULTILINE),
    "csharp": re.compile(r"(?:public|private|protected|static|\s)+[\w<>\[\]]+\s+(\w+)\s*\([^)]*\)\s*\{"),
    "rust": re.compile(r"fn\s+(\w+)\s*\("),
}

_IMPORT_PATTERNS = {
    "javascript": re.compile(r"""(?:import\s+.*?from\s+['"](.+?)['"]|require\(['"](.+?)['"]\))"""),
    "typescript": re.compile(r"""import\s+.*?from\s+['"](.+?)['"]"""),
    "java": re.compile(r"import\s+([\w.]+);"),
    "go": re.compile(r'"([\w./\-]+)"'),
    "ruby": re.compile(r"require\s+['\"](.+?)['\"]"),
    "php": re.compile(r"(?:require|include)(?:_once)?\s*\(?['\"](.+?)['\"]"),
    "csharp": re.compile(r"using\s+([\w.]+);"),
    "rust": re.compile(r"use\s+([\w:]+);"),
}


def _parse_structural(path: str, language: str, source: str, lines: list[str]) -> ParsedFile:
    """Regex-based structural approximation used when no real grammar is available."""
    pf = ParsedFile(path=path, language=language, source=source, lines=lines, ast_available=False)

    func_pat = _FUNC_PATTERNS.get(language)
    if func_pat:
        for m in func_pat.finditer(source):
            name = next((g for g in m.groups() if g), None)
            if not name:
                continue
            line_no = source.count("\n", 0, m.start()) + 1
            pf.functions.append({"name": name, "line_start": line_no, "line_end": line_no, "args": [], "decorators": [], "is_async": False})

    import_pat = _IMPORT_PATTERNS.get(language)
    if import_pat:
        for m in import_pat.finditer(source):
            mod = next((g for g in m.groups() if g), None)
            if mod:
                pf.imports.append(mod)

    return pf


def parse_file(path: str, language: str) -> ParsedFile:
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            source = f.read()
    except OSError as e:
        pf = ParsedFile(path=path, language=language, source="", lines=[], ast_available=False)
        pf.parse_error = str(e)
        return pf

    lines = source.splitlines()

    if language == "python":
        return _parse_python(path, source, lines)
    return _parse_structural(path, language, source, lines)
