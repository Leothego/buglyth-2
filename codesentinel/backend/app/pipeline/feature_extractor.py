"""
Stage 4 — Extract engineering features.

These are cheap, deterministic, per-file/per-function metrics computed
BEFORE pattern detection runs. Detectors use them for context (e.g. "is
this inside a deeply nested loop") and the ML severity model uses them as
part of its feature vector (complexity correlates with blast radius/risk).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .parser_engine import ParsedFile


@dataclass
class FileFeatures:
    path: str
    language: str
    loc: int
    blank_lines: int
    comment_lines: int
    function_count: int
    class_count: int
    max_function_length: int
    avg_function_length: float
    max_nesting_depth: int
    import_count: int
    has_tests: bool
    cyclomatic_complexity_estimate: int


_COMMENT_PREFIX = {
    "python": "#", "ruby": "#", "shell": "#", "yaml": "#",
    "javascript": "//", "typescript": "//", "java": "//", "go": "//",
    "c": "//", "cpp": "//", "csharp": "//", "rust": "//", "php": "//",
}

_BRANCH_KEYWORDS = ("if ", "elif ", "else if", "for ", "while ", "case ", "catch",
                    "except", "&&", "||", "and ", "or ", "?")


def _estimate_nesting_depth(lines: list[str]) -> int:
    """Approximate nesting via leading-whitespace / brace depth, language agnostic enough."""
    max_depth = 0
    brace_depth = 0
    for line in lines:
        stripped = line.strip()
        brace_depth += stripped.count("{") - stripped.count("}")
        indent_depth = (len(line) - len(line.lstrip(" "))) // 4
        max_depth = max(max_depth, brace_depth, indent_depth)
    return max_depth


def _estimate_cyclomatic_complexity(source: str) -> int:
    complexity = 1
    lower = source.lower()
    for kw in _BRANCH_KEYWORDS:
        complexity += lower.count(kw)
    return complexity


def extract_features(pf: ParsedFile) -> FileFeatures:
    lines = pf.lines
    loc = len([l for l in lines if l.strip()])
    blank = len([l for l in lines if not l.strip()])
    prefix = _COMMENT_PREFIX.get(pf.language, "#")
    comment_lines = len([l for l in lines if l.strip().startswith(prefix)])

    func_lengths = [max(1, f["line_end"] - f["line_start"] + 1) for f in pf.functions]
    max_fn_len = max(func_lengths) if func_lengths else 0
    avg_fn_len = (sum(func_lengths) / len(func_lengths)) if func_lengths else 0.0

    has_tests = "test" in pf.path.lower()

    return FileFeatures(
        path=pf.path,
        language=pf.language,
        loc=loc,
        blank_lines=blank,
        comment_lines=comment_lines,
        function_count=len(pf.functions),
        class_count=len(pf.classes),
        max_function_length=max_fn_len,
        avg_function_length=round(avg_fn_len, 1),
        max_nesting_depth=_estimate_nesting_depth(lines),
        import_count=len(pf.imports),
        has_tests=has_tests,
        cyclomatic_complexity_estimate=_estimate_cyclomatic_complexity(pf.source),
    )
