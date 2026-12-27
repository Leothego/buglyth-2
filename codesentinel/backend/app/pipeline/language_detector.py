"""
Stage 1 — Language Detection.

Determines the programming language of each file using extension mapping
first, then a shebang / content sniff fallback for extension-less files.
Kept dependency-free (no external "language detector" ML model) because
extension + shebang detection is >99% accurate for real repositories and
is fully deterministic/auditable — appropriate for a stage that later,
more expensive stages depend on.
"""

from __future__ import annotations

import os
import re

EXTENSION_MAP = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".rs": "rust",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".dockerfile": "docker",
}

SHEBANG_MAP = {
    "python": "python",
    "python3": "python",
    "node": "javascript",
    "bash": "shell",
    "sh": "shell",
    "ruby": "ruby",
}

IGNORED_DIRS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build",
    ".next", "target", "vendor", ".mypy_cache", ".pytest_cache", "site-packages",
}


def detect_file_language(path: str) -> str | None:
    base = os.path.basename(path)
    if base.lower() == "dockerfile":
        return "docker"

    _, ext = os.path.splitext(path)
    ext = ext.lower()
    if ext in EXTENSION_MAP:
        return EXTENSION_MAP[ext]

    # fallback: sniff shebang for extension-less scripts
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            first_line = f.readline()
        m = re.match(r"^#!.*/(?:env\s+)?(\w+)", first_line)
        if m:
            return SHEBANG_MAP.get(m.group(1))
    except OSError:
        return None
    return None


def walk_repository(root: str) -> dict[str, str]:
    """Return {file_path: language} for every recognized source file in root."""
    detected: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORED_DIRS and not d.startswith(".")]
        for fname in filenames:
            full = os.path.join(dirpath, fname)
            lang = detect_file_language(full)
            if lang:
                detected[full] = lang
    return detected


def summarize_languages(detected: dict[str, str]) -> dict[str, int]:
    """Language -> file count, used for the 'detect frameworks/languages' UI panel."""
    counts: dict[str, int] = {}
    for lang in detected.values():
        counts[lang] = counts.get(lang, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))
