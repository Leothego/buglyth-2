"""Step 5 — generic pattern / code-smell detection (language agnostic)."""
from __future__ import annotations

import re

from ..findings import Category, Finding
from .base import DetectorContext, make_finding

_TODO_RE = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b", re.IGNORECASE)
_MAGIC_NUMBER_RE = re.compile(r"(?<![\w.])(?<!\d\.)\d{3,}(?!\d*[\w.])")


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    pf = ctx.pf

    for i, line in enumerate(pf.lines, start=1):
        if _TODO_RE.search(line):
            findings.append(make_finding(
                ctx, "QUAL", "unresolved-todo-marker", Category.CODE_QUALITY,
                "Unresolved TODO/FIXME marker left in shipped code", i,
                detector_confidence=0.5,
                evidence={"line_text": line.strip()[:200]},
            ))

    for fn in pf.functions:
        length = fn["line_end"] - fn["line_start"] + 1
        if length > 80:
            findings.append(make_finding(
                ctx, "QUAL", "long-function", Category.CODE_QUALITY,
                f"Function '{fn['name']}' is {length} lines long", fn["line_start"], fn["line_end"],
                detector_confidence=0.7,
                evidence={"function": fn["name"], "length": length},
            ))

    if ctx.features.max_nesting_depth >= 6:
        findings.append(make_finding(
            ctx, "QUAL", "deep-nesting", Category.CODE_QUALITY,
            f"File reaches nesting depth ~{ctx.features.max_nesting_depth}, hurting readability", 1,
            detector_confidence=0.6,
            evidence={"max_nesting_depth": ctx.features.max_nesting_depth},
        ))

    if ctx.features.cyclomatic_complexity_estimate > 40 and ctx.features.loc > 0:
        findings.append(make_finding(
            ctx, "QUAL", "high-cyclomatic-complexity", Category.CODE_QUALITY,
            f"Estimated cyclomatic complexity is high (~{ctx.features.cyclomatic_complexity_estimate}) for this file", 1,
            detector_confidence=0.55,
            evidence={"complexity": ctx.features.cyclomatic_complexity_estimate},
        ))

    return findings
