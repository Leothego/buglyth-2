"""
Core data model for the analysis pipeline.

Every detector in the system (security, performance, concurrency, memory,
crypto, dangerous-functions, auth, networking, api-misuse, resource-leaks)
emits `Finding` objects. Findings are *structured facts* discovered by
static analysis — they do NOT contain a severity judgment yet. Severity is
assigned later, by the ML model, in its own pipeline stage. This separation
is intentional and enforced by the type system below: `Finding.severity`
starts as None and can only be set by `severity_model.py`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class Category(str, Enum):
    SECURITY = "security"
    PERFORMANCE = "performance"
    CONCURRENCY = "concurrency"
    MEMORY = "memory"
    RESOURCE_LEAK = "resource_leak"
    AUTH = "auth"
    NETWORKING = "networking"
    API_MISUSE = "api_misuse"
    CRYPTOGRAPHY = "cryptography"
    DANGEROUS_FUNCTION = "dangerous_function"
    CODE_QUALITY = "code_quality"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class CodeLocation:
    file_path: str
    line_start: int
    line_end: int
    snippet: str = ""


@dataclass
class Finding:
    """A single structured fact discovered by static analysis."""

    id: str                       # stable id, e.g. "SEC-SQLI-001"
    rule_id: str                  # e.g. "sql-injection-string-concat"
    category: Category
    title: str                    # short human title
    location: CodeLocation
    language: str

    # --- raw analytical signal produced by the detector (facts, not opinion) ---
    cwe: Optional[str] = None                 # e.g. "CWE-89"
    owasp: Optional[str] = None               # e.g. "A03:2021"
    tainted_input: bool = False               # does data flow from an untrusted source?
    reachable_from_entrypoint: bool = False   # is this code reachable from a route/main/etc?
    detector_confidence: float = 0.8          # confidence the PATTERN itself is a true positive
    evidence: dict = field(default_factory=dict)  # arbitrary structured evidence for reasoning/ML

    # --- filled in by LATER pipeline stages only ---
    severity: Optional[Severity] = None            # set by severity_model.py
    severity_confidence: Optional[float] = None     # set by severity_model.py
    root_cause: Optional[str] = None                 # set by reasoning_engine.py
    impact: Optional[str] = None                     # set by reasoning_engine.py
    explanation: Optional[str] = None                # set by reasoning_engine.py
    recommendation: Optional[str] = None              # set by recommendation_engine.py
    fix_code: Optional[str] = None                    # set by recommendation_engine.py
    estimated_fix_minutes: Optional[int] = None       # set by recommendation_engine.py
    priority_score: Optional[float] = None            # set by recommendation_engine.py

    def to_dict(self) -> dict:
        d = {
            "id": self.id,
            "rule_id": self.rule_id,
            "category": self.category.value,
            "title": self.title,
            "file": self.location.file_path,
            "line_start": self.location.line_start,
            "line_end": self.location.line_end,
            "snippet": self.location.snippet,
            "language": self.language,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "tainted_input": self.tainted_input,
            "reachable_from_entrypoint": self.reachable_from_entrypoint,
            "detector_confidence": self.detector_confidence,
            "evidence": self.evidence,
            "severity": self.severity.value if self.severity else None,
            "severity_confidence": self.severity_confidence,
            "root_cause": self.root_cause,
            "impact": self.impact,
            "explanation": self.explanation,
            "recommendation": self.recommendation,
            "fix_code": self.fix_code,
            "estimated_fix_minutes": self.estimated_fix_minutes,
            "priority_score": self.priority_score,
        }
        return d
