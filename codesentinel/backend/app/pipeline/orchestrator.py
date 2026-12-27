"""
The Orchestrator wires every stage of the pipeline together, in order:

Code -> Language Detection -> Parser (AST) -> Engineering Features ->
Pattern Detection -> Security / Performance / Concurrency / Memory /
Resource-Leak / Auth / Networking / API-Misuse / Crypto / Dangerous-Function
detectors -> Structured Findings -> ML Severity Model -> Reasoning Engine ->
Recommendation Engine -> Final Report.

This is the ONLY module that decides ordering. Every stage above is a pure
function over (ParsedFile, FileFeatures) -> list[Finding] or Finding ->
Finding, which keeps the system testable and lets you add a new detector
by writing one function and registering it in `DETECTORS` below.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from . import language_detector
from .detectors import (
    api_misuse,
    auth,
    concurrency,
    crypto,
    dangerous_functions,
    memory,
    networking,
    patterns,
    performance,
    resource_leaks,
    security,
)
from .detectors.base import DetectorContext, looks_like_entrypoint, reset_id_counters
from .feature_extractor import FileFeatures, extract_features
from .findings import Finding, Severity
from .ml.severity_model import get_severity_model
from .parser_engine import ParsedFile, parse_file
from .reasoning_engine import explain
from .recommendation_engine import recommend

# Registration point for every detector stage (steps 5-15 in the spec).
DETECTORS = [
    patterns,             # step 5  - generic patterns
    security,             # step 6  - vulnerabilities
    performance,          # step 7  - performance issues
    resource_leaks,       # step 8  - resource leaks
    auth,                 # step 9  - authentication issues
    networking,            # step 10 - networking issues
    api_misuse,            # step 11 - API misuse
    concurrency,            # step 12 - concurrency issues
    memory,                  # step 13 - memory issues
    crypto,                   # step 14 - cryptography mistakes
    dangerous_functions,       # step 15 - dangerous functions
]

_SEVERITY_HEALTH_PENALTY = {
    Severity.CRITICAL: 12,
    Severity.HIGH: 6,
    Severity.MEDIUM: 2.5,
    Severity.LOW: 0.8,
    Severity.INFO: 0.2,
}


@dataclass
class FileReport:
    path: str
    language: str
    features: FileFeatures
    findings: list[Finding]
    parse_error: str | None


@dataclass
class RepositoryReport:
    root: str
    language_summary: dict[str, int]
    files: list[FileReport]
    findings: list[Finding] = field(default_factory=list)
    health_score: float = 100.0
    total_files_analyzed: int = 0
    total_loc: int = 0
    analysis_seconds: float = 0.0
    severity_counts: dict[str, int] = field(default_factory=dict)
    category_counts: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        findings_list = [f.to_dict() for f in sorted(self.findings, key=lambda f: -(f.priority_score or 0))]
        health_score = round(self.health_score, 1)
        return {
            "root": self.root,
            "language_summary": self.language_summary,
            "total_files_analyzed": self.total_files_analyzed,
            "total_loc": self.total_loc,
            "analysis_seconds": round(self.analysis_seconds, 3),
            "health_score": health_score,
            "healthScore": health_score,
            "severity_counts": self.severity_counts,
            "category_counts": self.category_counts,
            "findings": findings_list,
            "issues": findings_list,
        }


def analyze_file(path: str, language: str) -> tuple[ParsedFile, FileFeatures, list[Finding]]:
    """Runs stages 2 through 15 for a single file."""
    pf: ParsedFile = parse_file(path, language)              # steps 2 & 3
    features = extract_features(pf)                           # step 4
    ctx = DetectorContext(pf=pf, features=features, is_entrypoint_file=looks_like_entrypoint(path))

    findings: list[Finding] = []
    for detector_module in DETECTORS:                          # steps 5-15
        findings.extend(detector_module.detect(ctx))            # step 16: structured findings

    return pf, features, findings


def score_and_explain(findings: list[Finding], features_by_file: dict[str, FileFeatures]) -> None:
    """Runs the ML severity stage, then reasoning, then recommendations —
    strictly AFTER all structural findings exist, per the pipeline contract."""
    model = get_severity_model()
    for finding in findings:
        feats = features_by_file[finding.location.file_path]
        prediction = model.predict(finding, feats)
        finding.severity = prediction.severity
        finding.severity_confidence = round(prediction.confidence, 3)
        explain(finding)
        recommend(finding)


def compute_health_score(findings: list[Finding], total_loc: int) -> float:
    if total_loc == 0:
        return 100.0
    penalty = 0.0
    for f in findings:
        if f.severity:
            penalty += _SEVERITY_HEALTH_PENALTY.get(f.severity, 1.0)
    # normalize penalty against codebase size so a huge repo isn't unfairly punished
    # for having proportionally the same number of issues as a small one.
    normalized_penalty = penalty / max(1.0, total_loc / 500.0)
    return max(0.0, 100.0 - normalized_penalty)


def analyze_repository(root: str) -> RepositoryReport:
    start = time.time()
    reset_id_counters()

    detected = language_detector.walk_repository(root)               # step 1
    language_summary = language_detector.summarize_languages(detected)

    file_reports: list[FileReport] = []
    all_findings: list[Finding] = []
    features_by_file: dict[str, FileFeatures] = {}
    total_loc = 0

    for path, lang in detected.items():
        pf, features, findings = analyze_file(path, lang)
        features_by_file[path] = features
        total_loc += features.loc
        file_reports.append(FileReport(path=path, language=lang, features=features, findings=findings, parse_error=pf.parse_error))
        all_findings.extend(findings)

    score_and_explain(all_findings, features_by_file)

    severity_counts: dict[str, int] = {}
    category_counts: dict[str, int] = {}
    for f in all_findings:
        if f.severity:
            severity_counts[f.severity.value] = severity_counts.get(f.severity.value, 0) + 1
        category_counts[f.category.value] = category_counts.get(f.category.value, 0) + 1

    report = RepositoryReport(
        root=root,
        language_summary=language_summary,
        files=file_reports,
        findings=all_findings,
        total_files_analyzed=len(detected),
        total_loc=total_loc,
        severity_counts=severity_counts,
        category_counts=category_counts,
    )
    report.health_score = compute_health_score(all_findings, total_loc)
    report.analysis_seconds = time.time() - start
    return report
