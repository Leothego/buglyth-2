"""Compatibility wrapper for the backend orchestrator."""

from .app.pipeline.orchestrator import (
    DETECTORS,
    FileReport,
    RepositoryReport,
    analyze_file,
    analyze_repository,
    compute_health_score,
    score_and_explain,
)

__all__ = [
    "DETECTORS",
    "FileReport",
    "RepositoryReport",
    "analyze_file",
    "analyze_repository",
    "compute_health_score",
    "score_and_explain",
]
