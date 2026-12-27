"""Compatibility wrapper for the severity model."""

from .app.pipeline.ml.severity_model import SeverityModel, SeverityPrediction, get_severity_model

__all__ = ["SeverityModel", "SeverityPrediction", "get_severity_model"]
