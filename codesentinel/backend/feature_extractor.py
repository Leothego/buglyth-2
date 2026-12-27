"""Compatibility wrapper for feature extraction."""

from .app.pipeline.feature_extractor import FileFeatures, extract_features

__all__ = ["FileFeatures", "extract_features"]
