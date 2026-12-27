"""Compatibility wrapper for the detector base helpers."""

from .app.pipeline.detectors.base import (
    DetectorContext,
    annotate_parents,
    call_name,
    compute_reachability,
    enclosing_function,
    has_ancestor,
    is_module_top_level,
    is_tainted_expr,
    looks_like_entrypoint,
    make_finding,
    module_level_executed_targets,
    next_id,
    python_ast_nodes,
    reset_id_counters,
)

__all__ = [
    "DetectorContext",
    "annotate_parents",
    "call_name",
    "compute_reachability",
    "enclosing_function",
    "has_ancestor",
    "is_module_top_level",
    "is_tainted_expr",
    "looks_like_entrypoint",
    "make_finding",
    "module_level_executed_targets",
    "next_id",
    "python_ast_nodes",
    "reset_id_counters",
]
