"""
Severity ML stage — runs strictly AFTER structured analysis.

Design contract (per project spec): the ML model CLASSIFIES severity of
findings that detectors already discovered. It never discovers issues on
its own and it is never asked to decide *whether* something is a bug —
only *how bad* a already-confirmed finding is, given structured evidence
the earlier pipeline stages produced (CWE class, taint, reachability,
detector confidence, and surrounding code complexity).

This ships with a bootstrap model: a RandomForestClassifier trained on a
synthetic-but-rule-grounded dataset (see `_synthetic_training_set`), so
the *shape* of the ML stage (feature vector -> probability distribution
over severities) is real and pluggable. In production this is where you'd
swap in a model trained on human-labeled historical findings (e.g. from
users triaging/dismissing findings) via `SeverityModel.fit(X, y)` — the
rest of the pipeline doesn't need to change.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from ..feature_extractor import FileFeatures
from ..findings import Finding, Severity

FEATURE_NAMES = [
    "cwe_risk_weight",
    "tainted_input",
    "reachable_from_entrypoint",
    "detector_confidence",
    "is_test_file",
    "file_complexity_norm",
    "file_nesting_norm",
    "category_risk_weight",
]

# Base risk weight per CWE class (0-1). Grounded in typical CVSS base-severity
# bands for these weakness classes; used as a *feature*, not the final answer.
CWE_RISK_WEIGHTS: dict[str, float] = {
    "CWE-89": 0.95,   # SQL injection
    "CWE-78": 0.95,   # OS command injection
    "CWE-502": 0.85,  # insecure deserialization
    "CWE-798": 0.8,   # hardcoded credentials
    "CWE-347": 0.85,  # improper signature verification (JWT)
    "CWE-295": 0.75,  # improper certificate validation
    "CWE-327": 0.6,   # broken crypto algorithm
    "CWE-330": 0.55,  # insufficiently random values
    "CWE-256": 0.6,   # plaintext password handling
    "CWE-306": 0.7,   # missing authentication
    "CWE-95": 0.85,   # eval/exec code injection
    "CWE-829": 0.4,   # untrusted dynamic import
    "CWE-772": 0.35,  # missing resource release
    "CWE-401": 0.3,   # memory leak
    "CWE-362": 0.55,  # race condition
    "CWE-667": 0.4,   # improper locking / blocking
    "CWE-400": 0.35,  # uncontrolled resource consumption
    "CWE-665": 0.3,   # improper initialization (mutable default arg)
    "CWE-396": 0.25,  # bare except
    "CWE-390": 0.25,  # silent exception swallow
    "CWE-1049": 0.3,  # excessive query
    "CWE-1050": 0.2,  # excessive platform resource use (perf)
}

CATEGORY_RISK_WEIGHTS: dict[str, float] = {
    "security": 0.9,
    "auth": 0.8,
    "cryptography": 0.65,
    "dangerous_function": 0.7,
    "networking": 0.55,
    "concurrency": 0.5,
    "resource_leak": 0.4,
    "memory": 0.35,
    "api_misuse": 0.3,
    "performance": 0.3,
    "code_quality": 0.15,
}

_SEVERITY_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


def _label_from_score(score: float) -> Severity:
    if score >= 0.82:
        return Severity.CRITICAL
    if score >= 0.62:
        return Severity.HIGH
    if score >= 0.38:
        return Severity.MEDIUM
    if score >= 0.18:
        return Severity.LOW
    return Severity.INFO


def _synthetic_training_set(n: int = 4000, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    """Generate a bootstrap training set. Labels come from a transparent scoring
    rule so the model learns a smooth, monotonic version of that rule (and can
    later be retrained on real human-labeled outcomes with the same feature
    contract)."""
    rng = random.Random(seed)
    X = []
    y = []
    for _ in range(n):
        cwe_w = rng.choice(list(CWE_RISK_WEIGHTS.values()) + [0.1, 0.2])
        cat_w = rng.choice(list(CATEGORY_RISK_WEIGHTS.values()))
        tainted = rng.random() < 0.35
        reachable = rng.random() < 0.5
        det_conf = rng.uniform(0.2, 0.95)
        is_test = rng.random() < 0.1
        complexity_norm = rng.uniform(0, 1)
        nesting_norm = rng.uniform(0, 1)

        score = (
            0.45 * cwe_w
            + 0.20 * cat_w
            + 0.15 * (1.0 if tainted else 0.0)
            + 0.10 * (1.0 if reachable else 0.0)
            + 0.10 * det_conf
        )
        score += 0.05 * complexity_norm + 0.05 * nesting_norm
        if is_test:
            score *= 0.35  # bugs in test files matter far less
        score += rng.uniform(-0.05, 0.05)  # label noise so the forest doesn't just memorize the formula
        score = max(0.0, min(1.0, score))

        X.append([cwe_w, float(tainted), float(reachable), det_conf, float(is_test), complexity_norm, nesting_norm, cat_w])
        y.append(_label_from_score(score).value)

    return np.array(X), np.array(y)


@dataclass
class SeverityPrediction:
    severity: Severity
    confidence: float
    class_probabilities: dict[str, float]


class SeverityModel:
    def __init__(self) -> None:
        self._clf = RandomForestClassifier(
            n_estimators=150, max_depth=8, random_state=42, class_weight="balanced"
        )
        self._fitted = False

    def fit(self, X: np.ndarray, y: np.ndarray) -> None:
        self._clf.fit(X, y)
        self._fitted = True

    def bootstrap_train(self) -> None:
        X, y = _synthetic_training_set()
        self.fit(X, y)

    def _ensure_trained(self) -> None:
        if not self._fitted:
            self.bootstrap_train()

    def _feature_vector(self, finding: Finding, features: FileFeatures) -> list[float]:
        cwe_w = CWE_RISK_WEIGHTS.get(finding.cwe or "", 0.35)
        cat_w = CATEGORY_RISK_WEIGHTS.get(finding.category.value, 0.3)
        complexity_norm = min(1.0, features.cyclomatic_complexity_estimate / 60.0)
        nesting_norm = min(1.0, features.max_nesting_depth / 10.0)
        return [
            cwe_w,
            float(finding.tainted_input),
            float(finding.reachable_from_entrypoint),
            finding.detector_confidence,
            float(features.has_tests),
            complexity_norm,
            nesting_norm,
            cat_w,
        ]

    def predict(self, finding: Finding, features: FileFeatures) -> SeverityPrediction:
        self._ensure_trained()
        x = np.array([self._feature_vector(finding, features)])
        proba = self._clf.predict_proba(x)[0]
        classes = list(self._clf.classes_)
        probs = {c: float(p) for c, p in zip(classes, proba)}
        best_class = classes[int(np.argmax(proba))]
        return SeverityPrediction(
            severity=Severity(best_class),
            confidence=float(max(proba)),
            class_probabilities=probs,
        )


_singleton: SeverityModel | None = None


def get_severity_model() -> SeverityModel:
    global _singleton
    if _singleton is None:
        _singleton = SeverityModel()
        _singleton.bootstrap_train()
    return _singleton
