from __future__ import annotations

import json
import time
from pathlib import Path

import requests


BASE_URL = "http://127.0.0.1:8000/api/analyze"
ROOT = Path(__file__).parent

TASKS = [
    {"id": "BGL/01", "file": "BGL_01.py", "category": "security", "severity": "critical"},
    {"id": "BGL/02", "file": "BGL_02.py", "category": "auth", "severity": "high"},
    {"id": "BGL/03", "file": "BGL_03.py", "category": "cryptography", "severity": "high"},
    {"id": "BGL/04", "file": "BGL_04.py", "category": "dangerous_function", "severity": "critical"},
    {"id": "BGL/05", "file": "BGL_05.py", "category": "resource_leak", "severity": "medium"},
    {"id": "BGL/06", "file": "BGL_06.py", "category": "memory", "severity": "medium"},
    {"id": "BGL/07", "file": "BGL_07.py", "category": "concurrency", "severity": "high"},
    {"id": "BGL/08", "file": "BGL_08.py", "category": "networking", "severity": "high"},
    {"id": "BGL/09", "file": "BGL_09.py", "category": "api_misuse", "severity": "critical"},
    {"id": "BGL/10", "file": "BGL_10.py", "category": "performance", "severity": "low"},
]


def first_finding(data: dict, expected_category: str) -> dict:
    findings = data.get("findings", [])
    matching = [item for item in findings if item.get("category") == expected_category]
    return matching[0] if matching else (findings[0] if findings else {})


def main() -> None:
    results = []
    for task in TASKS:
        code = (ROOT / "benchmark_samples" / task["file"]).read_text(encoding="utf-8")
        started = time.perf_counter()
        try:
            response = requests.post(
                BASE_URL,
                json={"snippet": code, "language": "python"},
                timeout=30,
            )
            latency = round(time.perf_counter() - started, 3)
            response.raise_for_status()
            data = response.json()
            finding = first_finding(data, task["category"])
            actual_category = finding.get("category")
            actual_severity = finding.get("severity")
            status = "Passed" if (
                actual_category == task["category"]
                and actual_severity == task["severity"]
            ) else "Mismatch"
            error = None
            finding_count = len(data.get("findings", []))
        except Exception as exc:
            latency = round(time.perf_counter() - started, 3)
            actual_category = actual_severity = None
            status = "Error"
            error = str(exc)
            finding_count = 0

        result = {
            "task_id": task["id"],
            "expected_category": task["category"],
            "actual_category": actual_category,
            "expected_severity": task["severity"],
            "actual_severity": actual_severity,
            "status": status,
            "latency_s": latency,
            "finding_count": finding_count,
        }
        if error:
            result["error"] = error
        results.append(result)
        print(result)

    (ROOT / "benchmark_results.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    print("\nDone. See benchmark_results.json")


if __name__ == "__main__":
    main()