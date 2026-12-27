import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from codesentinel.backend.orchestrator import analyze_repository


def test_root_backend_orchestrator_runs_on_demo_repo() -> None:
    demo_repo = Path(__file__).resolve().parents[1] / "samples" / "demo_repo"

    report = analyze_repository(str(demo_repo))

    assert report.total_files_analyzed >= 1
    assert report.total_loc > 0
    assert report.health_score < 100
    assert report.findings
