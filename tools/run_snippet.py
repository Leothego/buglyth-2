import sys
import tempfile
import json
from pathlib import Path

# Ensure workspace root is on sys.path so we can import the local package
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from codesentinel.backend.orchestrator import analyze_repository

LANG_EXT = {
    'python': '.py', 'py': '.py', 'javascript': '.js', 'js': '.js',
    'typescript': '.ts', 'ts': '.ts', 'java': '.java', 'go': '.go',
    'c': '.c', 'cpp': '.cpp', 'php': '.php'
}

if __name__ == '__main__':
    if len(sys.argv) < 3:
        print('Usage: run_snippet.py <language> <snippet_file>')
        sys.exit(2)
    lang = sys.argv[1]
    snippet_file = Path(sys.argv[2])
    snippet = snippet_file.read_text(encoding='utf-8')
    ext = LANG_EXT.get(lang, '.txt')
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / f'snippet{ext}'
        p.write_text(snippet, encoding='utf-8')
        report = analyze_repository(str(td))
        print(json.dumps(report.to_dict(), indent=2))
