from __future__ import annotations

import hashlib
import re
import sys
import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel

from .pipeline import language_detector

PACKAGE_ROOT = Path(__file__).resolve().parents[3]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

try:
    from ..orchestrator import analyze_repository
except ImportError:
    from codesentinel.backend.orchestrator import analyze_repository

BACKEND_DIR = Path(__file__).resolve().parents[1]
WORKSPACE_ROOT = BACKEND_DIR.parents[1]
FRONTEND_FILE = WORKSPACE_ROOT / "audit-frontend.html"

LANG_TO_EXT = {
    "python": ".py",
    "py": ".py",
    "javascript": ".js",
    "js": ".js",
    "typescript": ".ts",
    "ts": ".ts",
    "java": ".java",
    "go": ".go",
    "c": ".c",
    "cpp": ".cpp",
    "c++": ".cpp",
    "csharp": ".cs",
    "cs": ".cs",
    "rust": ".rs",
    "rb": ".rb",
    "php": ".php",
    "shell": ".sh",
    "bash": ".sh",
}

# Very small content-based fallback used ONLY when the client didn't send a
# recognized `language` value. This is intentionally conservative — its job
# is to rescue the common case (a client that forgot the field, or sent
# something like "Python 3" instead of "python"), not to be a full language
# classifier. If nothing matches, we now fail loudly instead of silently
# writing a `.txt` file that `language_detector` can never recognize, which
# previously caused the snippet to be skipped entirely and reported as
# "no issues found."
_CONTENT_SNIFF_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("python", re.compile(r"^\s*(import|from)\s+\w+|:\s*$|def\s+\w+\s*\(|^\s*#!.*python", re.MULTILINE)),
    ("javascript", re.compile(r"\bconst\s+\w+\s*=|\blet\s+\w+\s*=|=>|\brequire\(|\bfunction\s*\(")),
    ("typescript", re.compile(r":\s*(string|number|boolean)\b|\binterface\s+\w+")),
    # Java and C/C++ share syntax (braces, semicolons, `new`, pointer-free
    # allocation), so Java is checked first with its more specific markers,
    # then C/C++ with a broader net, then a last-resort "curly-brace
    # imperative" fallback below handles snippets with none of these markers.
    (
        "java",
        re.compile(
            r"\bpublic\s+(class|static|void|final)\b|\bSystem\.out\.println\b"
            r"|\bimport\s+java\.|\bnew\s+\w+(\.\w+)*\s*\(|\bprivate\s+\w+\s+\w+\s*;"
            r"|\bthrows\s+\w+Exception\b"
        ),
    ),
    (
        "cpp",
        re.compile(
            r"#include\s*[<\"]|\bstd::|\bnew\s+\w+\s*\[|\bint\s+main\s*\(|\bdelete(\[\])?\s+\w+"
            r"|\bcout\s*<<|\bcin\s*>>|::\s*\w+\s*\("
        ),
    ),
    ("c", re.compile(r"#include\s*<\w+\.h>|\bmalloc\s*\(|\bfree\s*\(|\bprintf\s*\(")),
    ("go", re.compile(r"^\s*package\s+\w+|\bfunc\s+\w+\s*\(", re.MULTILINE)),
    ("csharp", re.compile(r"\busing\s+System\b|\bnamespace\s+\w+")),
    ("rust", re.compile(r"\bfn\s+\w+\s*\(|\blet\s+mut\b")),
    ("ruby", re.compile(r"\bdef\s+\w+\b.*\bend\b|\brequire\s+['\"]", re.DOTALL)),
    ("php", re.compile(r"<\?php")),
    ("shell", re.compile(r"^#!.*\b(bash|sh)\b", re.MULTILINE)),
    # Last resort: brace-delimited, semicolon-terminated code with no other
    # markers (e.g. a bare method body with no imports, no `main`, no `std::`)
    # is far more likely to be Java/C-family than anything else we detect.
    ("java", re.compile(r"^\s*\w[\w<>\[\],\s]*\s+\w+\s*=\s*new\s+\w+", re.MULTILINE)),
]


def _resolve_snippet_language(declared_language: str, snippet: str) -> str | None:
    """Best-effort resolution of a snippet's language. Returns None (never a
    silent '.txt' fallback) if nothing can be determined."""
    declared = declared_language.strip().lower()
    if declared in LANG_TO_EXT:
        return declared
    for lang, pattern in _CONTENT_SNIFF_PATTERNS:
        if pattern.search(snippet):
            return lang
    return None

app = FastAPI(title="Buglyth API", version="0.1.0")

USERS: dict[str, dict[str, str]] = {}
ACTIVE_SESSION: str | None = None


class AnalyzeRequest(BaseModel):
    path: str | None = None
    snippet: str | None = None
    language: str | None = None
    max_findings: int = 25


class AuthRequest(BaseModel):
    email: str
    password: str


def _hash_password(raw_password: str) -> str:
    return hashlib.sha256(raw_password.encode("utf-8")).hexdigest()


def _normalize_email(email: str) -> str:
    return email.strip().lower()


@app.post("/api/signup", status_code=status.HTTP_201_CREATED)
def signup(request: AuthRequest) -> dict:
    email = _normalize_email(request.email)
    password = request.password.strip()
    if not email or not password:
        raise HTTPException(status_code=400, detail="Email and password are required")
    if "@" not in email:
        raise HTTPException(status_code=400, detail="A valid email address is required")
    if email in USERS:
        raise HTTPException(status_code=409, detail="User already exists")

    user_name = email.split("@", 1)[0] or "user"
    user = {
        "email": email,
        "name": user_name,
        "password_hash": _hash_password(password),
    }
    USERS[email] = user
    return {"user": {"email": user["email"], "name": user["name"]}}


@app.post("/api/login")
def login(request: AuthRequest) -> dict:
    email = _normalize_email(request.email)
    password = request.password.strip()
    if not email or not password:
        raise HTTPException(status_code=400, detail="Email and password are required")

    user = USERS.get(email)
    if user is None or user["password_hash"] != _hash_password(password):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    global ACTIVE_SESSION
    ACTIVE_SESSION = email
    return {"user": {"email": user["email"], "name": user["name"]}}


@app.post("/api/logout")
def logout() -> dict:
    global ACTIVE_SESSION
    ACTIVE_SESSION = None
    return {"success": True}


@app.get("/api/session")
def session() -> dict:
    if not ACTIVE_SESSION:
        raise HTTPException(status_code=401, detail="No active session")

    user = USERS.get(ACTIVE_SESSION)
    if user is None:
        raise HTTPException(status_code=401, detail="No active session")
    return {"user": {"email": user["email"], "name": user["name"]}}


@app.get("/", response_class=FileResponse)
def home() -> FileResponse:
    if not FRONTEND_FILE.exists():
        raise HTTPException(status_code=404, detail="Frontend file not found")
    return FileResponse(FRONTEND_FILE, media_type="text/html")


@app.post("/api/analyze")
def analyze_repo(request: AnalyzeRequest) -> dict:
    if request.snippet:
        snippet = request.snippet.strip()
        if not snippet:
            raise HTTPException(status_code=400, detail="Snippet text is required")

        resolved_language = _resolve_snippet_language(request.language or "", snippet)
        if resolved_language is None:
            raise HTTPException(
                status_code=422,
                detail=(
                    f"Could not determine the language of this snippet "
                    f"(received language={request.language!r}). "
                    f"Supported values: {sorted(set(LANG_TO_EXT.keys()))}. "
                    "Analysis was not run rather than silently skipping the file."
                ),
            )
        ext = LANG_TO_EXT.get(resolved_language, ".py" if resolved_language == "python" else ".txt")
        with tempfile.TemporaryDirectory() as tmpdir:
            snippet_path = Path(tmpdir) / f"snippet{ext}"
            snippet_path.write_text(snippet, encoding="utf-8")
            report = analyze_repository(str(tmpdir))
        if report.total_files_analyzed == 0:
            # Defensive: should be unreachable now, but never again silently
            # report success on zero analyzed files.
            raise HTTPException(
                status_code=500,
                detail=f"Snippet was written as language={resolved_language!r} but no files were recognized by language_detector.",
            )
        return report.to_dict()

    if not request.path:
        raise HTTPException(status_code=400, detail="A repository path or code snippet is required")

    requested_path = request.path.strip()
    path = Path(requested_path)
    if not path.is_absolute():
        path = (WORKSPACE_ROOT / requested_path).resolve()

    if not path.exists():
        raise HTTPException(status_code=404, detail=f"Path not found: {path}")
    if not path.is_dir():
        raise HTTPException(status_code=400, detail=f"Path is not a directory: {path}")

    report = analyze_repository(str(path))
    return report.to_dict()