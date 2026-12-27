"""
Recommendation Engine — the final pipeline stage. For each finding (which
already has a severity from the ML stage and an explanation from the
reasoning engine) this produces: what to do about it, an optional code
example, an estimated fix time, and a priority score used to sort the
final action plan.
"""

from __future__ import annotations

from .findings import Finding, Severity

# rule_id -> (recommendation_text, fix_code_example_or_None, estimated_minutes)
_FIX_TEMPLATES: dict[str, tuple[str, str | None, int]] = {
    "sql-injection-string-build": (
        "Use parameterized queries / prepared statements instead of building SQL with string formatting.",
        'cursor.execute("SELECT * FROM users WHERE username = %s", (username,))',
        10,
    ),
    "os-command-injection": (
        "Avoid the shell entirely: call the program with an argument list, never a shell string built from input.",
        'subprocess.run(["ping", "-c", "1", host], shell=False, check=True)',
        15,
    ),
    "subprocess-shell-true": (
        "Pass the command as a list and drop shell=True. If you truly need shell features, strictly allow-list the input first.",
        'subprocess.run(["git", "log", "--oneline"], shell=False)',
        10,
    ),
    "insecure-deserialization-pickle": (
        "Use a safe serialization format (json) for anything that isn't fully trusted, or sign/verify pickled payloads (e.g. HMAC) before loading.",
        "data = json.loads(payload)  # instead of pickle.loads(payload)",
        20,
    ),
    "yaml-load-unsafe": (
        "Use yaml.safe_load(), which never constructs arbitrary Python objects.",
        "data = yaml.safe_load(payload)",
        5,
    ),
    "hardcoded-secret": (
        "Move the secret to an environment variable or a secrets manager, then rotate the leaked credential.",
        'api_key = os.environ["API_KEY"]',
        15,
    ),
    "dangerous-call-eval": (
        "Replace eval() with a safe, explicit alternative: ast.literal_eval() for literals, or a small explicit dispatch table for logic.",
        "value = ast.literal_eval(user_input)  # only parses literals, never executes code",
        20,
    ),
    "dangerous-call-exec": (
        "Remove dynamic code execution; express the logic explicitly, or use a restricted, purpose-built interpreter if truly required.",
        None,
        30,
    ),
    "dangerous-dynamic-import": (
        "Prefer static imports. If dynamic loading is required, validate the module name against an explicit allow-list first.",
        'ALLOWED = {"plugin_a", "plugin_b"}\nif name in ALLOWED: mod = importlib.import_module(name)',
        15,
    ),
    "dangerous-marshal-loads": (
        "Use json or a schema-validated format instead of marshal for anything not fully trusted and version-locked.",
        None,
        20,
    ),
    "weak-hash-algorithm": (
        "Use SHA-256 or better for integrity checks, and a dedicated password hash (bcrypt/scrypt/argon2) for passwords.",
        "digest = hashlib.sha256(data).hexdigest()",
        10,
    ),
    "weak-random-for-security": (
        "Use the `secrets` module for anything security-sensitive (tokens, keys, OTPs).",
        "token = secrets.token_urlsafe(32)",
        5,
    ),
    "weak-cipher-des": (
        "Replace DES with AES-256 in GCM mode.",
        "cipher = AES.new(key, AES.MODE_GCM)",
        30,
    ),
    "weak-cipher-mode-ecb": (
        "Switch to AES-GCM (authenticated encryption) with a fresh random nonce per message.",
        "cipher = AES.new(key, AES.MODE_GCM)  # never ECB",
        30,
    ),
    "plaintext-password-comparison": (
        "Store only a salted hash (bcrypt/argon2) and use its built-in constant-time verify function.",
        "bcrypt.checkpw(password.encode(), stored_hash)",
        20,
    ),
    "jwt-verification-disabled": (
        "Always verify the signature; only skip verification in tests, never in code paths that can run in production.",
        'jwt.decode(token, key, algorithms=["HS256"])  # verify defaults to True',
        10,
    ),
    "unprotected-admin-route": (
        "Add the project's auth/permission decorator to this route and add a regression test asserting 401/403 for anonymous access.",
        None,
        15,
    ),
    "tls-verification-disabled": (
        "Remove verify=False. If a custom CA is needed, pass verify='/path/to/ca-bundle.pem' instead of disabling verification.",
        'requests.get(url, verify="/etc/ssl/certs/company-ca.pem")',
        10,
    ),
    "http-request-no-timeout": (
        "Always set an explicit timeout on outbound requests.",
        "requests.get(url, timeout=5)",
        5,
    ),
    "insecure-ssl-context": (
        "Use the default ssl.create_default_context(), which validates certificates against the system trust store.",
        "context = ssl.create_default_context()",
        10,
    ),
    "raw-socket-no-timeout": (
        "Call settimeout() right after creating the socket.",
        "s.settimeout(5.0)",
        5,
    ),
    "mutable-default-argument": (
        "Default to None and create the mutable object inside the function body.",
        "def f(items=None):\n    items = items if items is not None else []",
        5,
    ),
    "bare-except": (
        "Catch the specific exception types you expect to handle.",
        "except (ValueError, KeyError) as e:",
        10,
    ),
    "silent-exception-swallow": (
        "At minimum log the exception; re-raise unless you have a specific, intentional fallback.",
        "except Exception:\n    logger.exception(\"operation failed\")\n    raise",
        10,
    ),
    "equality-check-on-singleton": (
        "Use 'is' for identity comparison against None/True/False.",
        "if value is None:",
        2,
    ),
    "unclosed-resource": (
        "Open the resource with a 'with' block so it is always closed, even on exceptions.",
        "with open(path) as f:\n    data = f.read()",
        5,
    ),
    "unbounded-module-level-cache": (
        "Use functools.lru_cache(maxsize=...) or a TTL/size-bounded cache (e.g. cachetools.TTLCache) instead of a raw growing dict/list.",
        "from cachetools import TTLCache\ncache = TTLCache(maxsize=1000, ttl=300)",
        20,
    ),
    "unbounded-global-growth": (
        "Cap the collection's size (evict oldest entries) or move it to a bounded cache structure.",
        None,
        20,
    ),
    "blocking-call-in-async-function": (
        "Use the async equivalent (e.g. asyncio.sleep, an async HTTP client like httpx.AsyncClient) or run the blocking call in a thread executor.",
        "await asyncio.sleep(1)  # instead of time.sleep(1)",
        15,
    ),
    "thread-not-joined": (
        "Call .join() on the thread (or use a thread pool / concurrent.futures) so the program waits for and can observe failures from it.",
        "t.start()\n...\nt.join()",
        10,
    ),
    "unsynchronized-shared-state": (
        "Guard reads/writes to shared state with a threading.Lock, or better, avoid shared mutable state (use a queue).",
        "with lock:\n    shared_state.append(item)",
        20,
    ),
    "possible-n-plus-1-query": (
        "Batch the query outside the loop (e.g. a single WHERE id IN (...) or an ORM prefetch/select_related).",
        None,
        30,
    ),
    "string-concat-in-loop": (
        "Accumulate pieces in a list and join once at the end.",
        'parts = []\nfor x in items:\n    parts.append(str(x))\nresult = "".join(parts)',
        10,
    ),
    "membership-test-on-list": (
        "Convert the list to a set (or build it as a set) before the loop.",
        "allowed = set(allowed_list)\nif x in allowed: ...",
        5,
    ),
    "deeply-nested-loops": (
        "Look for an algorithmic improvement (indexing, hashing, precomputation) that avoids the nested scan, or profile to confirm this is actually a hot path first.",
        None,
        45,
    ),
    "long-function": (
        "Extract cohesive chunks into named helper functions.",
        None,
        30,
    ),
    "deep-nesting": (
        "Use early returns / guard clauses to flatten the nesting.",
        None,
        20,
    ),
    "high-cyclomatic-complexity": (
        "Split the file/function along its distinct responsibilities and add unit tests for each branch before refactoring.",
        None,
        60,
    ),
    "unresolved-todo-marker": (
        "Resolve the TODO before shipping, or file a tracked issue and reference the ticket number in the comment.",
        None,
        10,
    ),
}

_DEFAULT_FIX = ("Review this pattern against your team's engineering standards and adjust as needed.", None, 15)

_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 1.0,
    Severity.HIGH: 0.75,
    Severity.MEDIUM: 0.5,
    Severity.LOW: 0.25,
    Severity.INFO: 0.1,
}


def recommend(finding: Finding) -> Finding:
    rec_text, fix_code, minutes = _FIX_TEMPLATES.get(finding.rule_id, _DEFAULT_FIX)
    finding.recommendation = rec_text
    finding.fix_code = fix_code
    finding.estimated_fix_minutes = minutes

    severity_weight = _SEVERITY_WEIGHT.get(finding.severity, 0.4) if finding.severity else 0.4
    confidence = finding.severity_confidence if finding.severity_confidence is not None else finding.detector_confidence
    reachability_bonus = 0.1 if finding.reachable_from_entrypoint else 0.0
    taint_bonus = 0.1 if finding.tainted_input else 0.0

    # priority rewards severity and confidence, and lightly rewards low-effort fixes
    # (quick wins bubble up among findings of similar severity).
    effort_penalty = min(0.15, (minutes or 15) / 400.0)
    priority = (0.6 * severity_weight) + (0.2 * confidence) + reachability_bonus + taint_bonus - effort_penalty
    finding.priority_score = round(max(0.0, min(1.0, priority)), 3)
    return finding
