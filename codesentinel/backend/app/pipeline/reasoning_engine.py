"""
Reasoning Engine — turns a structured Finding (+ its ML severity) into the
"why does this matter" narrative: root cause, impact, and a full sentence
explanation, in the voice of a senior engineer doing code review. This
stage never changes severity or discovers new issues — it explains facts
that earlier stages already established.
"""

from __future__ import annotations

from .findings import Finding

# rule_id -> (root_cause_template, impact_template)
# Templates use {var} placeholders resolved from finding.evidence / location.
_TEMPLATES: dict[str, tuple[str, str]] = {
    "sql-injection-string-build": (
        "user-controllable input is concatenated or interpolated directly into a SQL string instead of being passed as a bound parameter",
        "an attacker can alter the query's logic to bypass authentication, read or modify unrelated data, or in some database engines execute further commands",
    ),
    "os-command-injection": (
        "input reaches a shell-executing function without being sanitized or passed as an argument list",
        "an attacker who controls that input can run arbitrary operating system commands with the privileges of this process",
    ),
    "subprocess-shell-true": (
        "subprocess is invoked with shell=True, so shell metacharacters (;, |, &&, $()) in the arguments are interpreted by the shell",
        "if any argument is influenced by external input, an attacker can chain in arbitrary commands",
    ),
    "insecure-deserialization-pickle": (
        "pickle reconstructs arbitrary Python objects from the byte stream, including calls to __reduce__, during deserialization",
        "a malicious payload passed to this call can execute arbitrary code the moment it is deserialized",
    ),
    "yaml-load-unsafe": (
        "yaml.load() without SafeLoader can instantiate arbitrary Python objects from the YAML document",
        "a crafted YAML file can lead to arbitrary code execution when loaded",
    ),
    "hardcoded-secret": (
        "a credential is embedded directly in source code rather than loaded from environment variables or a secrets manager",
        "anyone with read access to the repository (including in version control history) can extract and reuse the credential",
    ),
    "dangerous-call-eval": (
        "eval() compiles and executes the given string as Python code at runtime",
        "if any part of that string is influenced by external input, it is equivalent to full remote code execution",
    ),
    "dangerous-call-exec": (
        "exec() compiles and executes the given string as Python statements at runtime",
        "if any part of that string is influenced by external input, it is equivalent to full remote code execution",
    ),
    "dangerous-dynamic-import": (
        "the module to import is resolved dynamically rather than being a static, auditable import",
        "static analysis and dependency scanners cannot see what code actually gets loaded, and attacker-controlled input could import unintended modules",
    ),
    "dangerous-marshal-loads": (
        "marshal.loads() deserializes Python's internal bytecode representation with no format validation",
        "a corrupted or malicious payload can crash the interpreter or, on some versions, lead to memory corruption",
    ),
    "weak-hash-algorithm": (
        "a cryptographically broken hash function is used where collision or preimage resistance matters",
        "an attacker can feasibly find collisions or reverse the hash, undermining integrity or password protection",
    ),
    "weak-random-for-security": (
        "the standard `random` module uses a non-cryptographic PRNG (Mersenne Twister) that is predictable from a handful of outputs",
        "an attacker who observes a few generated values may predict future ones, allowing session/token forgery",
    ),
    "weak-cipher-des": (
        "DES uses a 56-bit key, which is brute-forceable on modern hardware in hours",
        "encrypted data can be decrypted by an attacker with modest compute resources",
    ),
    "weak-cipher-mode-ecb": (
        "ECB mode encrypts identical plaintext blocks to identical ciphertext blocks, leaking structure",
        "patterns in the plaintext (e.g. repeated fields, image data) remain visible in the ciphertext",
    ),
    "plaintext-password-comparison": (
        "a password is compared with a standard equality operator instead of a constant-time comparison against a stored hash",
        "this is often paired with storing passwords in plaintext, and even when hashed, non-constant-time comparison can leak timing information",
    ),
    "jwt-verification-disabled": (
        "jwt.decode() is called with signature verification turned off",
        "any client can forge a token with arbitrary claims (including admin roles) and have it accepted as valid",
    ),
    "unprotected-admin-route": (
        "a route whose path suggests administrative/privileged functionality has no authentication decorator visible nearby",
        "any unauthenticated user who discovers the path may be able to reach privileged functionality",
    ),
    "tls-verification-disabled": (
        "the HTTP client explicitly disables TLS certificate verification",
        "a network-positioned attacker can intercept, read, and modify traffic via a man-in-the-middle attack",
    ),
    "http-request-no-timeout": (
        "no timeout is set on this outbound HTTP call",
        "a slow or unresponsive remote server can hang this request indefinitely, exhausting threads/connections under load",
    ),
    "insecure-ssl-context": (
        "an SSL context is created that skips certificate validation",
        "connections made with this context are vulnerable to interception and tampering",
    ),
    "raw-socket-no-timeout": (
        "a raw socket is opened without an explicit timeout configured",
        "a stalled peer can block this thread/process indefinitely",
    ),
    "mutable-default-argument": (
        "a list/dict/set literal is used as a default argument, which Python evaluates once at function definition time and shares across every call",
        "state from one call can silently leak into unrelated calls, causing hard-to-reproduce bugs",
    ),
    "bare-except": (
        "a bare 'except:' clause catches every exception, including ones that should propagate (KeyboardInterrupt, SystemExit)",
        "real bugs are silently caught and hidden, and the program becomes hard to interrupt or debug",
    ),
    "silent-exception-swallow": (
        "an exception is caught and the handler does nothing with it",
        "failures disappear silently, making production incidents very hard to diagnose",
    ),
    "equality-check-on-singleton": (
        "None/True/False are compared using == rather than identity comparison",
        "objects that override __eq__ can produce surprising, incorrect comparison results (usually harmless, occasionally a real bug)",
    ),
    "unclosed-resource": (
        "a file/socket handle is opened outside of a 'with' block and no matching .close() call was found in the same function",
        "under load or repeated calls, file descriptors are exhausted, eventually causing 'too many open files' failures",
    ),
    "unbounded-module-level-cache": (
        "a module-level collection is used cache-style (populated across calls) with no eviction, TTL, or size cap",
        "memory usage grows without bound over the process lifetime, eventually leading to OOM kills in long-running services",
    ),
    "unbounded-global-growth": (
        "a global collection is appended to inside a function with no observed size check",
        "in a long-running process this collection grows unboundedly, increasing memory pressure over time",
    ),
    "blocking-call-in-async-function": (
        "a synchronous, blocking call is made from inside an async function",
        "it blocks the entire event loop, stalling every other concurrent task/request while it runs",
    ),
    "thread-not-joined": (
        "a thread is started but this file contains no corresponding .join() call",
        "the program may exit or continue before the thread finishes, and unhandled thread exceptions can be silently lost",
    ),
    "unsynchronized-shared-state": (
        "global state is mutated from code that also uses threading, without any Lock guarding the mutation",
        "concurrent threads can interleave reads/writes and corrupt the shared state (a race condition)",
    ),
    "possible-n-plus-1-query": (
        "a database/query-like call executes once per loop iteration instead of being batched",
        "for N items this issues N (or N+1) round trips to the database, and latency scales linearly with data size",
    ),
    "string-concat-in-loop": (
        "a string is rebuilt with += on every loop iteration; strings are immutable, so each += copies the whole string so far",
        "building a string this way is O(n^2) in the number of iterations, becoming very slow for large inputs",
    ),
    "membership-test-on-list": (
        "'in' against a Python list is a linear scan (O(n)) rather than a hash lookup",
        "repeated membership checks inside a loop turn an O(n) algorithm into O(n^2)",
    ),
    "deeply-nested-loops": (
        "multiple loops are nested inside each other over what appears to be the same or related data",
        "runtime grows polynomially with input size, which can turn moderate inputs into multi-second or multi-minute operations",
    ),
    "long-function": (
        "the function has grown large enough to likely be handling multiple responsibilities",
        "long functions are harder to test, review, and safely modify, and tend to accumulate more bugs over time",
    ),
    "deep-nesting": (
        "control flow is nested many levels deep",
        "deeply nested code is hard to reason about and easy to introduce logic errors into during future edits",
    ),
    "high-cyclomatic-complexity": (
        "the file has a large number of independent execution paths (branches, loops, boolean operators)",
        "high complexity correlates strongly with defect density and makes thorough testing impractical",
    ),
    "unresolved-todo-marker": (
        "a TODO/FIXME/HACK marker was left in code that shipped",
        "unresolved markers often indicate known-incomplete or known-broken behavior that ships silently",
    ),
}

_DEFAULT_TEMPLATE = (
    "the pattern matched by this rule indicates a deviation from the expected safe/robust implementation",
    "depending on how this code path is used, it can lead to incorrect behavior, security exposure, or degraded reliability",
)


def explain(finding: Finding) -> Finding:
    root_cause, impact = _TEMPLATES.get(finding.rule_id, _DEFAULT_TEMPLATE)
    finding.root_cause = root_cause.capitalize() + "."
    finding.impact = impact.capitalize() + "."

    loc = finding.location
    where = f"{loc.file_path}:{loc.line_start}" + (f"-{loc.line_end}" if loc.line_end != loc.line_start else "")
    severity_word = finding.severity.value if finding.severity else "unclassified"
    confidence_pct = round((finding.severity_confidence or finding.detector_confidence) * 100)

    finding.explanation = (
        f"{finding.title} in {where}. This happens because {root_cause}. "
        f"If left unaddressed, {impact}. "
        f"Severity: {severity_word} (confidence: {confidence_pct}%)."
    )
    return finding
