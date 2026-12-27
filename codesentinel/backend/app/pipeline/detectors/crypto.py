"""Step 14 — cryptography mistake detection."""
from __future__ import annotations

import ast
import re

from ..findings import Category, Finding
from .base import DetectorContext, call_name, make_finding, python_ast_nodes

_WEAK_HASHES = {"hashlib.md5": "MD5", "hashlib.sha1": "SHA1", "md5": "MD5", "sha1": "SHA1"}
_SECURITY_NAME_HINT = re.compile(r"(?i)(token|secret|password|salt|nonce|session[_-]?id|api[_-]?key)")


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.pf.language != "python":
        return findings

    for node in python_ast_nodes(ctx):
        if isinstance(node, ast.Call):
            name = call_name(node)
            if name in _WEAK_HASHES:
                findings.append(make_finding(
                    ctx, "CRY", "weak-hash-algorithm", Category.CRYPTOGRAPHY,
                    f"{_WEAK_HASHES[name]} is cryptographically broken and unsuitable for security use",
                    node.lineno, cwe="CWE-327", detector_confidence=0.75,
                    evidence={"algorithm": _WEAK_HASHES[name]},
                ))
            elif name in ("random.random", "random.randint", "random.choice", "random.randrange"):
                # only flag when assigned to a security-sounding variable name on the same line
                line = ctx.pf.lines[node.lineno - 1] if node.lineno - 1 < len(ctx.pf.lines) else ""
                if _SECURITY_NAME_HINT.search(line):
                    findings.append(make_finding(
                        ctx, "CRY", "weak-random-for-security", Category.CRYPTOGRAPHY,
                        f"{name}() is not cryptographically secure but is used for a security-sensitive value",
                        node.lineno, cwe="CWE-330", detector_confidence=0.6,
                        evidence={"line_text": line.strip()[:200]},
                    ))
            elif name in ("Crypto.Cipher.DES.new", "DES.new"):
                findings.append(make_finding(
                    ctx, "CRY", "weak-cipher-des", Category.CRYPTOGRAPHY,
                    "DES is a broken cipher (56-bit key); use AES-256-GCM instead",
                    node.lineno, cwe="CWE-327", detector_confidence=0.8,
                ))

        if isinstance(node, ast.Attribute) and node.attr == "ECB":
            findings.append(make_finding(
                ctx, "CRY", "weak-cipher-mode-ecb", Category.CRYPTOGRAPHY,
                "AES/ECB mode leaks structural patterns in plaintext; use GCM or CBC with a random IV",
                node.lineno, cwe="CWE-327", detector_confidence=0.75,
            ))

    return findings
