"""Step 10 — networking issue detection."""
from __future__ import annotations

import ast

from ..findings import Category, Finding
from .base import DetectorContext, call_name, make_finding, python_ast_nodes

_REQUESTS_METHODS = {"requests.get", "requests.post", "requests.put", "requests.delete", "requests.request", "requests.patch"}


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.pf.language != "python":
        return findings

    for node in python_ast_nodes(ctx):
        if not isinstance(node, ast.Call):
            continue
        name = call_name(node)

        if name in _REQUESTS_METHODS:
            kw_names = {kw.arg for kw in node.keywords if isinstance(kw, ast.keyword)}
            verify_false = any(
                kw.arg == "verify" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                for kw in node.keywords
            )
            if verify_false:
                findings.append(make_finding(
                    ctx, "NET", "tls-verification-disabled", Category.NETWORKING,
                    f"{name}() disables TLS certificate verification (verify=False), enabling MITM attacks",
                    node.lineno, cwe="CWE-295", detector_confidence=0.9,
                ))
            if "timeout" not in kw_names:
                findings.append(make_finding(
                    ctx, "NET", "http-request-no-timeout", Category.NETWORKING,
                    f"{name}() has no timeout, so a hung remote server can block this process indefinitely",
                    node.lineno, cwe="CWE-400", detector_confidence=0.6,
                ))

        elif name in ("ssl.wrap_socket", "ssl._create_unverified_context"):
            findings.append(make_finding(
                ctx, "NET", "insecure-ssl-context", Category.NETWORKING,
                f"{name}() creates an SSL context without proper certificate validation",
                node.lineno, cwe="CWE-295", detector_confidence=0.75,
            ))

        elif name in ("socket.socket",):
            findings.append(make_finding(
                ctx, "NET", "raw-socket-no-timeout", Category.NETWORKING,
                "Raw socket created; verify a timeout is set via settimeout() to avoid indefinite blocking",
                node.lineno, cwe="CWE-400", detector_confidence=0.35,
            ))

    return findings
