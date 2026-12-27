"""Step 12 — concurrency issue detection (races, blocking calls in async code, thread hygiene)."""
from __future__ import annotations

import ast

from ..findings import Category, Finding
from .base import DetectorContext, call_name, make_finding, python_ast_nodes

_BLOCKING_IN_ASYNC = {"time.sleep", "requests.get", "requests.post", "requests.put", "requests.delete"}


def detect(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    if ctx.pf.language != "python" or not ctx.pf.ast_available:
        return findings

    uses_threading = "threading" in ctx.pf.imports
    global_names_in_file = set()

    for node in python_ast_nodes(ctx):
        # 1) blocking calls inside async functions freeze the whole event loop
        if isinstance(node, ast.Call):
            name = call_name(node)
            if name in _BLOCKING_IN_ASYNC:
                is_in_async = False
                cur = node
                while cur is not None:
                    if isinstance(cur, ast.AsyncFunctionDef):
                        is_in_async = True
                        break
                    cur = getattr(cur, "parent", None)
                if is_in_async:
                    findings.append(make_finding(
                        ctx, "CONC", "blocking-call-in-async-function", Category.CONCURRENCY,
                        f"Blocking call {name}() inside an async function stalls the entire event loop",
                        node.lineno, cwe="CWE-667", detector_confidence=0.75,
                        evidence={"call": name},
                    ))

            # 2) Thread started without ever being joined (best-effort: no .join() text anywhere in file)
            if name == "threading.Thread" or name.endswith("Thread"):
                if ".join(" not in ctx.pf.source:
                    findings.append(make_finding(
                        ctx, "CONC", "thread-not-joined", Category.CONCURRENCY,
                        "Thread is created but no .join() call was found in this file, risking orphaned threads",
                        node.lineno, cwe="CWE-667", detector_confidence=0.4,
                    ))

        # 3) global mutated inside a function while threading is used and no Lock appears nearby
        if isinstance(node, ast.Global):
            global_names_in_file.update(node.names)
            if uses_threading and "Lock(" not in ctx.pf.source and "RLock(" not in ctx.pf.source:
                findings.append(make_finding(
                    ctx, "CONC", "unsynchronized-shared-state", Category.CONCURRENCY,
                    f"Global state ({', '.join(node.names)}) is mutated in a threaded program without any Lock found in this file",
                    node.lineno, cwe="CWE-362", detector_confidence=0.5,
                    evidence={"globals": list(node.names)},
                ))

    return findings
