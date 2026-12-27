# CodeSentinel — AI Software Engineering Review Pipeline

This is the analysis **engine** at the core of the product described in
`What The Project Is.` — the part that reads a repository and produces a
senior-engineer-style review. It implements exactly the pipeline you specified:

```
Code
 → Language Detection
 → Parser (AST for Python / structural parse for other languages)
 → Engineering Feature Extraction
 → Pattern Detection
 → Security / Performance / Concurrency / Memory / Resource-Leak /
   Auth / Networking / API-Misuse / Crypto / Dangerous-Function detectors
 → Structured Findings
 → ML Severity Model   (classifies severity of findings — never discovers them)
 → Reasoning Engine     (explains what/why/impact in plain English)
 → Recommendation Engine (fix + code example + effort + priority score)
 → Final Report (JSON + human-readable, repo health score included)
```

The critical design rule from your spec is enforced structurally: **the ML
model only runs after every detector has already produced findings.** It
never decides *whether* something is a bug, only *how severe* an
already-discovered bug is — see `orchestrator.score_and_explain()`.

## Layout

```
backend/
  app/
    cli.py                        entrypoint: `python -m app.cli <path>`
    pipeline/
      language_detector.py        Stage 1
      parser_engine.py            Stages 2-3 (real `ast` for Python)
      feature_extractor.py        Stage 4
      findings.py                 the Finding data model shared by everything
      detectors/                  Stages 5-15, one file per category
        patterns.py auth.py security.py performance.py resource_leaks.py
        networking.py api_misuse.py concurrency.py memory.py crypto.py
        dangerous_functions.py
      ml/severity_model.py        ML severity classifier (RandomForest)
      reasoning_engine.py         root-cause / impact explanations
      recommendation_engine.py    fixes, code examples, effort, priority
      orchestrator.py             wires every stage together in order
  samples/demo_repo/              two intentionally-vulnerable files for testing
```

## Run it

```bash
cd backend
pip install -r requirements.txt
python -m app.cli samples/demo_repo                 # human-readable report
python -m app.cli samples/demo_repo --json --out report.json
```

Try it against your own repository by pointing the CLI at any local folder,
or a `git clone`d repo.

## What's real vs. what's a stub right now

- **Real:** Python parsing uses the actual `ast` module (not regex) — every
  Python detector walks a real syntax tree. The ML severity stage is a real,
  trained `RandomForestClassifier`, not an if/else disguised as ML.
- **Bootstrap, by design:** the severity model is trained on a synthetic-but
  rule-grounded dataset (`ml/severity_model.py:_synthetic_training_set`) so
  the feature→probability pipeline is real and pluggable. Swap in
  `SeverityModel.fit(X, y)` with real labeled outcomes (e.g. from users
  marking findings as "confirmed"/"false positive") once you have them —
  nothing else in the pipeline needs to change.
- **Approximate, documented:** non-Python languages don't get a real AST yet
  (no tree-sitter grammars wired in); they get a structural regex parse
  (`ParsedFile.ast_available == False`). Detector coverage is deepest for
  Python; JS/TS/Java/Go get the language-agnostic pattern/hardcoded-secret
  checks today.

## Next steps to reach the full SaaS product

This turn built the "brain." The rest of `What The Project Is.` layers on
top of the same `analyze_repository()` call without changing it:

1. **API layer** — a thin FastAPI service: `POST /projects` (upload ZIP or
   GitHub URL via GitPython clone), `POST /projects/{id}/analyze` (runs this
   pipeline as a background job via Celery/RQ so the UI can show live
   progress), `GET /projects/{id}/report`.
2. **Persistence** — Postgres/SQLite tables for projects, analysis runs, and
   findings, so users can compare a repo's health score across commits.
3. **Frontend** — React + Tailwind dashboard: upload screen, live progress
   (poll or websocket the job status), results dashboard driven directly by
   `RepositoryReport.to_dict()`, findings table, and a PDF export of the
   same report.
4. **Auth** — login page + per-user project isolation.

I can build any of these next — the API layer is the natural next step
since the frontend and PDF export both consume it. Just say the word.
