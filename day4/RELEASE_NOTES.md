# SentinelDesk — Day 4 Release Notes (`v1.0.0`)

**Release Date:** 2026-12-10  
**Scope:** Packaging, Local-First Security Hardening, Automated Test Expansion, Measured Accuracy Evaluation, and Evaluator Documentation

---

## Highlights

1. **Production-Style Local Docker Compose Packaging**
   - Multi-stage `day1/Dockerfile` (Node 24 Vite frontend build + non-root `sentineldesk` Python 3.11 FastAPI runtime) with automatic schema initialization in `day1/docker-entrypoint.sh`.
   - Internal-only PostgreSQL 16 (`db`), localhost-bound `app` (`127.0.0.1:${APP_PORT:-8000}`), and portable support for both **Option 1 (Bundled Docker Ollama: `http://ollama:11434`)** and **Option 2 (Native Host Ollama: `http://host.docker.internal:11434`)**.
   - Full PostgreSQL (`psycopg[binary]`) and SQLite dual compatibility, including `NullPool` read-only agent transactions (`SET TRANSACTION READ ONLY` / `PRAGMA query_only=ON`).

2. **One-Command Cross-Platform Installation & Idempotent Sample Loader**
   - `setup.ps1` (Windows PowerShell, `-OllamaMode auto|docker|host`) and `setup.sh` (Linux/macOS Bash, `--ollama-mode auto|docker|host`).
   - CSPRNG `.env` generation, free port auto-detection on fresh install, non-redundant model pull (`qwen2.5:1.5b`), idempotent `python -m app.ingestion.load_sample`, and secure initial analyst provisioning (`app.auth.cli`).

3. **Analyst Authentication & Hardening**
   - Argon2id hashing (`argon2-cffi`), signed HS256 JWT `HttpOnly`/`SameSite=Lax` cookie sessions (`PyJWT`) with DB session revocation (`analyst_sessions`), failed-login lockout (`429`), constant-time unknown-user dummy hashing, protected API routes, and actor-bound `AuditLog` entries.
   - Secure `app.auth.cli reset-password` command using `getpass`, resetting lockout state, updating `updated_at`, and recording `analyst_password_reset` audit logs.
   - Restrictive CORS headers/methods, security response headers, Pydantic `extra="forbid"` input validation, and local-only `OLLAMA_BASE_URL` enforcement.

4. **Expanded Automated Verification & Accuracy Benchmark**
   - `124` passing backend `pytest` tests (including `27` Day 4 tests covering parsers, detection boundaries, tool safety, auth/lockout/revocation/spoofing, idempotent loading, and password reset CLI).
   - Frontend Oxlint (`0` warnings/errors), `node --test` (`3` passed), and TypeScript/Vite production build verified.
   - Independent ground-truth evaluation (`day1/scripts/evaluate_accuracy.py`) measuring detection accuracy, live `qwen2.5:1.5b` triage accuracy, and evidence citation accuracy separately.

## Verification Scope Notes

- Verified end-to-end on Windows 11 with Docker Desktop, PostgreSQL 16 in Docker, and native Windows Ollama (`qwen2.5:1.5b`).
- Linux (`setup.sh`) and macOS (`setup.sh`) paths are syntax-verified (`bash -n`) and aligned with Docker Compose v2 + `host-gateway` conventions, but physical Linux/macOS host runs were not executed during this Windows session.
