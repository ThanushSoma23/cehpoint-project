# SentinelDesk Security Architecture & Hardening

SentinelDesk is designed as a **local-first, single-tenant SOC triage console** with zero external LLM calls, zero external telemetry, and localhost-only network bindings by default.

## 1. Authentication & Session Management

- **Password Hashing:** All analyst passwords are hashed with **Argon2id** (`argon2-cffi`) using per-account cryptographic salts. Plaintext passwords are never stored in the database, `.env`, or audit logs.
- **No Hardcoded Credentials:** `.env.example`, `docker-compose.yml`, and source files contain zero default passwords or signing keys. `setup.ps1` and `setup.sh` generate unique CSPRNG secrets for `POSTGRES_PASSWORD` and `AUTH_SECRET_KEY` on installation and provision the first analyst account either interactively (masked prompt), via `SENTINELDESK_ADMIN_PASSWORD`, or via a one-time generated CSPRNG password.
- **Trusted-Deployment Self-Registration & Atomic Initial Admin:** Team members can register via **Create Account** (`POST /api/v1/auth/register`) on trusted company origins (`CORS_ORIGINS` / same-origin; cross-site and untrusted origins are rejected with `403`, and `ALLOW_SELF_REGISTRATION=false` disables registration anytime). Email uniqueness is enforced, client-supplied roles are rejected (`extra="forbid"`), and first-admin creation is serialized with both a process lock and PostgreSQL `pg_advisory_xact_lock` so only the very first account on a fresh installation receives `admin` and all subsequent accounts receive `analyst`. Local CLI provisioning (`python -m app.auth.cli create-analyst`) also remains supported.
- **Sessions & Logout:** Successful login sets an `HttpOnly`, `SameSite=Lax` cookie containing a signed HS256 JWT bound to a persisted `analyst_sessions` record (`jti`). Logout (`POST /api/v1/auth/logout`) and password rotation (`POST /api/v1/auth/change-password`) revoke the server-side session record immediately (`revoked_at`) and clear the cookie.
- **Brute-Force Protection:** Failed logins are evaluated with constant-time dummy hash verification when the username does not exist, always return a generic `401 Invalid username or password.` response, and lock accounts temporarily (`429 Too Many Requests`) after `AUTH_MAX_FAILED_ATTEMPTS` (default `5`) consecutive failures.
- **Audit Identity Binding:** Protected endpoints derive `actor` / `author` / `closed_by` / `reopened_by` directly from the verified `AnalystUser.username` in the active session token, preventing client-side actor spoofing in `audit_logs` and `case_comments`.

## 2. Network & Container Isolation

- **Localhost-Only Bindings:** `docker-compose.yml` binds `app` (`127.0.0.1:8000`) and `ollama` (`127.0.0.1:11434`) strictly to loopback `127.0.0.1`.
- **Private Database Network:** PostgreSQL (`db`) publishes **no host ports** and is reachable only by `app` inside the internal Docker bridge network (`sentineldesk_net`).
- **Non-Root Runtime Container:** The `app` container executes Uvicorn as an unprivileged user (`sentineldesk`, UID `10001`).
- **Restrictive CORS & Security Headers:** CORS allows only configured local origins, explicit methods (`GET`, `POST`, `PATCH`, `OPTIONS`), and explicit headers (`Content-Type`, `Authorization`, `X-Requested-With`). Responses include `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`.

## 3. Agent & Input Hardening

- **Read-Only Tool Isolation:** The LangGraph agent exposes only four read-only tools (`search_logs`, `check_ip_reputation`, `get_process_tree`, `search_past_cases`) backed by strict Pydantic `extra="forbid"` schemas, `NullPool` read-only DB sessions (`PRAGMA query_only=ON` on SQLite, `SET TRANSACTION READ ONLY` on PostgreSQL), 5-second execution timeouts, and a hard cap of 6 tool calls per run. No shell execution or unrestricted filesystem access exists.
- **Local-Only LLM Enforcement:** `Settings` rejects non-local `OLLAMA_BASE_URL` values so security logs cannot be transmitted to external or cloud LLM APIs.
- **Evidence Grounding:** Every cited `event_id` in `confirmed_evidence` is verified against persisted database rows and retrieved alert/tool evidence IDs before persistence.
- **Fail-Closed Secret Validation:** In `ENVIRONMENT=production`, startup fails immediately if `AUTH_SECRET_KEY` is missing, weak (`< 32` characters), or uses a placeholder value.

## 4. Remaining Security Limitations (Honest Disclosure)

1. **HTTP Transport on Localhost:** Default local deployment serves `http://127.0.0.1:8000` with `AUTH_COOKIE_SECURE=false` for out-of-the-box localhost usability. If ever placed behind a reverse proxy on HTTPS, set `AUTH_COOKIE_SECURE=true` and terminate TLS at the proxy.
2. **Single-Process Rate Limiting:** Account lockout protects persisted analyst accounts across restarts, whereas unauthenticated requests against nonexistent usernames rely on constant-time Argon2 verification rather than distributed IP rate limiting.
3. **RBAC Granularity:** Analysts currently share operational read/triage permissions (`analyst` and `admin` roles exist via `require_admin`, with case/alert workflows open to all authenticated analysts).
4. **Prompt Injection in Raw Telemetry:** Malicious log payloads are passed to the local `qwen2.5:1.5b` model as untrusted data; while deterministic validation (`evidence_validator.py`) prevents fabricated event IDs and unsupported `false_positive` overrides on corroborated attacks, adversarial log text could still degrade narrative summary quality.
5. **Docker Volume Encryption:** Persistent Docker volumes (`sentineldesk_pgdata`, `sentineldesk_ollama`) rely on host disk encryption (BitLocker/LUKS/FileVault) rather than application-level database column encryption.
