# SentinelDesk — Day 4 Security Documentation

SentinelDesk is architected as a **local-first, single-tenant SOC triage console** with localhost-only bindings, zero external LLM calls, and zero external telemetry.

---

## 1. Implemented Security Controls

| Control Area | Implementation Details |
| --- | --- |
| **Argon2id Password Hashing** | `day1/backend/app/auth/security.py` uses `argon2-cffi` (`PasswordHasher`) with unique per-user salts. Plaintext passwords are never stored in the database, `.env`, CLI output (uses `getpass`), or `audit_logs`. |
| **JWT Cookie Authentication** | `POST /api/v1/auth/login` issues an HS256-signed JWT (`PyJWT`) stored in an `HttpOnly`, `SameSite=Lax` cookie (`sentineldesk_session`, TTL `480` minutes by default). |
| **Database Session Revocation** | Every issued JWT carries a `jti` persisted in `analyst_sessions`. `POST /api/v1/auth/logout`, `POST /api/v1/auth/change-password`, and `reset-password` revoke sessions server-side (`revoked_at`), immediately invalidating previously issued cookies even before JWT `exp`. |
| **Failed Login Lockout & Constant-Time Checks** | Unknown usernames run dummy Argon2id verification to mitigate user-enumeration timing leaks. Responses always return generic `401 Invalid username or password.` After `AUTH_MAX_FAILED_ATTEMPTS` (`5`) failures, the account is locked for `AUTH_LOCKOUT_MINUTES` (`5`) returning HTTP `429`. |
| **Protected Backend API Routes** | All `/api/v1/alerts/*`, `/cases/*`, `/events/*`, `/agent-runs/*`, `/reports/*`, `/dashboard/stats`, and `/auth/me|logout|change-password` endpoints require a valid, non-revoked analyst session (`require_current_analyst`). Only `/api/v1/health`, `/api/v1/auth/login`, and static SPA assets are unauthenticated. |
| **Actor-Bound Analyst Audit Logging** | `AuditLog.actor`, `CaseComment.author`, `decision_actor`, `closed_by`, and `reopened_by` are populated exclusively from the verified session `AnalystUser.username`—client payloads attempting to spoof another actor username are ignored. Auth events (`analyst_login`, `analyst_logout`, `analyst_password_changed`, `analyst_password_reset`, `analyst_account_created`) are also audited. |
| **Trusted Self-Service Registration** | `POST /api/v1/auth/register` allows team members to register with Full Name, Email, Password, and Confirm Password on trusted deployment origins (`CORS_ORIGINS` / same-origin; rejects `cross-site` and untrusted `Origin` headers). Enforces unique email addresses, strong password complexity (`12+` chars with upper/lower/digit/symbol), `extra="forbid"` rejection of client-supplied roles, atomic first-admin assignment (`pg_advisory_xact_lock` + thread lock), `analyst_registered` audit logging, optional `REGISTRATION_ALLOWED_EMAIL_DOMAINS`, and `ALLOW_SELF_REGISTRATION=false` toggle. |
| **Non-Root Application Container** | `day1/Dockerfile` creates unprivileged user `sentineldesk` (UID `10001`, group `10001`) and drops root before launching `uvicorn` via `day1/docker-entrypoint.sh`. |
| **PostgreSQL Network Isolation** | `db` (`postgres:16-alpine`) has **no published `ports:`** in `docker-compose.yml` and communicates solely over the internal Docker bridge network `sentineldesk_net`. |
| **Localhost-Only Bindings** | Published `app` (`127.0.0.1:${APP_PORT:-8000}:8000`) and `ollama` (`127.0.0.1:${OLLAMA_PORT:-11434}:11434`) ports bind strictly to `127.0.0.1`. |
| **Restrictive CORS & Security Headers** | CORS restricts origins to `CORS_ORIGINS` (`127.0.0.1` / `localhost` on configured `APP_PORT`), methods (`GET`, `POST`, `PATCH`, `OPTIONS`), and headers (`Content-Type`, `Authorization`, `X-Requested-With`). Responses attach `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Permissions-Policy`. |
| **Agent Tool & Input Hardening** | Strict Pydantic `extra="forbid"` request and tool schemas; `NullPool` read-only DB enforcement (`SET TRANSACTION READ ONLY` / `PRAGMA query_only=ON`); 5s per-tool timeout; max 6 tool calls; local-only `OLLAMA_BASE_URL` validator; and `evidence_validator.py` preventing fabricated evidence IDs. |

---

## 2. Environment Secrets & `.env` Hygiene

- **Why `.env.example` has blank placeholders:** `POSTGRES_PASSWORD=` and `AUTH_SECRET_KEY=` are intentionally blank in [.env.example](../.env.example). Zero default production credentials exist in the repository.
- **How secrets are generated:** `setup.ps1` and `setup.sh` generate fresh CSPRNG secrets (`POSTGRES_PASSWORD`: 48 hex chars; `AUTH_SECRET_KEY`: 64 hex chars) into local `.env`, enforcing `chmod 600 .env` on POSIX hosts.
- **Manual secret generation (if configuring without setup scripts):**
  ```bash
  python3 -c "import secrets; print('POSTGRES_PASSWORD=' + secrets.token_hex(24)); print('AUTH_SECRET_KEY=' + secrets.token_hex(32))"
  ```
- **Production startup guard:** When `ENVIRONMENT=production`, `Settings.resolve_signing_secret()` (`day1/backend/app/config.py`) fails closed at startup if `AUTH_SECRET_KEY` is missing, `< 32` characters, or matches insecure placeholders (`changeme`, `secret`, etc.).
- **Why `.env` must never be committed:** `.env` stores host-specific DB passwords, JWT signing keys, and port overrides; committing it leaks environment secrets into Git history.

---

## 3. `.gitignore` Audit

Verified coverage across root [.gitignore](../.gitignore) and `day1/.gitignore`:

| Category | Ignored Patterns |
| --- | --- |
| **Environment & Secrets** | `.env`, `.env.*`, `!.env.example`, `*.pem`, `*.key`, `*.crt`, `*.p12`, `*secret*`, `*credentials*` |
| **Python Venvs & Caches** | `.venv/`, `venv/`, `env/`, `__pycache__/`, `*.py[cod]`, `*.egg-info/`, `.pytest_cache/`, `.mypy_cache/`, `.ruff_cache/` |
| **Frontend Dependencies & Builds** | `node_modules/`, `dist/`, `build/`, `*.tsbuildinfo` |
| **Local Databases & Generated Telemetry** | `*.db`, `*.sqlite`, `*.sqlite3`, `day1/data/*.db*`, `day1/data/generated/*` (keeps `.gitkeep`) |
| **Generated Reports, Logs & Temp Files** | `day1/reports/*` (keeps `.gitkeep` and tracked `accuracy_evaluation.*`), `*.log`, `*.tmp`, `*.bak`, `.DS_Store`, `Thumbs.db` |

---

## 4. Assessment Prototype Limitations (Honest Scope)

SentinelDesk is an **assessment and evaluation prototype**, not a production-certified SIEM/SOAR platform:

1. **HTTP Localhost Default:** `AUTH_COOKIE_SECURE=false` enables browser login over `http://127.0.0.1`. Any future multi-user or LAN/reverse-proxy deployment must terminate TLS and set `AUTH_COOKIE_SECURE=true`.
2. **RBAC Granularity:** Both `analyst` and `admin` roles exist (`require_admin` enforced on admin checks), while day-to-day triage/case actions are shared by all authenticated analysts.
3. **Single-Host Rate Limiting:** Per-account lockout persists across restarts in PostgreSQL/SQLite; IP-based WAF/reverse-proxy rate limiting is not built into Uvicorn.
4. **Prompt Injection Exposure in Raw Logs:** Raw log payloads fed to local `qwen2.5:1.5b` are untrusted telemetry; deterministic post-LLM validation (`evidence_validator.py`) prevents fake `event_id` citations and unsupported `false_positive` verdicts, though adversarial strings in raw logs could affect free-text summaries.
5. **Detection Rule Coverage:** Only the three deterministic rules (`SD-RULE-001`–`003`) are implemented; SentinelDesk does not provide generalized anomaly detection or threat intelligence feeds beyond local IP reputation data.
6. **Volume Encryption at Rest:** `sentineldesk_pgdata` and `sentineldesk_ollama` depend on host OS disk encryption (BitLocker, FileVault, or LUKS).
