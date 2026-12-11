# SentinelDesk — Complete Installation & Evaluation Guide

This guide walks an evaluator from a clean machine to a running, authenticated SentinelDesk instance with PostgreSQL persistence, local `qwen2.5:1.5b` LLM triage via Ollama, and the 20,000-event sample SOC dataset loaded.

---

## A. Project Overview

**SentinelDesk** is an installable, local-first **Agentic AI Security Operations Center (SOC) Triage Console** designed for small offices and lean IT teams.

### Investigation Workflow & Architecture

1. **Multi-Source Log Ingestion:** Streams Linux SSH/syslog lines and Windows Security JSONL events (`4624`, `4625`, `4688`, `4720`, `4732`) into canonical `Event` rows, preserving full raw log payloads and source file/line references.
2. **Deterministic Detection Engine:** Runs modular Python correlation rules (`SD-RULE-001`, `SD-RULE-002`, `SD-RULE-003`) over persisted `Event` records with zero dependence on ground-truth labels and computes deterministic UUIDv5 `alert_id` keys so re-ingestion or re-detection never duplicates alerts.
3. **Local LLM AI Triage (LangGraph + Ollama):** Runs a bounded LangGraph workflow against local Ollama (`qwen2.5:1.5b`) with zero external or cloud LLM API calls. The agent invokes up to 6 read-only, Pydantic-validated tools (`search_logs`, `check_ip_reputation`, `get_process_tree`, `search_past_cases`) against read-only database transactions (`SET TRANSACTION READ ONLY` on PostgreSQL, `PRAGMA query_only=ON` on SQLite).
4. **Evidence Validation & Safe Fallback:** Before persisting an assessment, `evidence_validator.py` verifies every cited `event_id` against persisted database rows and rejects unsupported `false_positive` claims on corroborated detections or meaningless duplicate summaries. If Ollama is offline, times out, or produces invalid output after bounded correction, the case safely degrades to `UNTRIAGED` (`needs_manual_review`).
5. **Execution Trace & Audit Logging:** Every agent run stores its tool arguments, outputs, latency, errors, and state transitions in `agent_runs` / `agent_tool_calls`, and every analyst login, password reset, AI run, verdict accept/override, comment, close, and reopen writes an actor-bound `AuditLog` record.
6. **Analyst Review & Case Management:** Analysts authenticate via Argon2id + signed `HttpOnly` JWT cookie sessions, inspect evidence and process trees, run or re-run AI triage, accept or override verdicts (`true_positive`, `suspicious`, `false_positive`, `inconclusive`), close/reopen cases cleanly, and export daily HTML/PDF/JSON SOC reports.

### Runtime Components (Docker Compose)

| Service | Image / Build | Port Binding | Storage Volume | Role |
| --- | --- | --- | --- | --- |
| `db` | `postgres:16-alpine` | **Internal Docker network only** (`5432`, not published) | `sentineldesk_pgdata` | Persistent PostgreSQL 16 store |
| `ollama` | `ollama/ollama:latest` | `127.0.0.1:${OLLAMA_PORT:-11434}:11434` (Option 1 only) | `sentineldesk_ollama` | Optional Compose-managed local Ollama runtime |
| `app` | Multi-stage build (`day1/Dockerfile`: Node 24 frontend + Python 3.11 FastAPI non-root runtime) | `127.0.0.1:${APP_PORT:-8000}:8000` | `sentineldesk_data`, `sentineldesk_reports` | FastAPI API, built React SPA, LangGraph agent |

---

## B. System Requirements

### Tested vs. Recommended Specifications

| Requirement | Tested Baseline (Windows Host) | Recommended for Smooth Evaluation |
| --- | --- | --- |
| **Operating System** | Windows 11 with Docker Desktop & native Windows Ollama (`verified`) | Windows 10/11 (WSL2 backend), Ubuntu/Debian/Fedora Linux with Docker Engine, or macOS with Docker Desktop (`setup.sh` / `docker compose` supported by design; cross-platform host execution not tested on physical Linux/macOS hardware during this session) |
| **Container Runtime** | Docker Engine + Docker Compose v2 (`docker compose`) | Docker Desktop 4.x+ (Windows/macOS) or Docker Engine 24+ with Compose Plugin v2 (Linux) |
| **RAM** | Docker VM ~3.75 GiB (used with **Option 2** native host Ollama); in-container `qwen2.5:1.5b` timed out under <4 GiB Docker VM contention | **8 GB+ system RAM** (allocate **6 GB+ RAM to Docker Desktop** if using **Option 1** Bundled Docker Ollama) |
| **Disk Space** | Enforced minimum check `2.5 GB`; warning below `6.0 GB` | **6 GB–10 GB free disk space** (Python/Debian/Postgres images + `qwen2.5:1.5b` ~986 MB + sample logs) |
| **Network** | Localhost loopback (`127.0.0.1`); outbound Internet required **only once** for Docker base images and `ollama pull qwen2.5:1.5b` | After image build and model pull, all SOC triage runs 100% offline |
| **GPU** | Optional (tested on CPU-only native Windows Ollama `qwen2.5:1.5b`) | Optional; CPU inference works on modern 64-bit CPUs (cold load takes a few seconds) |
| **Local Ports** | `127.0.0.1:8000` (`APP_PORT`), `127.0.0.1:11434` (`OLLAMA_PORT` if Option 1) | Automatically bumped cleanly if busy on first `.env` creation by `setup.ps1` / `setup.sh` |

---

## C. Installation from Scratch

For platform-specific details, see [WINDOWS_INSTALLATION.md](WINDOWS_INSTALLATION.md), [LINUX_INSTALLATION.md](LINUX_INSTALLATION.md), or [MACOS_INSTALLATION.md](MACOS_INSTALLATION.md).

### 1. Prerequisites
Install **Git**, **Docker** (Docker Desktop on Windows/macOS, or Docker Engine + `docker-compose-plugin` on Linux), and make sure Docker is running (`docker info` succeeds).

### 2. Clone the Repository
```bash
git clone https://github.com/ThanushSoma23/cehpoint-project.git
cd cehpoint-project
```

### 3. Recommended: One-Command Setup

**Windows (PowerShell):**
```powershell
.\setup.ps1
```
*(Or force bundled Docker Ollama: `.\setup.ps1 -OllamaMode docker`; or native Windows Ollama: `.\setup.ps1 -OllamaMode host`.)*

**Linux / macOS (Bash):**
```bash
chmod +x setup.sh
./setup.sh
```
*(Or force native host Ollama: `./setup.sh --ollama-mode host`; portable bundled Docker Ollama is the default for `setup.sh` on Linux.)*

Both installers execute these 10 steps automatically:
1. Verify Docker daemon, Docker Compose v2, and free disk space (`>= 2.5 GB`).
2. Create `.env` from `.env.example` (if missing) with fresh CSPRNG `POSTGRES_PASSWORD` (48-hex-char) and `AUTH_SECRET_KEY` (64-hex-char), selecting free `APP_PORT` / `OLLAMA_PORT` if occupied and configuring `OLLAMA_BASE_URL` for Option 1 or Option 2.
3. Validate required keys and `docker compose --env-file .env config --quiet`.
4. Build and start containers (`db` + `ollama` + `app` for Option 1; `db` + `app` for Option 2).
5. Wait for container healthchecks and run `init_db()`.
6. Verify or pull `OLLAMA_MODEL` (`qwen2.5:1.5b`) without redundant re-downloads.
7. Run `python -m app.ingestion.load_sample` to generate (if needed), ingest 20,000 events, run `SD-RULE-001`–`003`, and link initial `OPEN` cases idempotently.
8. Optionally provision the initial admin analyst account (`soc_analyst` by default) securely via masked password prompt, `SENTINELDESK_ADMIN_PASSWORD`, or one-time generated CSPRNG password (or skip CLI provisioning and let the first user registering via **Create Account** become `admin`).
9. Verify `GET http://127.0.0.1:<APP_PORT>/api/v1/health` returns `{"status":"ok","database":"connected"}`.
10. Print the local console URL (`http://127.0.0.1:8000` or selected free port).

### 4. Manual Step-by-Step Installation (Without Setup Script)

If you prefer manual setup instead of `setup.ps1` / `setup.sh`:

```bash
# 1. Create .env from template
cp .env.example .env

# 2. Generate and set strong POSTGRES_PASSWORD (>=24 random chars) and AUTH_SECRET_KEY (>=32 hex chars) inside .env
#    (e.g., using `openssl rand -hex 32` or Python `secrets.token_hex(32)`)

# 3. Validate compose config
docker compose config --quiet

# 4. Build and start bundled services (Option 1: Bundled Docker Ollama)
docker compose up -d --build db ollama app

# 5. Check container health (wait until db and app show "healthy")
docker compose ps

# 6. Pull Ollama model once into persistent volume sentineldesk_ollama
docker compose exec ollama ollama pull qwen2.5:1.5b

# 7. Load the 20,000-event sample dataset, detections, and initial cases (idempotent)
docker compose exec app python -m app.ingestion.load_sample

# 8. Optional: create the initial admin account via CLI (or skip and let the first UI Create Account registrant become admin)
docker compose exec app python -m app.auth.cli create-analyst --username soc_analyst --role admin
```

### Initial Account Creation & Administrator Role Assignment

- **Fresh installation with zero accounts (manual Docker Compose without Step 8 CLI):** Open the console and click **Create Account** (`#/register`) with Full Name, Email, Password, and Confirm Password. The **very first account created** atomically becomes `admin`; every subsequent team member who registers via **Create Account** automatically receives the `analyst` role.
- **Automated `setup.ps1` / `setup.sh` installation:** Step 8 creates the initial `soc_analyst` (`admin`) account automatically if `analyst_count == 0`. Team members can then click **Create Account** on the Sign In page to self-register as `analyst` and sign in using their email and password without manual CLI provisioning.
- **Security controls:** Registration is restricted to trusted deployment origins (same-origin or `CORS_ORIGINS`, not limited to localhost), enforces unique lowercase emails and strong passwords (`12+` chars with uppercase, lowercase, digit, and symbol), ignores/rejects any client-supplied role, hashes passwords with Argon2id, records `analyst_registered` in `audit_logs`, and can be restricted by `REGISTRATION_ALLOWED_EMAIL_DOMAINS` or disabled via `ALLOW_SELF_REGISTRATION=false` in `.env`.

Then open `http://127.0.0.1:8000` (or your configured `APP_PORT` / deployment URL) in your browser and sign in.

---

## D. Ollama Configuration (Option 1 vs. Option 2)

SentinelDesk never sends data to external or cloud LLM providers (`Settings` rejects non-local `OLLAMA_BASE_URL` values). Two local configurations are supported:

### Option 1 — Bundled Docker Ollama (Default Portable Configuration)

- **Configuration in `.env`:** `OLLAMA_BASE_URL=http://ollama:11434` (this is the default in `.env.example` and Linux `setup.sh`).
- **How it works:** Docker Compose starts the `ollama` service on internal network `sentineldesk_net` (`127.0.0.1:${OLLAMA_PORT:-11434}:11434` on host) backed by persistent volume `sentineldesk_ollama`.
- **Pulling the model:** Handled automatically by `setup.ps1` / `setup.sh`, or manually via:
  ```bash
  docker compose exec ollama ollama pull qwen2.5:1.5b
  docker compose exec ollama ollama list
  ```
- **Performance notes:** First-time inference (`ollama run` / chat completion) cold-loads `qwen2.5:1.5b` (~986 MB quantized GGUF) into memory inside the container. Ensure Docker Desktop/Engine has **6 GB+ RAM** available; on constrained <4 GB Docker VMs, CPU model loading can exceed the default timeout. Raising `AGENT_MODEL_TIMEOUT_SECONDS=120.0` in `.env` helps on slower CPUs.

### Option 2 — Native Host Ollama (Recommended on Windows / Apple Silicon macOS)

- **Configuration in `.env`:** `OLLAMA_BASE_URL=http://host.docker.internal:11434`
- **How it works:** The `app` container connects to Ollama running natively on the host OS (`host.docker.internal:11434`), using `db` and `app` containers (`docker compose up -d --build db app`) without launching a second containerized Ollama server. This leverages native host RAM, Windows GPU/CPU DirectML/AVX optimizations, or macOS Metal GPU acceleration.
- **Setup scripts behavior:**
  - `setup.ps1` (with `-OllamaMode auto` on fresh install) detects if native Ollama is responding on `http://127.0.0.1:11434/api/tags` and selects `http://host.docker.internal:11434` automatically; pass `-OllamaMode docker` to override.
  - `setup.sh` defaults to `docker` on Linux unless `--ollama-mode host` is explicitly passed; on macOS (`Darwin`), `auto` selects `host` if native Ollama is running on `11434`.
- **Platform networking differences:**
  - **Windows / macOS Docker Desktop:** `host.docker.internal` resolves automatically to the host machine, and native Ollama on `127.0.0.1:11434` is reachable from containers.
  - **Linux Docker Engine:** `docker-compose.yml` adds `extra_hosts: ["host.docker.internal:host-gateway"]` to `app`, **and** you must configure host `systemd` Ollama to listen on `0.0.0.0:11434` (`Environment="OLLAMA_HOST=0.0.0.0"`) and allow port `11434` from the Docker bridge interface (`docker0` / `br-*`), **never** exposing `11434` to untrusted external networks. For most Linux hosts, **Option 1 (Bundled Docker Ollama)** is simpler and requires no host daemon binding change.
- **Check model availability on host:**
  ```bash
  ollama list
  # If qwen2.5:1.5b is absent:
  ollama pull qwen2.5:1.5b
  ```

---

## E. First-Time Application Walkthrough

A complete narrated walkthrough is also provided in [DEMO_GUIDE.md](DEMO_GUIDE.md):

1. **Log In or Create Account:** Open `http://127.0.0.1:<APP_PORT>` (or your company deployment URL). Verify the green `API: Connected` pill, then sign in with your email/username and password — or click **Create Account** to register a new team member account (first user on a fresh DB becomes `admin`; subsequent users become `analyst`).
2. **Inspect Dashboard:** Review KPI totals (`20,000` events, `3` open high-severity alerts, `3` open cases, and AI/manual triage counters) and rule breakdown.
3. **Open Alerts Queue (`Alerts`):** Observe the three deterministic alerts (`SD-RULE-001`, `SD-RULE-002`, `SD-RULE-003`).
4. **Inspect Alert Details:** Click any alert (e.g., `SD-RULE-003` on `WS-FIN-014`). Review alert metadata (`hostname`, `username`, `source_ip`, `first_seen`–`last_seen`) and click **Open Linked Case** (or inspect directly on the alert page).
5. **Open Linked Case (`Cases` -> Case Detail):** Review Case Summary, status badge (`OPEN`), and `Linked Alert ID`.
6. **Inspect Raw Evidence:** Expand raw log lines in **Confirmed & Alert Evidence** or click any event row to open the **Evidence Viewer Modal** showing verbatim syslog/JSON payload, `event_id`, `source_file`, and `line_number`.
7. **Review Process Execution Ancestry:** On `SD-RULE-003` (`WS-FIN-014`), inspect the visual **Process Execution Chain**: `explorer.exe` -> `WINWORD.EXE` -> `powershell.exe -EncodedCommand ... -WindowStyle Hidden`.
8. **Run AI Triage:** Click **Investigate with AI** (wait ~5–25s depending on CPU/model warmness). Status updates to `TRIAGED` (or `UNTRIAGED` safely if Ollama is stopped/timed out).
9. **Inspect Evidence References:** Verify every UUID listed under **AI Assessment -> Confirmed Evidence** opens a real persisted event from the alert.
10. **Open Execution Trace:** Click **Show Execution Trace** to inspect the bounded LangGraph steps (`search_logs`, `check_ip_reputation`, `get_process_tree`, `search_past_cases`), tool call arguments, timing, and token counts.
11. **Review Analyst Recommendations:** Read the AI summary, severity assessment, recommended next actions, and confidence score.
12. **Perform Analyst Review or Override:** In **Analyst Review & Decision**, click **Accept AI Assessment** or choose an explicit verdict override + rationale, post an investigation note in **Case Comments**, or test closing and reopening the case.
13. **Inspect Audit Records:** Scroll to **Case Timeline & Audit Trail** to see chronological `AuditLog` entries bound to your authenticated `analyst.username` (no client-side spoofing possible).

---

## F. Sample Dataset & Scope

- **Loading mechanism:** `python -m app.ingestion.load_sample` checks if `day1/data/generated` contains `linux_auth.log` + `windows_security.jsonl` (generating them deterministically with `seed=42` if absent), ingests `20,000` events (`10,000` Linux + `10,000` Windows) idempotently without duplicate rows, runs `SD-RULE-001`–`003`, and opens linked `OPEN` cases where missing.
- **Expected planted incidents (`3` alerts, `14` qualifying events total):**
  1. **`SD-RULE-001` (`bastion-01`):** 8 failed `sshd` logins followed by 1 `login_success` for `ops_admin` from `192.168.100.44` (`9` events).
  2. **`SD-RULE-002` (`WIN-DC-01`):** Event `4720` creating `temp_maint01` followed within window by Event `4732` adding `temp_maint01` to local `Administrators` (`2` events, actor `svc_deploy`).
  3. **`SD-RULE-003` (`WS-FIN-014`):** Multi-hop process creation (`4688`) chain `explorer.exe` (PID `2048`, PPID `1100`) -> `WINWORD.EXE` (PID `4112`, PPID `2048`) -> `powershell.exe` (PID `7844`, PPID `4112`) with `-EncodedCommand` / hidden window / bypass flags for `alice.morgan` (`3` events).
- **Benign lookalike controls:** The 20,000-event dataset also embeds 3 benign lookalike scenarios (`web-prod-01` failed SSH logins without success, `WIN-DC-01` user added to `Remote Desktop Users`, and `WS-FIN-014` normal PowerShell), which rules exclude (`0` false positives).
- **Prototype boundary:** This sample telemetry demonstrates bounded detection + local AI triage mechanics. SentinelDesk **does not** claim to detect every real-world attack technique or APT TTP beyond its three deterministic rules.

---

## G. Troubleshooting Quick Reference

For exhaustive fixes, see **[TROUBLESHOOTING.md](TROUBLESHOOTING.md)**.

- Inspect logs safely without deleting data:
  ```bash
  docker compose ps
  docker compose logs --tail=100 app
  docker compose logs --tail=100 db
  docker compose logs --tail=100 ollama
  ```
- **Never run `docker compose down -v` for routine troubleshooting** — `-v` permanently deletes `sentineldesk_pgdata` (all cases, analyst accounts, comments, and audit logs) and `sentineldesk_ollama` (the cached ~1 GB model). Use `docker compose stop` / `docker compose start` or `docker compose up -d --force-recreate app` instead.
