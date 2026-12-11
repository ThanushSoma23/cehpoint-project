# SentinelDesk — Troubleshooting Guide

> **Data Safety First:** Never run `docker compose down -v` when troubleshooting. The `-v` flag deletes `sentineldesk_pgdata` (all analyst accounts, cases, comments, and audit logs) and `sentineldesk_ollama` (cached model weights). Use `docker compose stop`, `docker compose start`, or `docker compose up -d --force-recreate app` instead.

---

## Inspecting Service Status & Logs Safely

```bash
docker compose ps
docker compose logs --tail=100 app
docker compose logs --tail=100 db
docker compose logs --tail=100 ollama
```

---

## 1. Docker Not Running / Unavailable
- **Symptom:** `setup.ps1` / `setup.sh` exits with `Docker daemon is not running` or `Cannot connect to the Docker daemon`.
- **Fix:** Start **Docker Desktop** (Windows/macOS) or `sudo systemctl start docker` (Linux), wait until `docker info` exits `0`, and re-run setup.

## 2. Port Conflicts (`8000` or `11434` Already in Use)
- **Symptom:** `Bind for 127.0.0.1:8000 failed: port is already allocated` or `11434` conflict when native Ollama is running alongside bundled Docker Ollama.
- **Fix:**
  - On first installation, `setup.ps1` / `setup.sh` automatically selects the next free port in `.env`.
  - On an existing `.env`, edit `APP_PORT` (and matching `CORS_ORIGINS`) or `OLLAMA_PORT` in `.env`, then apply with:
    ```bash
    docker compose up -d --force-recreate app
    ```
  - If port `11434` is used by native host Ollama and you want `app` to use native Ollama directly, switch to Option 2 (`OLLAMA_BASE_URL=http://host.docker.internal:11434` and start `docker compose up -d db app`).

## 3. Database Health Failures (`db` Unhealthy or Starting Slowly)
- **Symptom:** `One or more containers did not become healthy in time` or `db` exits non-zero.
- **Fix:** Inspect `docker compose logs --tail=100 db`. Wait ~15–20s for initial PostgreSQL cluster initialization, verify disk space (`df -h`), and re-check `docker compose ps`.

## 4. PostgreSQL Credential Mismatch (Existing Volume vs. Regenerated `.env`)
- **Symptom:** `password authentication failed for user "sentineldesk"` in `docker compose logs app`.
- **Cause:** `sentineldesk_pgdata` already existed with an earlier `POSTGRES_PASSWORD`, and `.env` was later deleted or edited with a different `POSTGRES_PASSWORD`.
- **Fix:**
  - Restore the original `POSTGRES_PASSWORD` in `.env` if available, **or** update the PostgreSQL password in the existing volume to match `.env` without wiping data:
    ```bash
    # Run inside the running db container as superuser matching existing volume credentials,
    # or check postgres logs before touching any volume.
    docker compose logs --tail=50 db
    ```

## 5. Ollama Connection Errors (`model_unavailable`)
- **Symptom:** Case falls back to `UNTRIAGED` with `"Local Ollama server is unavailable"`.
- **Check configuration mode (`OLLAMA_BASE_URL` in `.env`):**
  - **Option 1 (Bundled Docker Ollama):** `.env` must have `OLLAMA_BASE_URL=http://ollama:11434` and the `ollama` container must be running (`docker compose up -d ollama`). Check inside container:
    ```bash
    docker compose exec app python -c "import urllib.request; print(urllib.request.urlopen('http://ollama:11434/api/tags').read())"
    ```
  - **Option 2 (Native Host Ollama):** `.env` must have `OLLAMA_BASE_URL=http://host.docker.internal:11434`, native Ollama must be running (`ollama list` works on host), and on Linux Ollama must bind Docker bridge rather than `127.0.0.1` only (`OLLAMA_HOST=0.0.0.0:11434` protected by host firewall). Check from `app`:
    ```bash
    docker compose exec app python -c "import urllib.request; print(urllib.request.urlopen('http://host.docker.internal:11434/api/tags').read())"
    ```

## 6. Model Not Installed (`qwen2.5:1.5b` Missing)
- **Option 1 (Docker Ollama):**
  ```bash
  docker compose exec ollama ollama list
  docker compose exec ollama ollama pull qwen2.5:1.5b
  ```
- **Option 2 (Native Host Ollama):**
  ```bash
  ollama list
  ollama pull qwen2.5:1.5b
  ```

## 7. Model Cold-Start Delays & AI Inference Timeout (`timeout`)
- **Symptom:** First AI triage run on CPU takes longer than `AGENT_MODEL_TIMEOUT_SECONDS` (`60.0` in Python `Settings`, `120.0` in `.env.example` and `docker-compose.yml`), causing `UNTRIAGED` timeout fallback.
- **Fixes:**
  1. Ensure `.env` sets `AGENT_MODEL_TIMEOUT_SECONDS=120.0` (or `180.0` on slower CPUs), then recreate `app`:
     ```bash
     docker compose up -d --force-recreate app
     ```
  2. If using Option 1 inside Docker Desktop on Windows/macOS, allocate **6 GB+ RAM** to the Docker VM; low Docker RAM (<4 GB) can cause `llama-server` CPU thrashing during `qwen2.5:1.5b` cold load. Switching to Option 2 (native host Ollama) also avoids WSL2 memory overhead on Windows/macOS.

## 8. Frontend Not Loading or Blank Page / CORS Errors
- **Symptom:** Browser shows connection refused, 404, or API errors after login.
- **Checks:**
  1. Confirm you opened the exact `APP_PORT` configured in `.env` (e.g., `http://127.0.0.1:8000` or `http://127.0.0.1:8001`).
  2. Ensure `CORS_ORIGINS` in `.env` includes both `"http://127.0.0.1:<APP_PORT>"` and `"http://localhost:<APP_PORT>"`.
  3. Check `/api/v1/health`:
     ```bash
     curl -s http://127.0.0.1:8000/api/v1/health
     ```

## 9. Failed Analyst Login or Account Lockout (`429 Too Many Requests`)
- **Symptom:** `Account is temporarily locked` after repeated invalid password attempts (`AUTH_MAX_FAILED_ATTEMPTS=5`).
- **Fixes:**
  - Wait `AUTH_LOCKOUT_MINUTES` (default `5` minutes), **or**
  - Reset the analyst password immediately (which also clears `failed_login_attempts=0`, clears `locked_until`, and records an `analyst_password_reset` audit entry):
    ```bash
    docker compose exec app python -m app.auth.cli reset-password --username soc_analyst
    ```

## 10. Setup Script Failures & Re-Running Safely
- `setup.ps1` and `setup.sh` preserve existing `.env` files, existing analysts, existing database rows, and already-pulled Ollama models. You can safely fix an issue (e.g., starting Docker Desktop or freeing disk space) and re-run `.\setup.ps1` or `./setup.sh`.
- If a container build fails mid-way due to transient npm/apt/pip network hiccups, re-run:
  ```bash
  docker compose up -d --build
  ```

## 11. Preserving Existing Docker Volumes Across Upgrades
Persistent data lives in four named Docker volumes:
- `sentineldesk_pgdata` (PostgreSQL database)
- `sentineldesk_ollama` (Downloaded Ollama model blobs)
- `sentineldesk_data` (Generated sample telemetry logs)
- `sentineldesk_reports` (Exported report artifacts)

Routine container rebuilds (`docker compose up -d --build`) and restarts (`docker compose stop` / `docker compose start` or `docker compose down` followed by `docker compose up -d`) **preserve all four volumes**.
